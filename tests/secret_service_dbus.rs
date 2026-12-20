use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use kkeeper::config::{GnomeConfig, KeepassxcConfig};
use kkeeper::engine::gnome::GnomeKeyringEngine;
use kkeeper::engine::keepassxc::KeePassXcEngine;
use kkeeper::engine::secret_service::SecretServiceTransport;
use kkeeper::engine::{CollectionLockPool, DbusSecretServiceTransport, ProviderMatcher};
use kkeeper::kernel::{
    CreateSecretInput, EngineError, EngineHealth, FieldSelector, KeystoreEngine, SecretValue,
    UpdateSecretInput,
};
use oo7::Key;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use zbus::object_server::SignalEmitter;
use zbus::wire::{OwnedObjectPath, OwnedVariant, Variant};

type EncAlg = cbc::Encryptor<aes::Aes128>;
type DecAlg = cbc::Decryptor<aes::Aes128>;

fn encrypt_secret(plaintext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; plaintext.len() + 16];
    EncAlg::new_from_slices(key, iv)
        .unwrap()
        .encrypt_padded_b2b::<Pkcs7>(plaintext, &mut buf)
        .unwrap()
        .to_vec()
}

fn decrypt_secret(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let mut buf = ciphertext.to_vec();
    DecAlg::new_from_slices(key, iv)
        .unwrap()
        .decrypt_padded::<Pkcs7>(&mut buf)
        .unwrap()
        .to_vec()
}

struct PrivateBus {
    address: String,
    _stdin: ChildStdin,
    _child: Child,
}

impl PrivateBus {
    async fn start() -> Self {
        // Isolated private session bus via dbus-run-session; never touches the host desktop bus.
        let mut child = Command::new("dbus-run-session")
            .arg("--")
            .arg("sh")
            .arg("-c")
            .arg("printf '%s\\n' \"$DBUS_SESSION_BUS_ADDRESS\"; read _")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("dbus-run-session must be installed");

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout).lines();
        let address = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .expect("timed out waiting for private dbus address")
            .expect("read error")
            .expect("missing dbus address");
        Self {
            address,
            _stdin: stdin,
            _child: child,
        }
    }
}

#[derive(Default)]
struct MockItemData {
    label: String,
    attributes: HashMap<String, String>,
    secret: Vec<u8>,
}

struct MockState {
    refuse_dh: bool,
    locked: bool,
    unlock_mode: UnlockMode,
    drop_conn_after_create: bool,
    sessions: HashMap<String, Vec<u8>>,
    items: HashMap<String, MockItemData>,
    next_session: u64,
    next_item: u64,
    wire_calls: Vec<String>,
    conn_holder: Option<zbus::Connection>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnlockMode {
    Immediate,
    Dismiss,
    Hang,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            refuse_dh: false,
            locked: false,
            unlock_mode: UnlockMode::Immediate,
            drop_conn_after_create: false,
            sessions: HashMap::new(),
            items: HashMap::new(),
            next_session: 1,
            next_item: 1,
            wire_calls: Vec::new(),
            conn_holder: None,
        }
    }
}

struct MockService {
    state: Arc<Mutex<MockState>>,
}

#[zbus::interface(name = "org.freedesktop.Secret.Service")]
impl MockService {
    #[zbus(property)]
    async fn collections(&self) -> Vec<OwnedObjectPath> {
        vec![OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/default").unwrap()]
    }

    async fn open_session(
        &self,
        algorithm: &str,
        input: Variant<'_>,
    ) -> zbus::fdo::Result<(OwnedVariant, OwnedObjectPath)> {
        if algorithm == "dh-ietf1024-sha256-aes128-cbc-pkcs7" {
            let client_pub: Vec<u8> = input
                .try_into()
                .map_err(|_| zbus::fdo::Error::InvalidArgs("bad dh key".into()))?;
            let (server_pub, path) = {
                let mut st = self.state.lock().unwrap();
                st.wire_calls.push("OpenSession:dh".into());
                if st.refuse_dh {
                    return Err(zbus::fdo::Error::NotSupported("dh disabled".into()));
                }
                let priv_key = Key::generate_private_key().unwrap();
                let pub_key = Key::generate_public_key(&priv_key).unwrap();
                let client_key = Key::new(client_pub);
                let aes_key = Key::generate_aes_key(&priv_key, &client_key).unwrap();
                let path = format!("/org/freedesktop/secrets/session/s{}", st.next_session);
                st.next_session += 1;
                st.sessions.insert(path.clone(), aes_key.as_ref().to_vec());
                let pub_bytes = pub_key.as_ref().to_vec();
                (pub_bytes, path)
            };
            let conn = self.state.lock().unwrap().conn_holder.clone().unwrap();
            let _ = conn.object_server().at(path.as_str(), MockSession).await;
            let out_var: OwnedVariant = Variant::from(zbus::wire::Array::from(server_pub))
                .try_into_owned()
                .unwrap();
            Ok((out_var, OwnedObjectPath::try_from(path).unwrap()))
        } else {
            self.state
                .lock()
                .unwrap()
                .wire_calls
                .push("OpenSession:plain".into());
            Err(zbus::fdo::Error::NotSupported(
                "plaintext session refused in mock".into(),
            ))
        }
    }

    async fn read_alias(&self, name: &str) -> OwnedObjectPath {
        if name == "default" {
            OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/default").unwrap()
        } else {
            OwnedObjectPath::default()
        }
    }

    async fn unlock(
        &self,
        _objects: Vec<OwnedObjectPath>,
    ) -> zbus::fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
        let mode = {
            let mut st = self.state.lock().unwrap();
            st.wire_calls.push("Unlock".into());
            if st.unlock_mode == UnlockMode::Immediate {
                st.locked = false;
            }
            st.unlock_mode
        };
        match mode {
            UnlockMode::Immediate => Ok((
                vec![
                    OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/default")
                        .unwrap(),
                ],
                OwnedObjectPath::default(),
            )),
            UnlockMode::Dismiss | UnlockMode::Hang => {
                let conn = self.state.lock().unwrap().conn_holder.clone().unwrap();
                let prompt_path = "/org/freedesktop/secrets/prompt/p1";
                let _ = conn
                    .object_server()
                    .remove::<MockPrompt, _>(prompt_path)
                    .await;
                let _ = conn
                    .object_server()
                    .at(prompt_path, MockPrompt { mode })
                    .await;
                Ok((vec![], OwnedObjectPath::try_from(prompt_path).unwrap()))
            }
        }
    }
}

struct MockSession;

#[zbus::interface(name = "org.freedesktop.Secret.Session")]
impl MockSession {
    async fn close(&self) {}
}

struct MockPrompt {
    mode: UnlockMode,
}

#[zbus::interface(name = "org.freedesktop.Secret.Prompt")]
impl MockPrompt {
    async fn prompt(&self, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>, _window_id: &str) {
        if self.mode == UnlockMode::Dismiss {
            let empty: OwnedVariant = Variant::from(Vec::<OwnedObjectPath>::new())
                .try_into_owned()
                .unwrap();
            let _ = Self::completed(&emitter, true, empty).await;
        }
    }

    async fn dismiss(&self) {}

    #[zbus(signal)]
    async fn completed(
        emitter: &SignalEmitter<'_>,
        dismissed: bool,
        result: OwnedVariant,
    ) -> zbus::Result<()>;
}

struct MockCollection {
    state: Arc<Mutex<MockState>>,
}

#[zbus::interface(name = "org.freedesktop.Secret.Collection")]
impl MockCollection {
    #[zbus(property)]
    async fn items(&self) -> Vec<OwnedObjectPath> {
        let st = self.state.lock().unwrap();
        st.items
            .keys()
            .map(|p| OwnedObjectPath::try_from(p.as_str()).unwrap())
            .collect()
    }

    #[zbus(property)]
    async fn label(&self) -> String {
        "Default".to_string()
    }

    #[zbus(property)]
    async fn locked(&self) -> bool {
        self.state.lock().unwrap().locked
    }

    async fn create_item(
        &self,
        properties: HashMap<String, OwnedVariant>,
        secret: (OwnedObjectPath, Vec<u8>, Vec<u8>, String),
        _replace: bool,
    ) -> zbus::fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
        let label: String = properties
            .get("org.freedesktop.Secret.Item.Label")
            .and_then(|v| String::try_from(Variant::from(v.clone())).ok())
            .unwrap_or_default();
        let attrs: HashMap<String, String> = properties
            .get("org.freedesktop.Secret.Item.Attributes")
            .and_then(|v| HashMap::try_from(Variant::from(v.clone())).ok())
            .unwrap_or_default();

        let (item_path, drop_after, conn) = {
            let mut st = self.state.lock().unwrap();
            st.wire_calls.push("CreateItem".into());
            let key = st
                .sessions
                .get(secret.0.as_str())
                .cloned()
                .ok_or_else(|| zbus::fdo::Error::Failed("no session".into()))?;
            let plain = decrypt_secret(&secret.2, &key, &secret.1);
            let item_path = format!(
                "/org/freedesktop/secrets/collection/default/i{}",
                st.next_item
            );
            st.next_item += 1;
            st.items.insert(
                item_path.clone(),
                MockItemData {
                    label,
                    attributes: attrs,
                    secret: plain,
                },
            );
            let drop_after = std::mem::take(&mut st.drop_conn_after_create);
            (item_path, drop_after, st.conn_holder.clone().unwrap())
        };

        let _ = conn
            .object_server()
            .at(
                item_path.as_str(),
                MockItem {
                    path: item_path.clone(),
                    state: Arc::clone(&self.state),
                },
            )
            .await;

        if drop_after {
            let _ = conn.close().await;
            return Err(zbus::fdo::Error::Disconnected(
                "dropped after commit".into(),
            ));
        }

        Ok((
            OwnedObjectPath::try_from(item_path).unwrap(),
            OwnedObjectPath::default(),
        ))
    }
}

struct MockItem {
    path: String,
    state: Arc<Mutex<MockState>>,
}

#[zbus::interface(name = "org.freedesktop.Secret.Item")]
impl MockItem {
    #[zbus(property)]
    async fn label(&self) -> String {
        self.state
            .lock()
            .unwrap()
            .items
            .get(&self.path)
            .map(|i| i.label.clone())
            .unwrap_or_default()
    }

    #[zbus(property)]
    async fn attributes(&self) -> HashMap<String, String> {
        self.state
            .lock()
            .unwrap()
            .items
            .get(&self.path)
            .map(|i| i.attributes.clone())
            .unwrap_or_default()
    }

    #[zbus(property, name = "Attributes")]
    async fn set_attributes(&self, attrs: HashMap<String, String>) -> zbus::fdo::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.wire_calls.push("SetAttributes".into());
        if let Some(item) = st.items.get_mut(&self.path) {
            item.attributes = attrs;
        }
        Ok(())
    }

    async fn get_secret(
        &self,
        session: OwnedObjectPath,
    ) -> zbus::fdo::Result<(OwnedObjectPath, Vec<u8>, Vec<u8>, String)> {
        let mut st = self.state.lock().unwrap();
        st.wire_calls.push("GetSecret".into());
        let key = st
            .sessions
            .get(session.as_str())
            .ok_or_else(|| zbus::fdo::Error::Failed("no session".into()))?;
        let item = st
            .items
            .get(&self.path)
            .ok_or_else(|| zbus::fdo::Error::Failed("missing item".into()))?;
        let mut iv = [0u8; 16];
        getrandom::fill(&mut iv).unwrap();
        let ct = encrypt_secret(&item.secret, key, &iv);
        Ok((session, iv.to_vec(), ct, "text/plain".to_string()))
    }

    async fn set_secret(
        &self,
        secret: (OwnedObjectPath, Vec<u8>, Vec<u8>, String),
    ) -> zbus::fdo::Result<()> {
        let mut st = self.state.lock().unwrap();
        st.wire_calls.push("SetSecret".into());
        let key = st
            .sessions
            .get(secret.0.as_str())
            .cloned()
            .ok_or_else(|| zbus::fdo::Error::Failed("no session".into()))?;
        let plain = decrypt_secret(&secret.2, &key, &secret.1);
        if let Some(item) = st.items.get_mut(&self.path) {
            item.secret = plain;
        }
        Ok(())
    }

    async fn delete(&self) -> zbus::fdo::Result<OwnedObjectPath> {
        let mut st = self.state.lock().unwrap();
        st.wire_calls.push("Delete".into());
        st.items.remove(&self.path);
        Ok(OwnedObjectPath::default())
    }
}

async fn start_mock_server(
    bus_addr: &str,
    state: Arc<Mutex<MockState>>,
) -> (zbus::Connection, String) {
    let conn = zbus::connection::Builder::address(bus_addr)
        .name("org.freedesktop.secrets")
        .serve_at(
            "/org/freedesktop/secrets",
            MockService {
                state: Arc::clone(&state),
            },
        )
        .serve_at(
            "/org/freedesktop/secrets/collection/default",
            MockCollection {
                state: Arc::clone(&state),
            },
        )
        .build()
        .await
        .unwrap();
    let unique = conn.unique_name().unwrap().to_string();
    state.lock().unwrap().conn_holder = Some(conn.clone());
    (conn, unique)
}

#[tokio::test]
async fn encrypted_dbus_lifecycle_and_safety_contracts() {
    let bus = PrivateBus::start().await;
    let pool = Arc::new(CollectionLockPool::default());

    // 1. Lazy boot before provider exists -> unavailable.
    let lazy_transport = Arc::new(DbusSecretServiceTransport::with_bus_address(
        bus.address.clone(),
        ProviderMatcher::AnyForTest,
        Arc::clone(&pool),
    ));
    assert_eq!(
        lazy_transport.health("default").await,
        EngineHealth::Unavailable
    );

    // 2. Plaintext-only provider (refuses DH) must fail without plaintext fallback.
    let state = Arc::new(Mutex::new(MockState {
        refuse_dh: true,
        ..Default::default()
    }));
    let (conn1, unique1) = start_mock_server(&bus.address, Arc::clone(&state)).await;
    let plain_err = lazy_transport
        .list_items("default", Duration::from_secs(2))
        .await
        .unwrap_err();
    assert!(matches!(plain_err, EngineError::Unavailable(_)));
    assert!(
        !state
            .lock()
            .unwrap()
            .wire_calls
            .iter()
            .any(|c| c == "OpenSession:plain"),
        "client must never downgrade to plain session"
    );
    conn1.close().await.unwrap();

    // 3. Real encrypted DH session: create, password-only update, sensitive metadata rejection.
    let state2 = Arc::new(Mutex::new(MockState::default()));
    let (conn2, unique2) = start_mock_server(&bus.address, Arc::clone(&state2)).await;
    let transport = Arc::new(DbusSecretServiceTransport::with_bus_address(
        bus.address.clone(),
        ProviderMatcher::UniqueBusName(unique2.clone()),
        Arc::clone(&pool),
    ));
    let kp = KeePassXcEngine::new(
        "keepassxc".into(),
        KeepassxcConfig {
            collection: "default".into(),
            strip_group_prefix: Some("Agents".into()),
            recycle_bin_prefix: "/Recycle Bin/".into(),
            unlock_timeout_secs: 1,
        },
        transport.clone(),
    );
    let gnome = GnomeKeyringEngine::new(
        "gnome".into(),
        GnomeConfig {
            collection: "default".into(),
            schema: "org.kkeeper.Secret".into(),
            unlock_timeout_secs: 1,
        },
        transport.clone(),
    );

    assert_eq!(kp.health().await, EngineHealth::Ready);

    // Seed item with Notes directly in mock state to verify password-only update and rejection.
    let seeded_path = "/org/freedesktop/secrets/collection/default/seeded";
    {
        let mut st = state2.lock().unwrap();
        let mut attrs = HashMap::new();
        attrs.insert("kkeeper_path".into(), "work/with-notes".into());
        attrs.insert("Notes".into(), "keep-private".into());
        st.items.insert(
            seeded_path.into(),
            MockItemData {
                label: "with-notes".into(),
                attributes: attrs,
                secret: b"old-secret".to_vec(),
            },
        );
    }
    conn2
        .object_server()
        .at(
            seeded_path,
            MockItem {
                path: seeded_path.into(),
                state: Arc::clone(&state2),
            },
        )
        .await
        .unwrap();

    state2.lock().unwrap().wire_calls.clear();
    kp.update(UpdateSecretInput {
        key_path: "work/with-notes".into(),
        secret: Some(SecretValue::new("new-secret")),
        username: None,
        url: None,
        label: None,
        attributes: Default::default(),
    })
    .await
    .unwrap();
    let calls = state2.lock().unwrap().wire_calls.clone();
    assert_eq!(calls, vec!["SetSecret"]);
    assert_eq!(
        kp.get("work/with-notes", &FieldSelector::Secret)
            .await
            .unwrap()
            .expose(),
        "new-secret"
    );

    state2.lock().unwrap().wire_calls.clear();
    let err = kp
        .update(UpdateSecretInput {
            key_path: "work/with-notes".into(),
            secret: Some(SecretValue::new("x")),
            username: Some("u".into()),
            url: None,
            label: None,
            attributes: Default::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Unsupported(_)));
    assert!(state2.lock().unwrap().wire_calls.is_empty());

    // GNOME schema isolation: does not see KeePassXC item.
    assert!(matches!(
        gnome.get("work/with-notes", &FieldSelector::Secret).await,
        Err(EngineError::NotFound(_))
    ));

    // Locked collection timeout returns KeystoreLocked.
    state2.lock().unwrap().locked = true;
    state2.lock().unwrap().unlock_mode = UnlockMode::Hang;
    let locked_err = kp.list(None).await.unwrap_err();
    assert!(matches!(locked_err, EngineError::KeystoreLocked(_)));
    state2.lock().unwrap().locked = false;

    // 4. Commit-then-disconnect yields OutcomeUnknown with strictly 1 CreateItem call.
    state2.lock().unwrap().wire_calls.clear();
    state2.lock().unwrap().drop_conn_after_create = true;
    let unknown = kp
        .create(CreateSecretInput {
            key_path: "work/lost-reply".into(),
            secret: SecretValue::new("s"),
            username: None,
            url: None,
            attributes: Default::default(),
        })
        .await
        .unwrap_err();
    assert!(matches!(unknown, EngineError::OutcomeUnknown(_)));
    assert_eq!(
        state2
            .lock()
            .unwrap()
            .wire_calls
            .iter()
            .filter(|c| c.as_str() == "CreateItem")
            .count(),
        1
    );
    assert_ne!(unique1, unique2);

    // 5. Provider restart taken over by mismatched owner -> unavailable without reading items.
    let state3 = Arc::new(Mutex::new(MockState::default()));
    let (conn3, _unique3) = start_mock_server(&bus.address, Arc::clone(&state3)).await;
    assert_eq!(kp.health().await, EngineHealth::Unavailable);
    assert!(state3.lock().unwrap().wire_calls.is_empty());
    conn3.close().await.unwrap();
}

const CHILD_PROVIDER_BUS_ENV: &str = "KKEEPER_TEST_NON_DUMPABLE_PROVIDER_BUS";

// Runs only as the child process spawned by `non_dumpable_provider_is_verified_by_uid_and_comm`.
#[tokio::test]
async fn non_dumpable_provider_child() {
    let Ok(bus_addr) = std::env::var(CHILD_PROVIDER_BUS_ENV) else {
        return;
    };
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).unwrap();
    let state = Arc::new(Mutex::new(MockState::default()));
    let _server = start_mock_server(&bus_addr, state).await;
    std::future::pending::<()>().await;
}

#[tokio::test]
async fn non_dumpable_provider_is_verified_by_uid_and_comm() {
    let bus = PrivateBus::start().await;
    let pool = Arc::new(CollectionLockPool::default());
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "non_dumpable_provider_child", "--test-threads=1"])
        .env(CHILD_PROVIDER_BUS_ENV, &bus.address)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let pid = child.id().unwrap();

    let any = DbusSecretServiceTransport::with_bus_address(
        bus.address.clone(),
        ProviderMatcher::AnyForTest,
        Arc::clone(&pool),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while any.health("default").await != EngineHealth::Ready {
        assert!(
            tokio::time::Instant::now() < deadline,
            "child provider never became ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let exe_err = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_err();
    assert_eq!(exe_err.kind(), std::io::ErrorKind::PermissionDenied);
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
    let comm = comm.trim_end().to_string();

    let matching = DbusSecretServiceTransport::with_bus_address(
        bus.address.clone(),
        ProviderMatcher::exe_basenames([comm]),
        Arc::clone(&pool),
    );
    assert_eq!(matching.health("default").await, EngineHealth::Ready);

    let foreign = DbusSecretServiceTransport::with_bus_address(
        bus.address.clone(),
        ProviderMatcher::exe_basenames(["keepassxc", "gnome-keyring-daemon"]),
        Arc::clone(&pool),
    );
    assert_eq!(foreign.health("default").await, EngineHealth::Unavailable);
    let err = foreign
        .list_items("default", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::Unavailable(_)));
}
