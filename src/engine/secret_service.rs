use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use zbus::names::BusName;

use crate::kernel::{BoxFuture, EngineError, EngineHealth, SecretValue};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSecretItem {
    pub id: String,
    pub label: String,
    pub attributes: BTreeMap<String, String>,
}

type CollectionLockKey = (String, String);
type CollectionLockMap = BTreeMap<CollectionLockKey, Arc<AsyncMutex<()>>>;

#[derive(Default)]
pub struct CollectionLockPool {
    locks: Mutex<CollectionLockMap>,
}

impl CollectionLockPool {
    pub fn lock_for(&self, owner: &str, collection_path: &str) -> Arc<AsyncMutex<()>> {
        let mut guard = self.locks.lock().unwrap();
        guard
            .entry((owner.to_string(), collection_path.to_string()))
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }
}

pub trait SecretServiceTransport: Send + Sync {
    fn health(&self, collection: &str) -> BoxFuture<'_, EngineHealth>;

    fn list_items(
        &self,
        collection: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<Vec<RawSecretItem>, EngineError>>;

    fn get_secret(
        &self,
        collection: &str,
        item_id: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>>;

    fn create_item(
        &self,
        collection: &str,
        label: &str,
        attrs: BTreeMap<String, String>,
        secret: SecretValue,
        replace: bool,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<RawSecretItem, EngineError>>;

    fn set_secret(
        &self,
        collection: &str,
        item_id: &str,
        secret: SecretValue,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>>;

    fn set_attributes(
        &self,
        collection: &str,
        item_id: &str,
        attrs: BTreeMap<String, String>,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>>;

    fn set_label(
        &self,
        collection: &str,
        item_id: &str,
        label: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>>;

    fn delete_item(
        &self,
        collection: &str,
        item_id: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>>;

    fn acquire_write_lock(
        &self,
        collection: &str,
    ) -> BoxFuture<'_, Result<OwnedMutexGuard<()>, EngineError>>;
}

#[derive(Debug, Clone)]
pub enum ProviderMatcher {
    ExeBasenames(Vec<String>),
    UniqueBusName(String),
    AnyForTest,
}

impl ProviderMatcher {
    pub fn exe_basenames<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::ExeBasenames(names.into_iter().map(Into::into).collect())
    }

    async fn verify(&self, cnx: &zbus::Connection, owner: &str) -> Result<(), EngineError> {
        match self {
            Self::AnyForTest => Ok(()),
            Self::UniqueBusName(expected) => {
                if owner == expected {
                    Ok(())
                } else {
                    Err(EngineError::Unavailable(
                        "secret service bus owner mismatch".to_string(),
                    ))
                }
            }
            Self::ExeBasenames(allowed) => {
                let proxy = zbus::fdo::DBusProxy::new(cnx)
                    .await
                    .map_err(|e| EngineError::Unavailable(format!("dbus proxy error: {e}")))?;
                let bus_name = BusName::try_from(owner)
                    .map_err(|e| EngineError::Unavailable(format!("invalid bus owner: {e}")))?;
                let pid = proxy
                    .get_connection_unix_process_id(bus_name)
                    .await
                    .map_err(|e| {
                        EngineError::Unavailable(format!("failed to read provider pid: {e}"))
                    })?;
                let proc_dir = PathBuf::from(format!("/proc/{pid}"));
                match fs::read_link(proc_dir.join("exe")) {
                    Ok(exe) => {
                        let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                        if allowed.iter().any(|name| name == base) {
                            Ok(())
                        } else {
                            Err(EngineError::Unavailable(format!(
                                "unexpected secret service provider '{base}'"
                            )))
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        verify_non_dumpable_provider(
                            &proc_dir,
                            allowed,
                            rustix::process::getuid().as_raw(),
                        )
                    }
                    Err(e) => Err(EngineError::Unavailable(format!(
                        "failed to read provider exe: {e}"
                    ))),
                }
            }
        }
    }
}

// The kernel keeps at most TASK_COMM_LEN - 1 bytes of a task name.
const TASK_COMM_MAX_BYTES: usize = 15;

// Non-dumpable providers (KeePassXC) hide /proc/<pid>/exe from same-user peers,
// while /proc/<pid>/status and /proc/<pid>/comm stay readable.
fn verify_non_dumpable_provider(
    proc_dir: &Path,
    allowed: &[String],
    own_uid: u32,
) -> Result<(), EngineError> {
    let status = fs::read_to_string(proc_dir.join("status"))
        .map_err(|e| EngineError::Unavailable(format!("failed to read provider status: {e}")))?;
    let real_uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|ids| ids.split_whitespace().next())
        .and_then(|uid| uid.parse::<u32>().ok())
        .ok_or_else(|| EngineError::Unavailable("provider status has no uid".into()))?;
    if real_uid != own_uid {
        return Err(EngineError::Unavailable(
            "secret service provider runs as another user".into(),
        ));
    }

    let comm = fs::read_to_string(proc_dir.join("comm"))
        .map_err(|e| EngineError::Unavailable(format!("failed to read provider comm: {e}")))?;
    let comm = comm.strip_suffix('\n').unwrap_or(&comm);
    let matches = allowed.iter().any(|name| {
        let name = name.as_bytes();
        &name[..name.len().min(TASK_COMM_MAX_BYTES)] == comm.as_bytes()
    });
    if matches {
        Ok(())
    } else {
        Err(EngineError::Unavailable(format!(
            "unexpected secret service provider '{comm}'"
        )))
    }
}

struct CachedSession {
    owner: String,
    connection: zbus::Connection,
    service: Arc<oo7::dbus::Service>,
    collections: BTreeMap<String, String>,
}

pub struct DbusSecretServiceTransport {
    bus_address: Option<String>,
    matcher: ProviderMatcher,
    lock_pool: Arc<CollectionLockPool>,
    state: AsyncMutex<Option<CachedSession>>,
}

impl DbusSecretServiceTransport {
    pub fn session(matcher: ProviderMatcher, lock_pool: Arc<CollectionLockPool>) -> Self {
        Self {
            bus_address: None,
            matcher,
            lock_pool,
            state: AsyncMutex::new(None),
        }
    }

    pub fn with_bus_address(
        bus_address: String,
        matcher: ProviderMatcher,
        lock_pool: Arc<CollectionLockPool>,
    ) -> Self {
        Self {
            bus_address: Some(bus_address),
            matcher,
            lock_pool,
            state: AsyncMutex::new(None),
        }
    }

    async fn build_connection(&self) -> Result<zbus::Connection, EngineError> {
        let builder = match &self.bus_address {
            Some(addr) => zbus::connection::Builder::address(addr.as_str()),
            None => zbus::connection::Builder::session(),
        };
        builder
            .method_timeout(Duration::from_secs(30))
            .build()
            .await
            .map_err(|e| EngineError::Unavailable(format!("dbus connection failed: {e}")))
    }

    async fn current_owner(cnx: &zbus::Connection) -> Result<String, EngineError> {
        let proxy = zbus::fdo::DBusProxy::new(cnx)
            .await
            .map_err(|e| EngineError::Unavailable(format!("dbus proxy error: {e}")))?;
        let name = BusName::try_from("org.freedesktop.secrets").unwrap();
        let owner = proxy
            .get_name_owner(name)
            .await
            .map_err(|_| EngineError::Unavailable("org.freedesktop.secrets unavailable".into()))?;
        Ok(owner.to_string())
    }

    async fn invalidate(&self) {
        *self.state.lock().await = None;
    }

    async fn ensure_session_and_collection(
        &self,
        collection_selector: &str,
    ) -> Result<
        (
            String,
            Arc<oo7::dbus::Service>,
            oo7::dbus::Collection,
            String,
        ),
        EngineError,
    > {
        let mut guard = self.state.lock().await;
        let fresh_conn = match guard.as_ref() {
            Some(cached) => match Self::current_owner(&cached.connection).await {
                Ok(owner) if owner == cached.owner => None,
                _ => {
                    *guard = None;
                    Some(self.build_connection().await?)
                }
            },
            None => Some(self.build_connection().await?),
        };

        if let Some(cnx) = fresh_conn {
            let owner = Self::current_owner(&cnx).await?;
            self.matcher.verify(&cnx, &owner).await?;
            // Never fall back to Service::new() or plain_with_connection(): encrypted DH sessions only.
            let service = oo7::dbus::Service::encrypted_with_connection(&cnx)
                .await
                .map_err(|e| {
                    EngineError::Unavailable(format!(
                        "encrypted secret service session failed: {e}"
                    ))
                })?;
            *guard = Some(CachedSession {
                owner,
                connection: cnx,
                service: Arc::new(service),
                collections: BTreeMap::new(),
            });
        }

        let cached = guard.as_mut().unwrap();
        let owner = cached.owner.clone();
        let service = Arc::clone(&cached.service);
        let col = resolve_collection(&service, collection_selector).await?;
        let path = col.path().to_string();
        cached
            .collections
            .insert(collection_selector.to_string(), path.clone());
        Ok((owner, service, col, path))
    }

    async fn unlock_if_needed(
        &self,
        col: &oo7::dbus::Collection,
        unlock_timeout: Duration,
    ) -> Result<(), EngineError> {
        let locked = col.is_locked().await.map_err(map_oo7_read_err)?;
        if !locked {
            return Ok(());
        }
        match tokio::time::timeout(unlock_timeout, col.unlock(None)).await {
            Ok(Ok(())) => {
                if col.is_locked().await.unwrap_or(true) {
                    Err(EngineError::KeystoreLocked(
                        "collection remained locked after unlock".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            Ok(Err(oo7::dbus::Error::Dismissed)) => Err(EngineError::KeystoreLocked(
                "unlock prompt dismissed".into(),
            )),
            Ok(Err(e)) => Err(EngineError::KeystoreLocked(format!("unlock failed: {e}"))),
            Err(_) => Err(EngineError::KeystoreLocked(
                "unlock prompt timed out".into(),
            )),
        }
    }

    async fn find_item(
        col: &oo7::dbus::Collection,
        item_id: &str,
    ) -> Result<oo7::dbus::Item, EngineError> {
        let items = col.items().await.map_err(map_oo7_read_err)?;
        items
            .into_iter()
            .find(|item| item.path().as_str() == item_id)
            .ok_or_else(|| EngineError::NotFound("secret item not found".into()))
    }

    async fn list_items_once(
        &self,
        collection: &str,
        unlock_timeout: Duration,
    ) -> Result<Vec<RawSecretItem>, EngineError> {
        let (_, _, col, _) = self.ensure_session_and_collection(collection).await?;
        self.unlock_if_needed(&col, unlock_timeout).await?;
        let items = col.items().await.map_err(map_oo7_read_err)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let label = item.label().await.map_err(map_oo7_read_err)?;
            let attrs = item
                .attributes()
                .await
                .map_err(map_oo7_read_err)?
                .into_iter()
                .collect();
            out.push(RawSecretItem {
                id: item.path().to_string(),
                label,
                attributes: attrs,
            });
        }
        Ok(out)
    }

    async fn get_secret_once(
        &self,
        collection: &str,
        item_id: &str,
        unlock_timeout: Duration,
    ) -> Result<SecretValue, EngineError> {
        let (_, _, col, _) = self.ensure_session_and_collection(collection).await?;
        self.unlock_if_needed(&col, unlock_timeout).await?;
        let item = Self::find_item(&col, item_id).await?;
        let secret = item.secret().await.map_err(map_oo7_read_err)?;
        let text = std::str::from_utf8(secret.as_bytes())
            .map_err(|_| EngineError::Unsupported("secret payload is not valid UTF-8".into()))?;
        Ok(SecretValue::new(text))
    }
}

async fn resolve_collection(
    service: &oo7::dbus::Service,
    selector: &str,
) -> Result<oo7::dbus::Collection, EngineError> {
    if selector == oo7::dbus::Service::DEFAULT_COLLECTION {
        return service
            .with_alias(selector)
            .await
            .map_err(map_oo7_read_err)?
            .ok_or_else(|| EngineError::Unavailable("default collection not found".into()));
    }
    if selector.starts_with('/') {
        let cols = service.collections().await.map_err(map_oo7_read_err)?;
        return cols
            .into_iter()
            .find(|c| c.path().as_str() == selector)
            .ok_or_else(|| EngineError::Unavailable("configured collection path missing".into()));
    }
    if let Some(col) = service
        .with_alias(selector)
        .await
        .map_err(map_oo7_read_err)?
    {
        return Ok(col);
    }
    let cols = service.collections().await.map_err(map_oo7_read_err)?;
    let mut matches = Vec::new();
    for col in cols {
        if col.label().await.map_err(map_oo7_read_err)? == selector {
            matches.push(col);
        }
    }
    match matches.len() {
        0 => Err(EngineError::Unavailable(
            "configured collection label not found".into(),
        )),
        1 => Ok(matches.pop().unwrap()),
        _ => Err(EngineError::Ambiguous(
            "multiple collections share configured label".into(),
        )),
    }
}

fn map_oo7_read_err(err: oo7::dbus::Error) -> EngineError {
    match err {
        oo7::dbus::Error::Service(oo7::dbus::ServiceError::IsLocked(_))
        | oo7::dbus::Error::Dismissed => EngineError::KeystoreLocked("keystore is locked".into()),
        oo7::dbus::Error::Deleted
        | oo7::dbus::Error::Service(oo7::dbus::ServiceError::NoSuchObject(_)) => {
            EngineError::NotFound("secret object not found".into())
        }
        other => EngineError::Unavailable(format!("secret service error: {other}")),
    }
}

impl SecretServiceTransport for DbusSecretServiceTransport {
    fn health(&self, collection: &str) -> BoxFuture<'_, EngineHealth> {
        let collection = collection.to_string();
        Box::pin(async move {
            match self.ensure_session_and_collection(&collection).await {
                Ok((_, _, col, _)) => match col.is_locked().await {
                    Ok(true) => EngineHealth::Locked,
                    Ok(false) => EngineHealth::Ready,
                    Err(_) => {
                        self.invalidate().await;
                        EngineHealth::Unavailable
                    }
                },
                Err(_) => EngineHealth::Unavailable,
            }
        })
    }

    fn list_items(
        &self,
        collection: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<Vec<RawSecretItem>, EngineError>> {
        let collection = collection.to_string();
        Box::pin(async move {
            match self.list_items_once(&collection, unlock_timeout).await {
                Ok(items) => Ok(items),
                Err(EngineError::KeystoreLocked(msg)) => Err(EngineError::KeystoreLocked(msg)),
                Err(EngineError::Ambiguous(msg)) => Err(EngineError::Ambiguous(msg)),
                Err(_) => {
                    self.invalidate().await;
                    self.list_items_once(&collection, unlock_timeout).await
                }
            }
        })
    }

    fn get_secret(
        &self,
        collection: &str,
        item_id: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            match self
                .get_secret_once(&collection, &item_id, unlock_timeout)
                .await
            {
                Ok(secret) => Ok(secret),
                Err(EngineError::NotFound(msg)) => Err(EngineError::NotFound(msg)),
                Err(EngineError::KeystoreLocked(msg)) => Err(EngineError::KeystoreLocked(msg)),
                Err(EngineError::Unsupported(msg)) => Err(EngineError::Unsupported(msg)),
                Err(_) => {
                    self.invalidate().await;
                    self.get_secret_once(&collection, &item_id, unlock_timeout)
                        .await
                }
            }
        })
    }

    fn create_item(
        &self,
        collection: &str,
        label: &str,
        attrs: BTreeMap<String, String>,
        secret: SecretValue,
        replace: bool,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<RawSecretItem, EngineError>> {
        let collection = collection.to_string();
        let label = label.to_string();
        Box::pin(async move {
            let (_, _, col, _) = self.ensure_session_and_collection(&collection).await?;
            self.unlock_if_needed(&col, unlock_timeout).await?;
            let item = match col
                .create_item(
                    &label,
                    &attrs,
                    oo7::Secret::text(secret.expose()),
                    replace,
                    None,
                )
                .await
            {
                Ok(item) => item,
                Err(e) => {
                    self.invalidate().await;
                    return Err(EngineError::OutcomeUnknown(format!(
                        "create item outcome unknown: {e}"
                    )));
                }
            };
            let id = item.path().to_string();
            Ok(RawSecretItem {
                id,
                label,
                attributes: attrs,
            })
        })
    }

    fn set_secret(
        &self,
        collection: &str,
        item_id: &str,
        secret: SecretValue,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let (_, _, col, _) = self.ensure_session_and_collection(&collection).await?;
            self.unlock_if_needed(&col, unlock_timeout).await?;
            let item = Self::find_item(&col, &item_id).await?;
            if let Err(e) = item.set_secret(oo7::Secret::text(secret.expose())).await {
                self.invalidate().await;
                return Err(EngineError::OutcomeUnknown(format!(
                    "set secret outcome unknown: {e}"
                )));
            }
            Ok(())
        })
    }

    fn set_attributes(
        &self,
        collection: &str,
        item_id: &str,
        attrs: BTreeMap<String, String>,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let (_, _, col, _) = self.ensure_session_and_collection(&collection).await?;
            self.unlock_if_needed(&col, unlock_timeout).await?;
            let item = Self::find_item(&col, &item_id).await?;
            if let Err(e) = item.set_attributes(&attrs).await {
                self.invalidate().await;
                return Err(EngineError::OutcomeUnknown(format!(
                    "set attributes outcome unknown: {e}"
                )));
            }
            Ok(())
        })
    }

    fn set_label(
        &self,
        collection: &str,
        item_id: &str,
        label: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        let label = label.to_string();
        Box::pin(async move {
            let (_, _, col, _) = self.ensure_session_and_collection(&collection).await?;
            self.unlock_if_needed(&col, unlock_timeout).await?;
            let item = Self::find_item(&col, &item_id).await?;
            if let Err(e) = item.set_label(&label).await {
                self.invalidate().await;
                return Err(EngineError::OutcomeUnknown(format!(
                    "set label outcome unknown: {e}"
                )));
            }
            Ok(())
        })
    }

    fn delete_item(
        &self,
        collection: &str,
        item_id: &str,
        unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let (_, _, col, _) = self.ensure_session_and_collection(&collection).await?;
            self.unlock_if_needed(&col, unlock_timeout).await?;
            let item = Self::find_item(&col, &item_id).await?;
            if let Err(e) = item.delete(None).await {
                self.invalidate().await;
                return Err(EngineError::OutcomeUnknown(format!(
                    "delete item outcome unknown: {e}"
                )));
            }
            Ok(())
        })
    }

    fn acquire_write_lock(
        &self,
        collection: &str,
    ) -> BoxFuture<'_, Result<OwnedMutexGuard<()>, EngineError>> {
        let collection = collection.to_string();
        Box::pin(async move {
            let (owner, _, _, path) = self.ensure_session_and_collection(&collection).await?;
            let lock = self.lock_pool.lock_for(&owner, &path);
            Ok(lock.lock_owned().await)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeCall {
    CreateItem { collection: String, replace: bool },
    SetSecret { collection: String, item_id: String },
    SetAttributes { collection: String, item_id: String },
    SetLabel { collection: String, item_id: String },
    DeleteItem { collection: String, item_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockBehavior {
    UnlockImmediately,
    Dismiss,
    Timeout,
}

#[derive(Default)]
struct FakeCollection {
    locked: bool,
    unlock_behavior: Option<UnlockBehavior>,
    items: BTreeMap<String, (RawSecretItem, SecretValue)>,
}

struct FakeState {
    available: bool,
    owner: String,
    expected_owner: Option<String>,
    next_id: u64,
    disconnect_after_next_write: bool,
    collections: BTreeMap<String, FakeCollection>,
    aliases: BTreeMap<String, String>,
    calls: Vec<FakeCall>,
}

pub struct FakeSecretServiceTransport {
    state: Mutex<FakeState>,
    lock_pool: Arc<CollectionLockPool>,
}

impl Default for FakeSecretServiceTransport {
    fn default() -> Self {
        Self::new(Arc::new(CollectionLockPool::default()))
    }
}

impl FakeSecretServiceTransport {
    pub fn new(lock_pool: Arc<CollectionLockPool>) -> Self {
        let mut collections = BTreeMap::new();
        collections.insert(
            "/org/freedesktop/secrets/collection/default".to_string(),
            FakeCollection::default(),
        );
        let mut aliases = BTreeMap::new();
        aliases.insert(
            "default".to_string(),
            "/org/freedesktop/secrets/collection/default".to_string(),
        );
        Self {
            state: Mutex::new(FakeState {
                available: true,
                owner: ":1.100".to_string(),
                expected_owner: None,
                next_id: 1,
                disconnect_after_next_write: false,
                collections,
                aliases,
                calls: Vec::new(),
            }),
            lock_pool,
        }
    }

    pub fn set_available(&self, available: bool) {
        self.state.lock().unwrap().available = available;
    }

    pub fn set_owner(&self, owner: impl Into<String>) {
        self.state.lock().unwrap().owner = owner.into();
    }

    pub fn set_expected_owner(&self, expected: Option<String>) {
        self.state.lock().unwrap().expected_owner = expected;
    }

    pub fn set_locked(&self, collection: &str, locked: bool, behavior: UnlockBehavior) {
        let mut st = self.state.lock().unwrap();
        let path = Self::resolve_path_locked(&st, collection).unwrap();
        let col = st.collections.get_mut(&path).unwrap();
        col.locked = locked;
        col.unlock_behavior = Some(behavior);
    }

    pub fn add_alias(&self, alias: impl Into<String>, path: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .aliases
            .insert(alias.into(), path.into());
    }

    pub fn seed_item(
        &self,
        collection: &str,
        label: impl Into<String>,
        attributes: BTreeMap<String, String>,
        secret: impl Into<String>,
    ) -> String {
        let mut st = self.state.lock().unwrap();
        let path = Self::resolve_path_locked(&st, collection).unwrap();
        let id = format!("{path}/item{}", st.next_id);
        st.next_id += 1;
        let item = RawSecretItem {
            id: id.clone(),
            label: label.into(),
            attributes,
        };
        st.collections
            .get_mut(&path)
            .unwrap()
            .items
            .insert(id.clone(), (item, SecretValue::new(secret.into())));
        id
    }

    pub fn disconnect_after_next_write(&self) {
        self.state.lock().unwrap().disconnect_after_next_write = true;
    }

    pub fn calls(&self) -> Vec<FakeCall> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn clear_calls(&self) {
        self.state.lock().unwrap().calls.clear();
    }

    fn check_owner_locked(st: &FakeState) -> Result<String, EngineError> {
        if !st.available {
            return Err(EngineError::Unavailable("provider unavailable".into()));
        }
        if let Some(expected) = &st.expected_owner
            && expected != &st.owner
        {
            return Err(EngineError::Unavailable("provider owner mismatch".into()));
        }
        Ok(st.owner.clone())
    }

    fn resolve_path_locked(st: &FakeState, selector: &str) -> Result<String, EngineError> {
        if let Some(path) = st.aliases.get(selector) {
            return Ok(path.clone());
        }
        if st.collections.contains_key(selector) {
            return Ok(selector.to_string());
        }
        Err(EngineError::Unavailable(format!(
            "collection '{selector}' not found"
        )))
    }

    fn ensure_unlocked_locked(col: &mut FakeCollection) -> Result<(), EngineError> {
        if !col.locked {
            return Ok(());
        }
        match col.unlock_behavior.unwrap_or(UnlockBehavior::Dismiss) {
            UnlockBehavior::UnlockImmediately => {
                col.locked = false;
                Ok(())
            }
            UnlockBehavior::Dismiss => Err(EngineError::KeystoreLocked("unlock dismissed".into())),
            UnlockBehavior::Timeout => Err(EngineError::KeystoreLocked("unlock timed out".into())),
        }
    }
}

impl SecretServiceTransport for FakeSecretServiceTransport {
    fn health(&self, collection: &str) -> BoxFuture<'_, EngineHealth> {
        let collection = collection.to_string();
        Box::pin(async move {
            let st = self.state.lock().unwrap();
            if Self::check_owner_locked(&st).is_err() {
                return EngineHealth::Unavailable;
            }
            let Ok(path) = Self::resolve_path_locked(&st, &collection) else {
                return EngineHealth::Unavailable;
            };
            match st.collections.get(&path) {
                Some(col) if col.locked => EngineHealth::Locked,
                Some(_) => EngineHealth::Ready,
                None => EngineHealth::Unavailable,
            }
        })
    }

    fn list_items(
        &self,
        collection: &str,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<Vec<RawSecretItem>, EngineError>> {
        let collection = collection.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            Ok(col.items.values().map(|(meta, _)| meta.clone()).collect())
        })
    }

    fn get_secret(
        &self,
        collection: &str,
        item_id: &str,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            col.items
                .get(&item_id)
                .map(|(_, secret)| secret.clone())
                .ok_or_else(|| EngineError::NotFound("item missing".into()))
        })
    }

    fn create_item(
        &self,
        collection: &str,
        label: &str,
        attrs: BTreeMap<String, String>,
        secret: SecretValue,
        replace: bool,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<RawSecretItem, EngineError>> {
        let collection = collection.to_string();
        let label = label.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let id_num = st.next_id;
            st.next_id += 1;
            let drop_reply = std::mem::take(&mut st.disconnect_after_next_write);
            st.calls.push(FakeCall::CreateItem {
                collection: path.clone(),
                replace,
            });
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            // Intentionally permit duplicate attribute maps when replace == false, matching real providers.
            if replace
                && let Some(existing_id) = col
                    .items
                    .iter()
                    .find(|(_, (item, _))| item.attributes == attrs)
                    .map(|(k, _)| k.clone())
            {
                col.items.remove(&existing_id);
            }
            let id = format!("{path}/item{id_num}");
            let raw = RawSecretItem {
                id: id.clone(),
                label,
                attributes: attrs,
            };
            col.items.insert(id, (raw.clone(), secret));
            if drop_reply {
                return Err(EngineError::OutcomeUnknown(
                    "provider disconnected after create".into(),
                ));
            }
            Ok(raw)
        })
    }

    fn set_secret(
        &self,
        collection: &str,
        item_id: &str,
        secret: SecretValue,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let drop_reply = std::mem::take(&mut st.disconnect_after_next_write);
            st.calls.push(FakeCall::SetSecret {
                collection: path.clone(),
                item_id: item_id.clone(),
            });
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            let entry = col
                .items
                .get_mut(&item_id)
                .ok_or_else(|| EngineError::NotFound("item missing".into()))?;
            entry.1 = secret;
            if drop_reply {
                return Err(EngineError::OutcomeUnknown("lost reply".into()));
            }
            Ok(())
        })
    }

    fn set_attributes(
        &self,
        collection: &str,
        item_id: &str,
        attrs: BTreeMap<String, String>,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let drop_reply = std::mem::take(&mut st.disconnect_after_next_write);
            st.calls.push(FakeCall::SetAttributes {
                collection: path.clone(),
                item_id: item_id.clone(),
            });
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            let entry = col
                .items
                .get_mut(&item_id)
                .ok_or_else(|| EngineError::NotFound("item missing".into()))?;
            entry.0.attributes = attrs;
            if drop_reply {
                return Err(EngineError::OutcomeUnknown("lost reply".into()));
            }
            Ok(())
        })
    }

    fn set_label(
        &self,
        collection: &str,
        item_id: &str,
        label: &str,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        let label = label.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            st.calls.push(FakeCall::SetLabel {
                collection: path.clone(),
                item_id: item_id.clone(),
            });
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            let entry = col
                .items
                .get_mut(&item_id)
                .ok_or_else(|| EngineError::NotFound("item missing".into()))?;
            entry.0.label = label;
            Ok(())
        })
    }

    fn delete_item(
        &self,
        collection: &str,
        item_id: &str,
        _unlock_timeout: Duration,
    ) -> BoxFuture<'_, Result<(), EngineError>> {
        let collection = collection.to_string();
        let item_id = item_id.to_string();
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            Self::check_owner_locked(&st)?;
            let path = Self::resolve_path_locked(&st, &collection)?;
            let drop_reply = std::mem::take(&mut st.disconnect_after_next_write);
            st.calls.push(FakeCall::DeleteItem {
                collection: path.clone(),
                item_id: item_id.clone(),
            });
            let col = st.collections.get_mut(&path).unwrap();
            Self::ensure_unlocked_locked(col)?;
            col.items
                .remove(&item_id)
                .ok_or_else(|| EngineError::NotFound("item missing".into()))?;
            if drop_reply {
                return Err(EngineError::OutcomeUnknown("lost reply".into()));
            }
            Ok(())
        })
    }

    fn acquire_write_lock(
        &self,
        collection: &str,
    ) -> BoxFuture<'_, Result<OwnedMutexGuard<()>, EngineError>> {
        let collection = collection.to_string();
        Box::pin(async move {
            let (owner, path) = {
                let st = self.state.lock().unwrap();
                let owner = Self::check_owner_locked(&st)?;
                let path = Self::resolve_path_locked(&st, &collection)?;
                (owner, path)
            };
            let lock = self.lock_pool.lock_for(&owner, &path);
            Ok(lock.lock_owned().await)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{
        CollectionLockPool, FakeSecretServiceTransport, SecretServiceTransport, UnlockBehavior,
    };
    use crate::kernel::{EngineError, EngineHealth, SecretValue};

    fn fake_proc_dir(uid: u32, comm: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("status"),
            format!("Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        std::fs::write(dir.path().join("comm"), format!("{comm}\n")).unwrap();
        dir
    }

    fn allowed(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn non_dumpable_provider_with_same_uid_and_allowed_comm_is_accepted() {
        let dir = fake_proc_dir(1000, "keepassxc");
        super::verify_non_dumpable_provider(dir.path(), &allowed(&["keepassxc"]), 1000).unwrap();
    }

    #[test]
    fn non_dumpable_provider_with_foreign_comm_is_rejected() {
        let dir = fake_proc_dir(1000, "evil");
        let err = super::verify_non_dumpable_provider(dir.path(), &allowed(&["keepassxc"]), 1000)
            .unwrap_err();
        assert!(matches!(err, EngineError::Unavailable(_)));
    }

    #[test]
    fn non_dumpable_provider_under_another_uid_is_rejected() {
        let dir = fake_proc_dir(1001, "keepassxc");
        let err = super::verify_non_dumpable_provider(dir.path(), &allowed(&["keepassxc"]), 1000)
            .unwrap_err();
        assert!(matches!(err, EngineError::Unavailable(_)));
    }

    #[test]
    fn non_dumpable_provider_with_unreadable_procfs_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let err = super::verify_non_dumpable_provider(dir.path(), &allowed(&["keepassxc"]), 1000)
            .unwrap_err();
        assert!(matches!(err, EngineError::Unavailable(_)));
    }

    #[test]
    fn non_dumpable_provider_names_compare_at_kernel_comm_limit() {
        let dir = fake_proc_dir(1000, "gnome-keyring-d");
        super::verify_non_dumpable_provider(dir.path(), &allowed(&["gnome-keyring-daemon"]), 1000)
            .unwrap();

        let prefix_only = fake_proc_dir(1000, "gnome");
        assert!(
            super::verify_non_dumpable_provider(
                prefix_only.path(),
                &allowed(&["gnome-keyring-daemon"]),
                1000,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn collection_lookup_and_locked_states() {
        let transport = FakeSecretServiceTransport::default();
        assert_eq!(transport.health("default").await, EngineHealth::Ready);
        assert_eq!(transport.health("missing").await, EngineHealth::Unavailable);

        transport.set_locked("default", true, UnlockBehavior::Dismiss);
        assert_eq!(transport.health("default").await, EngineHealth::Locked);
        let err = transport
            .list_items("default", Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::KeystoreLocked(_)));

        transport.set_locked("default", true, UnlockBehavior::UnlockImmediately);
        assert!(
            transport
                .list_items("default", Duration::from_secs(1))
                .await
                .is_ok()
        );
        assert_eq!(transport.health("default").await, EngineHealth::Ready);
    }

    #[tokio::test]
    async fn fake_allows_duplicates_on_replace_false_and_shares_alias_lock() {
        let pool = Arc::new(CollectionLockPool::default());
        let transport = Arc::new(FakeSecretServiceTransport::new(pool));
        transport.add_alias("alias1", "/org/freedesktop/secrets/collection/default");

        let mut attrs = BTreeMap::new();
        attrs.insert("kkeeper_path".into(), "dup/key".into());
        transport
            .create_item(
                "default",
                "k",
                attrs.clone(),
                SecretValue::new("v1"),
                false,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        transport
            .create_item(
                "default",
                "k",
                attrs,
                SecretValue::new("v2"),
                false,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(
            transport
                .list_items("default", Duration::from_secs(1))
                .await
                .unwrap()
                .len(),
            2
        );

        let g1 = transport.acquire_write_lock("default").await.unwrap();
        let t2 = Arc::clone(&transport);
        let h = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_millis(50), t2.acquire_write_lock("alias1")).await
        });
        assert!(h.await.unwrap().is_err());
        drop(g1);
        assert!(transport.acquire_write_lock("alias1").await.is_ok());
    }
}
