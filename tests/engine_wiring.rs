use std::fs;
use std::sync::Arc;

use kkeeper::config::load_config_from_str;
use kkeeper::daemon::{DaemonCore, SdNotify};
use kkeeper::engine::secret_service::SecretServiceTransport;
use kkeeper::engine::{
    CollectionLockPool, DbusSecretServiceTransport, ProviderMatcher,
    register_builtin_engine_factories,
};
use kkeeper::kernel::{EngineHealth, Factories, Registry};
use tempfile::tempdir;

#[tokio::test]
async fn registers_both_engines_lazily_without_dbus_and_rejects_unknown_type() {
    let mut factories = Factories::default();
    register_builtin_engine_factories(&mut factories).unwrap();

    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
[daemon]
runtime_dir = "{}"
state_dir = "{}"

[engines.keepassxc]
type = "keepassxc"
collection = "default"
strip_group_prefix = "Agents"

[engines.gnome]
type = "gnome"
collection = "default"
schema = "org.kkeeper.Secret"
"#,
            dir.path().join("run").display(),
            dir.path().join("state").display()
        ),
    )
    .unwrap();

    // DaemonCore::start never connects to D-Bus lazily.
    let core = DaemonCore::start(&cfg_path, &factories, SdNotify::from_raw(None, None)).unwrap();
    assert!(core.registry.engine("keepassxc").is_some());
    assert!(core.registry.engine("gnome").is_some());
    core.shutdown_cleanup();

    let missing_bus = DbusSecretServiceTransport::with_bus_address(
        format!("unix:path={}", dir.path().join("no-bus.sock").display()),
        ProviderMatcher::AnyForTest,
        Arc::new(CollectionLockPool::default()),
    );
    assert_eq!(
        missing_bus.health("default").await,
        EngineHealth::Unavailable
    );

    let bad = load_config_from_str(
        r#"
[engines.bad]
type = "vault"
"#,
        &[],
    );
    assert!(bad.is_err());

    let cfg = load_config_from_str(
        r#"
[engines.kp]
type = "keepassxc"
"#,
        &[],
    )
    .unwrap();
    let empty = Factories::default();
    assert!(Registry::build(&cfg, &empty).is_err());
}
