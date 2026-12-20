pub mod generator;
pub mod gnome;
pub mod keepassxc;
pub mod secret_service;

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::config::EngineConfig;
use crate::kernel::{EngineError, Factories, RegistryError};

pub use secret_service::{CollectionLockPool, DbusSecretServiceTransport, ProviderMatcher};

pub const RESERVED_ATTR_NAMES: &[&str] = &[
    "notes",
    "note",
    "totp",
    "otp",
    "totp_seed",
    "otpauth",
    "secret",
    "password",
    "passwd",
    "pass",
    "username",
    "user",
    "url",
    "title",
    "label",
    "path",
    "uuid",
    "kkeeper_path",
    "xdg:schema",
    "xdg:content-type",
    "schema",
];

pub fn is_reserved_attr_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESERVED_ATTR_NAMES.contains(&lower.as_str())
        || lower.starts_with("kph:")
        || lower.starts_with("kp2a:")
}

pub fn validate_custom_attributes(attrs: &BTreeMap<String, String>) -> Result<(), EngineError> {
    for key in attrs.keys() {
        if key.is_empty() || is_reserved_attr_name(key) {
            return Err(EngineError::InvalidInput(
                "attribute name is reserved or forbidden".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn is_sensitive_provider_attr_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "notes" | "note" | "totp" | "otp" | "totp_seed" | "otpauth"
    )
}

pub fn has_sensitive_provider_attrs(attrs: &BTreeMap<String, String>) -> bool {
    attrs
        .iter()
        .any(|(k, v)| is_sensitive_provider_attr_name(k) && !v.is_empty())
}

pub fn is_valid_totp_code(value: &str) -> bool {
    let trimmed = value.trim();
    (6..=8).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit())
}

pub fn register_builtin_engine_factories(factories: &mut Factories) -> Result<(), RegistryError> {
    let lock_pool = Arc::new(CollectionLockPool::default());

    let kp_pool = Arc::clone(&lock_pool);
    factories.register_engine(
        "keepassxc",
        Arc::new(move |id, cfg| match cfg {
            EngineConfig::Keepassxc(c) => {
                let transport = Arc::new(DbusSecretServiceTransport::session(
                    ProviderMatcher::exe_basenames(["keepassxc", "keepassxc-app"]),
                    Arc::clone(&kp_pool),
                ));
                Ok(Arc::new(keepassxc::KeePassXcEngine::new(
                    id.to_string(),
                    c.clone(),
                    transport,
                )))
            }
            _ => Err("engine config type mismatch for keepassxc".to_string()),
        }),
    )?;

    let gnome_pool = Arc::clone(&lock_pool);
    factories.register_engine(
        "gnome",
        Arc::new(move |id, cfg| match cfg {
            EngineConfig::Gnome(c) => {
                let transport = Arc::new(DbusSecretServiceTransport::session(
                    ProviderMatcher::exe_basenames(["gnome-keyring-daemon"]),
                    Arc::clone(&gnome_pool),
                ));
                Ok(Arc::new(gnome::GnomeKeyringEngine::new(
                    id.to_string(),
                    c.clone(),
                    transport,
                )))
            }
            _ => Err("engine config type mismatch for gnome".to_string()),
        }),
    )?;

    Ok(())
}
