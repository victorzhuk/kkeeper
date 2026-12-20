use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::config::KeepassxcConfig;
use crate::engine::secret_service::{RawSecretItem, SecretServiceTransport};
use crate::engine::{
    generator, has_sensitive_provider_attrs, is_reserved_attr_name,
    is_sensitive_provider_attr_name, is_valid_totp_code, validate_custom_attributes,
};
use crate::kernel::{
    BoxFuture, CreateSecretInput, EngineError, EngineHealth, FieldSelector, GenerateSpec,
    GeneratedKeyInfo, KeyMetadata, KeystoreEngine, SecretValue, UpdateSecretInput,
    validate_key_path,
};
use crate::policy::compile_single_globset;

pub struct KeePassXcEngine {
    id: String,
    cfg: KeepassxcConfig,
    transport: Arc<dyn SecretServiceTransport>,
}

impl KeePassXcEngine {
    pub fn new(
        id: String,
        cfg: KeepassxcConfig,
        transport: Arc<dyn SecretServiceTransport>,
    ) -> Self {
        Self { id, cfg, transport }
    }

    fn unlock_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.unlock_timeout_secs)
    }

    fn is_recycled(&self, attrs: &BTreeMap<String, String>) -> bool {
        let Some(path) = attrs.get("Path") else {
            return false;
        };
        let prefix = self.cfg.recycle_bin_prefix.trim_end_matches('/');
        if prefix.is_empty() {
            return false;
        }
        let norm_path = if path.starts_with('/') {
            path.as_str()
        } else {
            return path.starts_with(prefix.trim_start_matches('/'));
        };
        norm_path == prefix || norm_path.starts_with(&format!("{prefix}/"))
    }

    fn logical_path(&self, item: &RawSecretItem) -> Option<String> {
        // Recycle Bin exclusion always runs before kkeeper_path overrides.
        if self.is_recycled(&item.attributes) {
            return None;
        }
        if let Some(p) = item
            .attributes
            .get("kkeeper_path")
            .filter(|s| !s.is_empty())
        {
            return Some(p.clone());
        }
        if let Some(raw_path) = item.attributes.get("Path").filter(|s| !s.is_empty()) {
            let trimmed = raw_path.trim_start_matches('/');
            let stripped = if let Some(prefix) = &self.cfg.strip_group_prefix {
                let p = prefix.trim_matches('/');
                if !p.is_empty() {
                    trimmed.strip_prefix(&format!("{p}/")).unwrap_or(trimmed)
                } else {
                    trimmed
                }
            } else {
                trimmed
            };
            if !stripped.is_empty() {
                return Some(stripped.to_string());
            }
            return None;
        }
        if let Some(title) = item.attributes.get("Title").filter(|s| !s.is_empty())
            && !title.contains('/')
        {
            return Some(title.clone());
        }
        None
    }

    fn to_metadata(&self, key_path: String, item: &RawSecretItem) -> KeyMetadata {
        let mut attr_names: Vec<String> = item
            .attributes
            .keys()
            .filter(|k| {
                !is_sensitive_provider_attr_name(k)
                    && !matches!(
                        k.as_str(),
                        "Title" | "UserName" | "URL" | "Path" | "Uuid" | "kkeeper_path"
                    )
            })
            .cloned()
            .collect();
        attr_names.sort();

        KeyMetadata {
            reference: format!("kk://{}/{key_path}", self.id),
            key_path,
            label: item.attributes.get("Title").cloned().or_else(|| {
                if item.label.is_empty() {
                    None
                } else {
                    Some(item.label.clone())
                }
            }),
            username: item.attributes.get("UserName").cloned(),
            url: item.attributes.get("URL").cloned(),
            uuid: item.attributes.get("Uuid").cloned(),
            attr_names,
        }
    }

    fn find_matches<'a>(
        &self,
        items: &'a [RawSecretItem],
        key_path: &str,
    ) -> Vec<&'a RawSecretItem> {
        items
            .iter()
            .filter(|item| self.logical_path(item).as_deref() == Some(key_path))
            .collect()
    }

    fn find_unique<'a>(
        &self,
        items: &'a [RawSecretItem],
        key_path: &str,
    ) -> Result<&'a RawSecretItem, EngineError> {
        let matches = self.find_matches(items, key_path);
        match matches.len() {
            0 => Err(EngineError::NotFound(format!("key '{key_path}' not found"))),
            1 => Ok(matches[0]),
            _ => Err(EngineError::Ambiguous(format!(
                "multiple entries resolve to key '{key_path}'"
            ))),
        }
    }
}

impl KeystoreEngine for KeePassXcEngine {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &str {
        "keepassxc"
    }

    fn health(&self) -> BoxFuture<'_, EngineHealth> {
        self.transport.health(&self.cfg.collection)
    }

    fn list(&self, pattern: Option<&str>) -> BoxFuture<'_, Result<Vec<KeyMetadata>, EngineError>> {
        let pattern = pattern.map(str::to_string);
        Box::pin(async move {
            let matcher = match pattern.as_deref() {
                Some(p) if !p.is_empty() => {
                    Some(compile_single_globset(p).map_err(EngineError::InvalidInput)?)
                }
                _ => None,
            };
            let items = self
                .transport
                .list_items(&self.cfg.collection, self.unlock_timeout())
                .await?;
            let mut out = Vec::new();
            for item in &items {
                let Some(path) = self.logical_path(item) else {
                    continue;
                };
                if matcher.as_ref().is_some_and(|m| !m.is_match(&path)) {
                    continue;
                }
                out.push(self.to_metadata(path, item));
            }
            Ok(out)
        })
    }

    fn get(
        &self,
        key_path: &str,
        field: &FieldSelector,
    ) -> BoxFuture<'_, Result<SecretValue, EngineError>> {
        let key_path = key_path.to_string();
        let field = field.clone();
        Box::pin(async move {
            validate_key_path(&key_path)?;
            if let FieldSelector::Attr(name) = &field
                && is_reserved_attr_name(name)
            {
                return Err(EngineError::InvalidInput(
                    "attribute name is reserved or forbidden".to_string(),
                ));
            }
            let items = self
                .transport
                .list_items(&self.cfg.collection, self.unlock_timeout())
                .await?;
            let item = self.find_unique(&items, &key_path)?;
            match field {
                FieldSelector::Secret => {
                    self.transport
                        .get_secret(&self.cfg.collection, &item.id, self.unlock_timeout())
                        .await
                }
                FieldSelector::Username => item
                    .attributes
                    .get("UserName")
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("username field not found".into())),
                FieldSelector::Url => item
                    .attributes
                    .get("URL")
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("url field not found".into())),
                FieldSelector::Notes => item
                    .attributes
                    .get("Notes")
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("notes field not found".into())),
                FieldSelector::Totp => {
                    let raw = item
                        .attributes
                        .get("TOTP")
                        .ok_or_else(|| EngineError::NotFound("totp field not found".into()))?;
                    if !is_valid_totp_code(raw) {
                        return Err(EngineError::Unsupported(
                            "provider did not supply a current TOTP code".into(),
                        ));
                    }
                    Ok(SecretValue::new(raw.trim()))
                }
                FieldSelector::Attr(name) => item
                    .attributes
                    .get(&name)
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("custom attribute not found".into())),
            }
        })
    }

    fn create(&self, input: CreateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
        Box::pin(async move {
            validate_key_path(&input.key_path)?;
            validate_custom_attributes(&input.attributes)?;

            let _guard = self
                .transport
                .acquire_write_lock(&self.cfg.collection)
                .await?;
            let items = self
                .transport
                .list_items(&self.cfg.collection, self.unlock_timeout())
                .await?;
            if !self.find_matches(&items, &input.key_path).is_empty() {
                return Err(EngineError::AlreadyExists(format!(
                    "key '{}' already exists",
                    input.key_path
                )));
            }

            let title = input
                .key_path
                .rsplit('/')
                .next()
                .unwrap_or(&input.key_path)
                .to_string();
            let mut attrs = input.attributes;
            attrs.insert("kkeeper_path".to_string(), input.key_path.clone());
            attrs.insert("Title".to_string(), title.clone());
            if let Some(username) = input.username {
                attrs.insert("UserName".to_string(), username);
            }
            if let Some(url) = input.url {
                attrs.insert("URL".to_string(), url);
            }

            let created = self
                .transport
                .create_item(
                    &self.cfg.collection,
                    &title,
                    attrs,
                    input.secret,
                    false,
                    self.unlock_timeout(),
                )
                .await?;
            Ok(self.to_metadata(input.key_path, &created))
        })
    }

    fn generate(&self, spec: GenerateSpec) -> BoxFuture<'_, Result<GeneratedKeyInfo, EngineError>> {
        Box::pin(async move {
            validate_key_path(&spec.key_path)?;
            validate_custom_attributes(&spec.attributes)?;
            let secret = generator::generate_secret(spec.charset, spec.length)?;
            let info = GeneratedKeyInfo {
                reference: format!("kk://{}/{}", self.id, spec.key_path),
                engine: self.id.clone(),
                key_path: spec.key_path.clone(),
                length: spec.length,
                charset: spec.charset,
            };
            self.create(CreateSecretInput {
                key_path: spec.key_path,
                secret,
                username: spec.username,
                url: spec.url,
                attributes: spec.attributes,
            })
            .await?;
            Ok(info)
        })
    }

    fn update(&self, input: UpdateSecretInput) -> BoxFuture<'_, Result<KeyMetadata, EngineError>> {
        Box::pin(async move {
            validate_key_path(&input.key_path)?;
            validate_custom_attributes(&input.attributes)?;
            let has_meta_change = input.username.is_some()
                || input.url.is_some()
                || input.label.is_some()
                || !input.attributes.is_empty();
            if input.secret.is_none() && !has_meta_change {
                return Err(EngineError::InvalidInput("update patch is empty".into()));
            }

            let _guard = self
                .transport
                .acquire_write_lock(&self.cfg.collection)
                .await?;
            let items = self
                .transport
                .list_items(&self.cfg.collection, self.unlock_timeout())
                .await?;
            let existing = self.find_unique(&items, &input.key_path)?.clone();

            // Never rewrite an attribute map containing existing Notes or TOTP fields.
            if has_meta_change && has_sensitive_provider_attrs(&existing.attributes) {
                return Err(EngineError::Unsupported(
                    "cannot patch metadata on an item with existing sensitive provider fields"
                        .into(),
                ));
            }

            let mut updated_item = existing.clone();
            let mut secret_written = false;

            if let Some(secret) = input.secret {
                self.transport
                    .set_secret(
                        &self.cfg.collection,
                        &existing.id,
                        secret,
                        self.unlock_timeout(),
                    )
                    .await?;
                secret_written = true;
            }

            if input.username.is_some() || input.url.is_some() || !input.attributes.is_empty() {
                let mut merged = existing.attributes.clone();
                merged.insert("kkeeper_path".to_string(), input.key_path.clone());
                if let Some(u) = input.username {
                    merged.insert("UserName".to_string(), u);
                }
                if let Some(url) = input.url {
                    merged.insert("URL".to_string(), url);
                }
                for (k, v) in input.attributes {
                    merged.insert(k, v);
                }
                if let Err(e) = self
                    .transport
                    .set_attributes(
                        &self.cfg.collection,
                        &existing.id,
                        merged.clone(),
                        self.unlock_timeout(),
                    )
                    .await
                {
                    if secret_written {
                        return Err(EngineError::OutcomeUnknown(format!(
                            "partial update after secret write: {e}"
                        )));
                    }
                    return Err(e);
                }
                updated_item.attributes = merged;
            }

            if let Some(label) = input.label {
                if let Err(e) = self
                    .transport
                    .set_label(
                        &self.cfg.collection,
                        &existing.id,
                        &label,
                        self.unlock_timeout(),
                    )
                    .await
                {
                    return Err(EngineError::OutcomeUnknown(format!(
                        "partial update after prior writes: {e}"
                    )));
                }
                updated_item.label = label;
            }

            Ok(self.to_metadata(input.key_path, &updated_item))
        })
    }

    fn delete(&self, key_path: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let key_path = key_path.to_string();
        Box::pin(async move {
            validate_key_path(&key_path)?;
            let _guard = self
                .transport
                .acquire_write_lock(&self.cfg.collection)
                .await?;
            let items = self
                .transport
                .list_items(&self.cfg.collection, self.unlock_timeout())
                .await?;
            let existing = self.find_unique(&items, &key_path)?;
            self.transport
                .delete_item(&self.cfg.collection, &existing.id, self.unlock_timeout())
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::KeePassXcEngine;
    use crate::config::KeepassxcConfig;
    use crate::engine::secret_service::{FakeCall, FakeSecretServiceTransport};
    use crate::kernel::{
        CharsetPreset, CreateSecretInput, EngineError, FieldSelector, GenerateSpec, KeystoreEngine,
        SecretValue, UpdateSecretInput,
    };

    fn engine(transport: Arc<FakeSecretServiceTransport>) -> KeePassXcEngine {
        KeePassXcEngine::new(
            "keepassxc".into(),
            KeepassxcConfig {
                collection: "default".into(),
                strip_group_prefix: Some("Agents".into()),
                recycle_bin_prefix: "/Recycle Bin/".into(),
                unlock_timeout_secs: 5,
            },
            transport,
        )
    }

    #[tokio::test]
    async fn path_mapping_title_fallback_and_recycle_bin_exclusion() {
        let t = Arc::new(FakeSecretServiceTransport::default());
        let mut a1 = BTreeMap::new();
        a1.insert("Path".into(), "/Agents/work/github/token".into());
        a1.insert("UserName".into(), "ci".into());
        a1.insert("Notes".into(), "secret-note".into());
        a1.insert("TOTP".into(), "123456".into());
        t.seed_item("default", "token", a1, "pw1");

        let mut a2 = BTreeMap::new();
        a2.insert("Path".into(), "/Recycle Bin/work/deleted".into());
        a2.insert("kkeeper_path".into(), "work/deleted".into());
        t.seed_item("default", "deleted", a2, "pw2");

        let mut a3 = BTreeMap::new();
        a3.insert("Title".into(), "token".into());
        a3.insert("Path".into(), "/Agents/a/token".into());
        t.seed_item("default", "token", a3, "pw3");

        let mut a4 = BTreeMap::new();
        a4.insert("Title".into(), "token".into());
        a4.insert("Path".into(), "/Agents/b/token".into());
        t.seed_item("default", "token", a4, "pw4");

        let e = engine(t);
        let listed = e.list(Some("work/**")).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key_path, "work/github/token");
        assert_eq!(listed[0].username.as_deref(), Some("ci"));
        assert!(listed[0].attr_names.is_empty());

        assert_eq!(
            e.get("work/github/token", &FieldSelector::Username)
                .await
                .unwrap()
                .expose(),
            "ci"
        );
        assert_eq!(
            e.get("work/github/token", &FieldSelector::Totp)
                .await
                .unwrap()
                .expose(),
            "123456"
        );
        assert!(matches!(
            e.get("work/deleted", &FieldSelector::Secret).await,
            Err(EngineError::NotFound(_))
        ));
        assert!(matches!(
            e.get("work/other/token", &FieldSelector::Secret).await,
            Err(EngineError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn rejects_totp_seed_forbidden_attrs_and_unsafe_metadata_patch() {
        let t = Arc::new(FakeSecretServiceTransport::default());
        let mut a = BTreeMap::new();
        a.insert("kkeeper_path".into(), "app/mfa".into());
        a.insert("Notes".into(), "private-note".into());
        a.insert(
            "TOTP".into(),
            "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP".into(),
        );
        t.seed_item("default", "mfa", a, "old-pw");

        let e = engine(Arc::clone(&t));
        assert!(matches!(
            e.get("app/mfa", &FieldSelector::Totp).await,
            Err(EngineError::Unsupported(_))
        ));

        t.clear_calls();
        e.update(UpdateSecretInput {
            key_path: "app/mfa".into(),
            secret: Some(SecretValue::new("new-pw")),
            username: None,
            url: None,
            label: None,
            attributes: BTreeMap::new(),
        })
        .await
        .unwrap();
        assert_eq!(t.calls().len(), 1);
        assert!(matches!(t.calls()[0], FakeCall::SetSecret { .. }));

        t.clear_calls();
        let err = e
            .update(UpdateSecretInput {
                key_path: "app/mfa".into(),
                secret: Some(SecretValue::new("newer-pw")),
                username: Some("bot".into()),
                url: None,
                label: None,
                attributes: BTreeMap::new(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::Unsupported(_)));
        assert!(t.calls().is_empty());

        let mut bad = BTreeMap::new();
        bad.insert("kkeeper_path".into(), "escape".into());
        assert!(matches!(
            e.create(CreateSecretInput {
                key_path: "app/new".into(),
                secret: SecretValue::new("pw"),
                username: None,
                url: None,
                attributes: bad,
            })
            .await,
            Err(EngineError::InvalidInput(_))
        ));
    }

    #[tokio::test]
    async fn create_only_generate_and_ambiguous_delete_guards() {
        let t = Arc::new(FakeSecretServiceTransport::default());
        let e = engine(Arc::clone(&t));

        let info = e
            .generate(GenerateSpec {
                key_path: "app/api".into(),
                length: 32,
                charset: CharsetPreset::Base64url,
                username: Some("svc".into()),
                url: None,
                attributes: BTreeMap::new(),
            })
            .await
            .unwrap();
        assert_eq!(info.reference, "kk://keepassxc/app/api");
        assert!(matches!(
            e.create(CreateSecretInput {
                key_path: "app/api".into(),
                secret: SecretValue::new("dup"),
                username: None,
                url: None,
                attributes: BTreeMap::new(),
            })
            .await,
            Err(EngineError::AlreadyExists(_))
        ));

        let mut d1 = BTreeMap::new();
        d1.insert("kkeeper_path".into(), "dup/entry".into());
        t.seed_item("default", "d1", d1, "s1");
        let mut d2 = BTreeMap::new();
        d2.insert("Path".into(), "/Agents/dup/entry".into());
        t.seed_item("default", "d2", d2, "s2");
        assert!(matches!(
            e.delete("dup/entry").await,
            Err(EngineError::Ambiguous(_))
        ));
    }
}
