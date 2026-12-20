use std::sync::Arc;
use std::time::Duration;

use crate::config::GnomeConfig;
use crate::engine::secret_service::{RawSecretItem, SecretServiceTransport};
use crate::engine::{
    generator, has_sensitive_provider_attrs, is_reserved_attr_name,
    is_sensitive_provider_attr_name, validate_custom_attributes,
};
use crate::kernel::{
    BoxFuture, CreateSecretInput, EngineError, EngineHealth, FieldSelector, GenerateSpec,
    GeneratedKeyInfo, KeyMetadata, KeystoreEngine, SecretValue, UpdateSecretInput,
    validate_key_path,
};
use crate::policy::compile_single_globset;

pub struct GnomeKeyringEngine {
    id: String,
    cfg: GnomeConfig,
    transport: Arc<dyn SecretServiceTransport>,
}

impl GnomeKeyringEngine {
    pub fn new(id: String, cfg: GnomeConfig, transport: Arc<dyn SecretServiceTransport>) -> Self {
        Self { id, cfg, transport }
    }

    fn unlock_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.unlock_timeout_secs)
    }

    fn matches_schema(&self, item: &RawSecretItem) -> bool {
        item.attributes.get("xdg:schema").map(String::as_str) == Some(self.cfg.schema.as_str())
    }

    fn logical_path(&self, item: &RawSecretItem) -> Option<String> {
        if !self.matches_schema(item) {
            return None;
        }
        item.attributes
            .get("kkeeper_path")
            .filter(|s| !s.is_empty())
            .cloned()
    }

    fn to_metadata(&self, key_path: String, item: &RawSecretItem) -> KeyMetadata {
        let mut attr_names: Vec<String> = item
            .attributes
            .keys()
            .filter(|k| {
                !is_sensitive_provider_attr_name(k)
                    && !matches!(
                        k.as_str(),
                        "xdg:schema" | "kkeeper_path" | "username" | "url" | "xdg:content-type"
                    )
            })
            .cloned()
            .collect();
        attr_names.sort();

        KeyMetadata {
            reference: format!("kk://{}/{key_path}", self.id),
            key_path,
            label: if item.label.is_empty() {
                None
            } else {
                Some(item.label.clone())
            },
            username: item.attributes.get("username").cloned(),
            url: item.attributes.get("url").cloned(),
            uuid: None,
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

impl KeystoreEngine for GnomeKeyringEngine {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &str {
        "gnome"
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
            if field == FieldSelector::Totp {
                return Err(EngineError::Unsupported(
                    "gnome keyring cannot supply current TOTP codes".into(),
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
                    .get("username")
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("username field not found".into())),
                FieldSelector::Url => item
                    .attributes
                    .get("url")
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("url field not found".into())),
                FieldSelector::Notes => item
                    .attributes
                    .get("notes")
                    .or_else(|| item.attributes.get("Notes"))
                    .map(|v| SecretValue::new(v.as_str()))
                    .ok_or_else(|| EngineError::NotFound("notes field not found".into())),
                FieldSelector::Totp => unreachable!(),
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

            let mut attrs = input.attributes;
            attrs.insert("xdg:schema".to_string(), self.cfg.schema.clone());
            attrs.insert("kkeeper_path".to_string(), input.key_path.clone());
            if let Some(username) = input.username {
                attrs.insert("username".to_string(), username);
            }
            if let Some(url) = input.url {
                attrs.insert("url".to_string(), url);
            }

            let created = self
                .transport
                .create_item(
                    &self.cfg.collection,
                    &input.key_path,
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
                merged.insert("xdg:schema".to_string(), self.cfg.schema.clone());
                merged.insert("kkeeper_path".to_string(), input.key_path.clone());
                if let Some(u) = input.username {
                    merged.insert("username".to_string(), u);
                }
                if let Some(url) = input.url {
                    merged.insert("url".to_string(), url);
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

    use super::GnomeKeyringEngine;
    use crate::config::GnomeConfig;
    use crate::engine::secret_service::{FakeCall, FakeSecretServiceTransport};
    use crate::kernel::{
        CreateSecretInput, EngineError, FieldSelector, KeystoreEngine, SecretValue,
        UpdateSecretInput,
    };

    fn engine(t: Arc<FakeSecretServiceTransport>) -> GnomeKeyringEngine {
        GnomeKeyringEngine::new(
            "gnome".into(),
            GnomeConfig {
                collection: "default".into(),
                schema: "org.kkeeper.Secret".into(),
                unlock_timeout_secs: 5,
            },
            t,
        )
    }

    #[tokio::test]
    async fn enforces_schema_isolation_partial_update_and_delete() {
        let t = Arc::new(FakeSecretServiceTransport::default());
        let mut foreign = BTreeMap::new();
        foreign.insert("xdg:schema".into(), "org.other.App".into());
        foreign.insert("kkeeper_path".into(), "app/dev/token".into());
        t.seed_item("default", "foreign", foreign, "foreign-secret");

        let e = engine(Arc::clone(&t));
        assert!(matches!(
            e.get("app/dev/token", &FieldSelector::Secret).await,
            Err(EngineError::NotFound(_))
        ));
        assert!(matches!(
            e.delete("app/dev/token").await,
            Err(EngineError::NotFound(_))
        ));

        let mut custom = BTreeMap::new();
        custom.insert("env".into(), "dev".into());
        e.create(CreateSecretInput {
            key_path: "app/dev/token".into(),
            secret: SecretValue::new("s1"),
            username: Some("bot".into()),
            url: None,
            attributes: custom,
        })
        .await
        .unwrap();

        t.clear_calls();
        e.update(UpdateSecretInput {
            key_path: "app/dev/token".into(),
            secret: Some(SecretValue::new("s2")),
            username: None,
            url: None,
            label: None,
            attributes: BTreeMap::new(),
        })
        .await
        .unwrap();
        assert_eq!(t.calls().len(), 1);
        assert!(matches!(t.calls()[0], FakeCall::SetSecret { .. }));
        assert_eq!(
            e.get("app/dev/token", &FieldSelector::Username)
                .await
                .unwrap()
                .expose(),
            "bot"
        );
        assert_eq!(
            e.get("app/dev/token", &FieldSelector::Attr("env".into()))
                .await
                .unwrap()
                .expose(),
            "dev"
        );
        assert!(matches!(
            e.get("app/dev/token", &FieldSelector::Totp).await,
            Err(EngineError::Unsupported(_))
        ));

        e.delete("app/dev/token").await.unwrap();
        assert!(matches!(
            e.get("app/dev/token", &FieldSelector::Secret).await,
            Err(EngineError::NotFound(_))
        ));
    }
}
