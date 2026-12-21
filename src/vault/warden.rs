//! Optional bidirectional Vaultwarden sync.
//!
//! Disabled by default. Configuration is stored in the SQLite `settings` table
//! and any bot password/client secret is encrypted with the vault master key.
//! All network operations degrade gracefully: failures never affect the local
//! encrypted vault or node operations.

use super::{SecretKind, Vault};
use crate::db::SecretMeta;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::Duration;

pub const SETTINGS_KEY: &str = "warden_config";
const SECRET_AAD: &str = "warden-config-secret";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WardenConfigStored {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub server_url: String,
    #[serde(default = "default_auth_mode")]
    pub auth_mode: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub collection_id: Option<String>,
    #[serde(default)]
    pub folder_name: Option<String>,
    #[serde(default)]
    pub secret_nonce: Option<String>,
    #[serde(default)]
    pub secret_ciphertext: Option<String>,
}

fn default_auth_mode() -> String {
    "client_credentials".into()
}

#[derive(Debug, Clone, Serialize)]
pub struct WardenConfigPublic {
    pub enabled: bool,
    pub server_url: String,
    pub auth_mode: String,
    pub client_id: Option<String>,
    pub email: Option<String>,
    pub collection_id: Option<String>,
    pub folder_name: Option<String>,
    pub has_secret: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WardenConfigInput {
    pub enabled: Option<bool>,
    pub server_url: Option<String>,
    pub auth_mode: Option<String>,
    pub client_id: Option<String>,
    pub email: Option<String>,
    pub collection_id: Option<String>,
    pub folder_name: Option<String>,
    pub client_secret: Option<String>,
    pub password: Option<String>,
    pub clear_secret: Option<bool>,
}

impl WardenConfigStored {
    pub fn secret(&self, vault: &Vault) -> Result<Option<String>, String> {
        match (&self.secret_nonce, &self.secret_ciphertext) {
            (Some(n), Some(c)) => vault.decrypt_raw(n, c, SECRET_AAD).map(Some),
            _ => Ok(None),
        }
    }

    pub fn public(&self) -> WardenConfigPublic {
        WardenConfigPublic {
            enabled: self.enabled,
            server_url: self.server_url.clone(),
            auth_mode: self.auth_mode.clone(),
            client_id: self.client_id.clone(),
            email: self.email.clone(),
            collection_id: self.collection_id.clone(),
            folder_name: self.folder_name.clone(),
            has_secret: self.secret_ciphertext.is_some(),
        }
    }
}

pub fn load_stored(vault: &Vault) -> Result<WardenConfigStored, String> {
    match vault.store().get_setting(SETTINGS_KEY)? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| format!("invalid warden config: {e}")),
        None => Ok(WardenConfigStored {
            auth_mode: default_auth_mode(),
            ..Default::default()
        }),
    }
}

pub fn public_config(vault: &Vault) -> Result<WardenConfigPublic, String> {
    Ok(load_stored(vault)?.public())
}

pub fn save_config(vault: &Vault, input: WardenConfigInput) -> Result<WardenConfigPublic, String> {
    let mut cfg = load_stored(vault)?;
    if let Some(enabled) = input.enabled {
        cfg.enabled = enabled;
    }
    if let Some(url) = input.server_url {
        let url = url.trim().trim_end_matches('/').to_string();
        if !url.is_empty()
            && !url.starts_with("https://")
            && !url.starts_with("http://127.0.0.1")
            && !url.starts_with("http://localhost")
        {
            return Err("server_url must be an https URL (or localhost for testing)".into());
        }
        cfg.server_url = url;
    }
    if let Some(mode) = input.auth_mode {
        let mode = mode.trim().to_ascii_lowercase();
        if !matches!(mode.as_str(), "client_credentials" | "password") {
            return Err("auth_mode must be client_credentials or password".into());
        }
        cfg.auth_mode = mode;
    }
    if let Some(v) = input.client_id {
        cfg.client_id = nonempty(v);
    }
    if let Some(v) = input.email {
        cfg.email = nonempty(v);
    }
    if let Some(v) = input.collection_id {
        cfg.collection_id = nonempty(v);
    }
    if let Some(v) = input.folder_name {
        cfg.folder_name = nonempty(v);
    }
    if cfg.enabled && cfg.server_url.is_empty() {
        return Err("server_url is required when Vaultwarden sync is enabled".into());
    }
    if input.clear_secret.unwrap_or(false) {
        cfg.secret_nonce = None;
        cfg.secret_ciphertext = None;
    }
    let new_secret = input
        .client_secret
        .filter(|s| !s.is_empty())
        .or_else(|| input.password.filter(|s| !s.is_empty()));
    if let Some(secret) = new_secret {
        let (nonce, ciphertext) = vault.encrypt_raw(&secret, SECRET_AAD)?;
        cfg.secret_nonce = Some(nonce);
        cfg.secret_ciphertext = Some(ciphertext);
    }
    let serialized = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
    vault.store().set_setting(SETTINGS_KEY, &serialized)?;
    Ok(cfg.public())
}

fn nonempty(v: String) -> Option<String> {
    let trimmed = v.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub ok: bool,
    pub pulled: usize,
    pub pushed: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

struct WardenClient {
    base: String,
    token: String,
    http: Client,
}

impl WardenClient {
    async fn login(cfg: &WardenConfigStored, secret: &str) -> Result<Self, String> {
        if cfg.server_url.is_empty() {
            return Err("Vaultwarden server_url is not configured".into());
        }
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?;
        let base = cfg.server_url.trim_end_matches('/').to_string();
        let token_url = format!("{base}/identity/connect/token");
        let form: Vec<(String, String)> = if cfg.auth_mode == "password" {
            let email = cfg.email.clone().unwrap_or_default();
            vec![
                ("grant_type".into(), "password".into()),
                ("username".into(), email),
                ("password".into(), secret.to_string()),
                ("scope".into(), "api offline_access".into()),
                ("client_id".into(), cfg.client_id.clone().unwrap_or_else(|| "web".into())),
                ("deviceType".into(), "10".into()),
                ("deviceIdentifier".into(), "hajimi-paw".into()),
                ("deviceName".into(), "hajimi-paw".into()),
            ]
        } else {
            vec![
                ("grant_type".into(), "client_credentials".into()),
                ("client_id".into(), cfg.client_id.clone().unwrap_or_default()),
                ("client_secret".into(), secret.to_string()),
                ("scope".into(), "api offline_access".into()),
            ]
        };
        let resp = http
            .post(&token_url)
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("Vaultwarden login request failed: {e}"))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| format!("Vaultwarden login response invalid: {e}"))?;
        if !status.is_success() {
            return Err(format!(
                "Vaultwarden login failed ({status}): {}",
                body.get("error_description")
                    .or_else(|| body.get("error"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown error")
            ));
        }
        let token = body
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| "Vaultwarden login response missing access_token".to_string())?
            .to_string();
        Ok(Self { base, token, http })
    }

    async fn get_json(&self, path: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(format!("{}{}", self.base, path))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|e| format!("GET {path} failed: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!("GET {path} returned {status}: {}", truncate_body(&body)));
        }
        serde_json::from_str(&body).map_err(|e| format!("GET {path} invalid JSON: {e}"))
    }

    async fn send_json(
        &self,
        method: reqwest::Method,
        path: &str,
        payload: Option<&Value>,
    ) -> Result<Value, String> {
        let mut req = self
            .http
            .request(method.clone(), format!("{}{}", self.base, path))
            .bearer_auth(&self.token);
        if let Some(p) = payload {
            req = req.json(p);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("{} {path} failed: {e}", method))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "{} {path} returned {status}: {}",
                method,
                truncate_body(&text)
            ));
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text)))
    }
}

fn truncate_body(body: &str) -> String {
    body.chars().take(240).collect()
}

fn cipher_kind(name: &str, secret: &str) -> SecretKind {
    let lower_name = name.to_ascii_lowercase();
    if secret.contains("PRIVATE KEY") || lower_name.contains("ssh key") {
        SecretKind::SshKey
    } else if lower_name.contains("instabox") || lower_name.contains("insta") {
        SecretKind::InstaboxToken
    } else if lower_name.contains("password") || lower_name.contains("passwd") {
        SecretKind::SshPassword
    } else {
        SecretKind::Generic
    }
}

/// Try to extract a usable plaintext secret from a Vaultwarden cipher object.
/// Returns `Ok(Some((name, secret)))`, `Ok(None)` when the item has no usable
/// secret, or an encryption warning.
fn extract_cipher(cipher: &Value) -> Result<Option<(String, String)>, String> {
    let name = cipher
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("vaultwarden-item")
        .to_string();
    let mut candidates: Vec<String> = Vec::new();
    if let Some(pw) = cipher
        .get("login")
        .and_then(|l| l.get("password"))
        .and_then(Value::as_str)
    {
        if !pw.is_empty() {
            candidates.push(pw.to_string());
        }
    }
    if let Some(notes) = cipher.get("notes").and_then(Value::as_str) {
        if !notes.is_empty() {
            candidates.push(notes.to_string());
        }
    }
    if let Some(fields) = cipher.get("fields").and_then(Value::as_array) {
        for field in fields {
            if let Some(v) = field.get("value").and_then(Value::as_str) {
                if !v.is_empty() {
                    candidates.push(v.to_string());
                    break;
                }
            }
        }
    }
    for candidate in candidates {
        if candidate.starts_with("2.") || candidate.starts_with("1.") {
            return Err(format!(
                "item '{name}' uses Bitwarden client-side encryption that this sync cannot decrypt without account keys"
            ));
        }
        return Ok(Some((name, candidate)));
    }
    Ok(None)
}

fn folder_id_for(sync: &Value, folder_name: &str) -> Option<String> {
    sync.get("folders")
        .and_then(Value::as_array)
        .and_then(|folders| {
            folders.iter().find_map(|f| {
                let name = f.get("name").and_then(Value::as_str)?;
                if name.eq_ignore_ascii_case(folder_name) {
                    f.get("id").and_then(Value::as_str).map(str::to_string)
                } else {
                    None
                }
            })
        })
}

fn cipher_matches(cipher: &Value, collection_id: Option<&str>, folder_id: Option<&str>) -> bool {
    if let Some(cid) = collection_id {
        let org_match = cipher.get("organizationId").and_then(Value::as_str) == Some(cid);
        let collection_match = cipher
            .get("collectionIds")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(cid)));
        if !org_match && !collection_match {
            return false;
        }
    }
    if let Some(fid) = folder_id {
        if cipher.get("folderId").and_then(Value::as_str) != Some(fid) {
            return false;
        }
    }
    true
}

fn cipher_payload(meta: &SecretMeta, secret: &str) -> Value {
    json!({
        "type": 1,
        "name": meta.name,
        "notes": format!("Managed by hajimi-paw ({})", meta.kind),
        "login": {
            "username": "hajimi-paw",
            "password": secret
        },
        "fields": [
            {"name": "kind", "value": meta.kind, "type": 0}
        ]
    })
}

async fn push_meta(
    client: &WardenClient,
    meta: &SecretMeta,
    secret: &str,
) -> Result<String, String> {
    let payload = cipher_payload(meta, secret);
    if let Some(remote_id) = &meta.remote_id {
        let _ = client
            .send_json(
                reqwest::Method::PUT,
                &format!("/api/ciphers/{remote_id}"),
                Some(&payload),
            )
            .await?;
        Ok(remote_id.clone())
    } else {
        let created = client
            .send_json(reqwest::Method::POST, "/api/ciphers", Some(&payload))
            .await?;
        let id = created
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Vaultwarden create response missing id".to_string())?;
        Ok(id.to_string())
    }
}

/// Pull remote items into the local encrypted vault.
async fn pull_into_local(
    client: &WardenClient,
    cfg: &WardenConfigStored,
    vault: &Vault,
    report: &mut SyncReport,
) -> Result<(), String> {
    let sync = match client.get_json("/api/sync").await {
        Ok(v) => v,
        Err(sync_err) => {
            // Some lightweight deployments expose /api/ciphers directly.
            match client.get_json("/api/ciphers").await {
                Ok(v) if v.is_object() && v.get("data").is_some() => v["data"].clone(),
                Ok(v) if v.is_array() => json!({"ciphers": v}),
                Ok(v) => v,
                Err(_) => return Err(sync_err),
            }
        }
    };
    let folder_id = cfg
        .folder_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|name| folder_id_for(&sync, name));
    if cfg.folder_name.as_deref().is_some_and(|s| !s.trim().is_empty()) && folder_id.is_none() {
        report
            .warnings
            .push(format!("folder '{}' not found remotely", cfg.folder_name.as_deref().unwrap_or("")));
    }
    let ciphers = sync
        .get("ciphers")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| sync.get("data").and_then(Value::as_array).cloned())
        .unwrap_or_default();
    for cipher in ciphers {
        if !cipher_matches(
            &cipher,
            cfg.collection_id.as_deref().filter(|s| !s.is_empty()),
            folder_id.as_deref(),
        ) {
            report.skipped += 1;
            continue;
        }
        let Some(remote_id) = cipher.get("id").and_then(Value::as_str) else {
            report.skipped += 1;
            continue;
        };
        let deleted = cipher
            .get("deletedDate")
            .is_some_and(|v| !v.is_null());
        if deleted {
            report.skipped += 1;
            continue;
        }
        match extract_cipher(&cipher) {
            Ok(Some((name, secret))) => {
                let kind = cipher_kind(&name, &secret);
                match vault.upsert_from_remote(&name, kind, &secret, remote_id) {
                    Ok(_) => report.pulled += 1,
                    Err(e) => report.errors.push(format!("upsert '{name}': {e}")),
                }
            }
            Ok(None) => report.skipped += 1,
            Err(warning) => {
                report.warnings.push(warning);
                report.skipped += 1;
            }
        }
    }
    Ok(())
}

/// Run a full bidirectional sync: pull remote items, then push local unsynced
/// items that do not exist remotely.
pub async fn sync_both(vault: &Vault) -> Result<SyncReport, String> {
    let cfg = load_stored(vault)?;
    if !cfg.enabled {
        return Err("Vaultwarden sync is disabled".into());
    }
    let secret = cfg
        .secret(vault)?
        .ok_or_else(|| "Vaultwarden client_secret/password is not configured".to_string())?;
    let client = WardenClient::login(&cfg, &secret).await?;
    let mut report = SyncReport {
        ok: true,
        pulled: 0,
        pushed: 0,
        skipped: 0,
        errors: Vec::new(),
        warnings: Vec::new(),
    };
    if let Err(e) = pull_into_local(&client, &cfg, vault, &mut report).await {
        report.errors.push(e);
        report.ok = false;
    }
    // Push local-only changes after pulling.
    for meta in vault.list()? {
        if meta.sync_status == "synced" && meta.remote_id.is_some() {
            continue;
        }
        match vault.get_secret_by_id(&meta.id) {
            Ok(secret) => match push_meta(&client, &meta, &secret).await {
                Ok(remote_id) => {
                    let _ = vault.mark_synced(&meta.id, Some(&remote_id));
                    report.pushed += 1;
                }
                Err(e) => report.errors.push(format!("push '{}': {e}", meta.name)),
            },
            Err(e) => report.errors.push(format!("decrypt '{}': {e}", meta.name)),
        }
    }
    if !report.errors.is_empty() {
        report.ok = false;
    }
    Ok(report)
}

/// Best-effort push after a local create/update. Never fails the local action.
pub async fn push_after_change(vault: &Vault, meta: &SecretMeta, secret: &str) -> Option<String> {
    let cfg = load_stored(vault).ok()?;
    if !cfg.enabled {
        return None;
    }
    let bot_secret = cfg.secret(vault).ok()??;
    let client = WardenClient::login(&cfg, &bot_secret).await.ok()?;
    let remote_id = push_meta(&client, meta, secret).await.ok()?;
    let _ = vault.mark_synced(&meta.id, Some(&remote_id));
    Some(remote_id)
}

/// Best-effort delete remote item after local delete.
pub async fn delete_remote(vault: &Vault, meta: &SecretMeta) {
    let Some(remote_id) = &meta.remote_id else {
        return;
    };
    let Ok(cfg) = load_stored(vault) else {
        return;
    };
    if !cfg.enabled {
        return;
    }
    let Ok(Some(bot_secret)) = cfg.secret(vault) else {
        return;
    };
    let Ok(client) = WardenClient::login(&cfg, &bot_secret).await else {
        return;
    };
    let _ = client
        .send_json(
            reqwest::Method::DELETE,
            &format!("/api/ciphers/{remote_id}"),
            None,
        )
        .await;
}

/// Encrypting helper used by tests / future client-side encryption support.
#[allow(dead_code)]
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    STANDARD.decode(s).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;
    use std::sync::Arc;

    fn setup(name: &str) -> (Vault, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-warden-{name}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("db.sqlite")).unwrap());
        (Vault::new(store, [11u8; 32]), dir)
    }

    #[test]
    fn config_secret_is_encrypted_at_rest_and_public_is_masked() {
        let (vault, dir) = setup("config");
        let public = save_config(
            &vault,
            WardenConfigInput {
                enabled: Some(true),
                server_url: Some("https://warden.example.com/".into()),
                auth_mode: Some("client_credentials".into()),
                client_id: Some("client-id".into()),
                client_secret: Some("super-secret-bot-token".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(public.has_secret);
        assert_eq!(public.server_url, "https://warden.example.com");
        let stored = load_stored(&vault).unwrap();
        assert_eq!(stored.secret(&vault).unwrap().as_deref(), Some("super-secret-bot-token"));
        let raw = vault.store().get_setting(SETTINGS_KEY).unwrap().unwrap();
        assert!(!raw.contains("super-secret-bot-token"));
        assert!(!serde_json::to_string(&public).unwrap().contains("super-secret-bot-token"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn extracts_plaintext_and_warns_for_encrypted_ciphers() {
        let cipher = json!({
            "id": "r1",
            "name": "prod ssh key",
            "login": {"password": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"}
        });
        let (name, secret) = extract_cipher(&cipher).unwrap().unwrap();
        assert_eq!(name, "prod ssh key");
        assert!(secret.contains("PRIVATE KEY"));
        assert_eq!(cipher_kind(&name, &secret), SecretKind::SshKey);
        let encrypted = json!({
            "id": "r2",
            "name": "enc",
            "login": {"password": "2.abcdef|ghi|jkl"}
        });
        let err = extract_cipher(&encrypted).unwrap_err();
        assert!(err.contains("encryption"));
    }

    #[test]
    fn filters_ciphers_by_collection_and_folder() {
        let cipher = json!({"collectionIds": ["col1"], "folderId": "f1"});
        assert!(cipher_matches(&cipher, Some("col1"), Some("f1")));
        assert!(cipher_matches(&cipher, Some("other"), None) == false);
        assert!(cipher_matches(&cipher, None, Some("f2")) == false);
        assert!(cipher_matches(&cipher, None, None));
    }

    #[tokio::test]
    async fn disabled_sync_degrades_gracefully() {
        let (vault, dir) = setup("disabled");
        assert!(sync_both(&vault).await.is_err());
        // Local vault still works.
        vault.create("k", SecretKind::Generic, "v").unwrap();
        assert_eq!(vault.get_secret("k").unwrap(), "v");
        let _ = std::fs::remove_dir_all(dir);
    }
}
