//! Local AES-256-GCM encrypted vault with optional Vaultwarden sync.

pub mod warden;

use crate::config;
use crate::db::{now, SecretMeta, SecretRow, Store};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    SshKey,
    SshPassword,
    InstaboxToken,
    Generic,
}

impl SecretKind {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "ssh_key" | "sshkey" => Ok(Self::SshKey),
            "ssh_password" | "sshpassword" => Ok(Self::SshPassword),
            "instabox_token" | "instaboxtoken" => Ok(Self::InstaboxToken),
            "generic" => Ok(Self::Generic),
            other => Err(format!(
                "invalid secret kind '{other}' (expected ssh_key, ssh_password, instabox_token, generic)"
            )),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SshKey => "ssh_key",
            Self::SshPassword => "ssh_password",
            Self::InstaboxToken => "instabox_token",
            Self::Generic => "generic",
        }
    }
}

#[derive(Clone)]
pub struct Vault {
    store: Arc<Store>,
    key: [u8; 32],
}

/// Parse a 32-byte key from 64-char hex or base64 (standard/url-safe).
pub fn parse_key(raw: &str) -> Result<[u8; 32], String> {
    let raw = raw.trim();
    if raw.len() == 64 && raw.chars().all(|c| c.is_ascii_hexdigit()) {
        let bytes = hex::decode(raw).map_err(|e| format!("invalid hex vault key: {e}"))?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }
    let decoded = STANDARD
        .decode(raw)
        .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
        .map_err(|_| "VAULT_KEY must be 32 bytes encoded as hex or base64".to_string())?;
    if decoded.len() != 32 {
        return Err("VAULT_KEY must decode to exactly 32 bytes".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Load the master key from `HAJIMI_PAW_VAULT_KEY`, or auto-generate and
/// persist `<state_dir>/vault.key` with 0600 permissions.
pub fn load_or_create_key(state_dir: &Path) -> Result<[u8; 32], String> {
    if let Some(raw) = config::vault_key_env() {
        return parse_key(&raw);
    }
    let key_path = state_dir.join("vault.key");
    if key_path.exists() {
        let raw = std::fs::read_to_string(&key_path).map_err(|e| e.to_string())?;
        return parse_key(&raw);
    }
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let encoded = hex::encode(key);
    std::fs::write(&key_path, format!("{encoded}\n")).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(key)
}

fn random_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn preview(kind: SecretKind, secret: &str) -> String {
    match kind {
        SecretKind::SshKey => {
            let digest = Sha256::digest(secret.as_bytes());
            format!("ssh-key#{}", hex::encode(&digest[..4]))
        }
        SecretKind::SshPassword => "••••••••".to_string(),
        SecretKind::InstaboxToken | SecretKind::Generic => {
            let chars: Vec<char> = secret.chars().collect();
            if chars.len() > 4 {
                let suffix: String = chars[chars.len() - 4..].iter().collect();
                format!("••••••••{suffix}")
            } else {
                "••••••••".to_string()
            }
        }
    }
}

impl Vault {
    pub fn new(store: Arc<Store>, key: [u8; 32]) -> Self {
        Self { store, key }
    }

    pub fn from_env(store: Arc<Store>, state_dir: &Path) -> Result<Self, String> {
        let key = load_or_create_key(state_dir)?;
        Ok(Self::new(store, key))
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    fn cipher(&self) -> Result<Aes256Gcm, String> {
        Aes256Gcm::new_from_slice(&self.key).map_err(|_| "invalid vault key".to_string())
    }

    #[allow(deprecated)]
    fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<(String, String), String> {
        let cipher = self.cipher()?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad })
            .map_err(|_| "vault encryption failed".to_string())?;
        Ok((
            STANDARD.encode(nonce_bytes),
            STANDARD.encode(ciphertext),
        ))
    }

    #[allow(deprecated)]
    fn decrypt_with_aad(
        &self,
        nonce_b64: &str,
        ciphertext_b64: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nonce_bytes = STANDARD
            .decode(nonce_b64)
            .map_err(|_| "invalid vault nonce".to_string())?;
        if nonce_bytes.len() != 12 {
            return Err("invalid vault nonce length".into());
        }
        let ciphertext = STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| "invalid vault ciphertext".to_string())?;
        let cipher = self.cipher()?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| "vault decryption failed (wrong key or corrupted data)".to_string())
    }

    /// Encrypt a small internal value (used for the Vaultwarden config secret).
    pub(crate) fn encrypt_raw(&self, plaintext: &str, aad: &str) -> Result<(String, String), String> {
        self.encrypt_with_aad(plaintext.as_bytes(), aad.as_bytes())
    }

    pub(crate) fn decrypt_raw(
        &self,
        nonce_b64: &str,
        ciphertext_b64: &str,
        aad: &str,
    ) -> Result<String, String> {
        let bytes = self.decrypt_with_aad(nonce_b64, ciphertext_b64, aad.as_bytes())?;
        String::from_utf8(bytes).map_err(|_| "vault secret is not UTF-8".into())
    }

    pub fn create(&self, name: &str, kind: SecretKind, secret: &str) -> Result<SecretMeta, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("secret name is required".into());
        }
        if secret.is_empty() {
            return Err("secret value is required".into());
        }
        if self.store.get_secret_row_by_name(name)?.is_some() {
            return Err(format!("secret '{name}' already exists"));
        }
        let id = random_id();
        let (nonce, ciphertext) = self.encrypt_with_aad(secret.as_bytes(), id.as_bytes())?;
        let meta = SecretMeta {
            id,
            name: name.to_string(),
            kind: kind.as_str().to_string(),
            masked_preview: preview(kind, secret),
            sync_status: "local".into(),
            remote_id: None,
            updated_at: now(),
        };
        let row = SecretRow {
            meta: meta.clone(),
            nonce,
            ciphertext,
        };
        self.store.insert_secret(&row)?;
        Ok(meta)
    }

    pub fn update(
        &self,
        id: &str,
        name: Option<&str>,
        kind: Option<SecretKind>,
        secret: Option<&str>,
    ) -> Result<SecretMeta, String> {
        let existing = self
            .store
            .get_secret_row(id)?
            .ok_or_else(|| "secret not found".to_string())?;
        let old_plain = self.decrypt_row(&existing)?;
        let new_name = name.map(str::trim).unwrap_or(&existing.meta.name);
        if new_name.is_empty() {
            return Err("secret name is required".into());
        }
        if new_name != existing.meta.name
            && self.store.get_secret_row_by_name(new_name)?.is_some()
        {
            return Err(format!("secret '{new_name}' already exists"));
        }
        let new_kind = match kind {
            Some(k) => k,
            None => SecretKind::parse(&existing.meta.kind)?,
        };
        let plain = secret.unwrap_or(&old_plain);
        if plain.is_empty() {
            return Err("secret value is required".into());
        }
        let (nonce, ciphertext) = self.encrypt_with_aad(plain.as_bytes(), id.as_bytes())?;
        let meta = SecretMeta {
            id: id.to_string(),
            name: new_name.to_string(),
            kind: new_kind.as_str().to_string(),
            masked_preview: preview(new_kind, plain),
            sync_status: "local".into(),
            remote_id: existing.meta.remote_id.clone(),
            updated_at: now(),
        };
        self.store.update_secret(&SecretRow {
            meta: meta.clone(),
            nonce,
            ciphertext,
        })?;
        Ok(meta)
    }

    pub fn upsert_from_remote(
        &self,
        name: &str,
        kind: SecretKind,
        secret: &str,
        remote_id: &str,
    ) -> Result<SecretMeta, String> {
        if let Some(existing) = self.store.get_secret_row_by_name(name)? {
            let (nonce, ciphertext) =
                self.encrypt_with_aad(secret.as_bytes(), existing.meta.id.as_bytes())?;
            let meta = SecretMeta {
                id: existing.meta.id.clone(),
                name: name.to_string(),
                kind: kind.as_str().to_string(),
                masked_preview: preview(kind, secret),
                sync_status: "synced".into(),
                remote_id: Some(remote_id.to_string()),
                updated_at: now(),
            };
            self.store.update_secret(&SecretRow {
                meta: meta.clone(),
                nonce,
                ciphertext,
            })?;
            return Ok(meta);
        }
        let id = random_id();
        let (nonce, ciphertext) = self.encrypt_with_aad(secret.as_bytes(), id.as_bytes())?;
        let meta = SecretMeta {
            id,
            name: name.to_string(),
            kind: kind.as_str().to_string(),
            masked_preview: preview(kind, secret),
            sync_status: "synced".into(),
            remote_id: Some(remote_id.to_string()),
            updated_at: now(),
        };
        self.store.insert_secret(&SecretRow {
            meta: meta.clone(),
            nonce,
            ciphertext,
        })?;
        Ok(meta)
    }

    pub fn decrypt_row(&self, row: &SecretRow) -> Result<String, String> {
        let bytes = self.decrypt_with_aad(&row.nonce, &row.ciphertext, row.meta.id.as_bytes())?;
        String::from_utf8(bytes).map_err(|_| "vault secret is not UTF-8".into())
    }

    #[allow(dead_code)]
    pub fn get_secret(&self, name: &str) -> Result<String, String> {
        let row = self
            .store
            .get_secret_row_by_name(name)?
            .ok_or_else(|| format!("vault secret '{name}' not found"))?;
        self.decrypt_row(&row)
    }

    pub fn get_secret_with_meta(&self, name: &str) -> Result<(SecretMeta, String), String> {
        let row = self
            .store
            .get_secret_row_by_name(name)?
            .ok_or_else(|| format!("vault secret '{name}' not found"))?;
        let plain = self.decrypt_row(&row)?;
        Ok((row.meta, plain))
    }

    pub fn get_secret_by_id(&self, id: &str) -> Result<String, String> {
        let row = self
            .store
            .get_secret_row(id)?
            .ok_or_else(|| "vault secret not found".to_string())?;
        self.decrypt_row(&row)
    }

    pub fn list(&self) -> Result<Vec<SecretMeta>, String> {
        self.store.list_secrets()
    }

    pub fn list_by_kind(&self, kind: SecretKind) -> Result<Vec<SecretMeta>, String> {
        Ok(self
            .list()?
            .into_iter()
            .filter(|m| m.kind == kind.as_str())
            .collect())
    }

    pub fn delete(&self, id: &str) -> Result<Option<SecretMeta>, String> {
        let Some(row) = self.store.get_secret_row(id)? else {
            return Ok(None);
        };
        self.store.delete_secret(id)?;
        Ok(Some(row.meta))
    }

    #[allow(dead_code)]
    pub fn delete_by_name(&self, name: &str) -> Result<Option<SecretMeta>, String> {
        let Some(row) = self.store.get_secret_row_by_name(name)? else {
            return Ok(None);
        };
        self.store.delete_secret(&row.meta.id)?;
        Ok(Some(row.meta))
    }

    pub fn mark_synced(&self, id: &str, remote_id: Option<&str>) -> Result<(), String> {
        self.store.set_secret_sync(id, "synced", remote_id)
    }

    #[allow(dead_code)]
    pub fn mark_local(&self, id: &str) -> Result<(), String> {
        let row = self.store.get_secret_row(id)?;
        if let Some(row) = row {
            self.store
                .set_secret_sync(id, "local", row.meta.remote_id.as_deref())
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-vault-{name}-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup(name: &str) -> (Vault, Arc<Store>, std::path::PathBuf) {
        let dir = temp_dir(name);
        let store = Arc::new(Store::open(&dir.join("vault.db")).unwrap());
        let vault = Vault::new(store.clone(), [7u8; 32]);
        (vault, store, dir)
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_no_plaintext_at_rest() {
        let (vault, store, dir) = setup("roundtrip");
        let secret = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER-SECRET\n-----END-----";
        let meta = vault.create("prod-key", SecretKind::SshKey, secret).unwrap();
        assert_eq!(meta.kind, "ssh_key");
        assert!(!meta.masked_preview.contains("SUPER-SECRET"));
        let plain = vault.get_secret("prod-key").unwrap();
        assert_eq!(plain, secret);
        let row = store.get_secret_row_by_name("prod-key").unwrap().unwrap();
        assert_ne!(row.ciphertext, secret);
        assert!(!row.ciphertext.contains("SUPER-SECRET"));
        // Raw DB file must not contain the plaintext either.
        let raw = std::fs::read(store.path()).unwrap();
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wrong_key_and_tampering_fail() {
        let (vault, store, dir) = setup("tamper");
        let meta = vault.create("token", SecretKind::InstaboxToken, "ib_secret_token_1234").unwrap();
        let other = Vault::new(store.clone(), [9u8; 32]);
        assert!(other.get_secret("token").is_err());
        let mut row = store.get_secret_row(&meta.id).unwrap().unwrap();
        let mut bytes = STANDARD.decode(&row.ciphertext).unwrap();
        bytes[0] ^= 0xff;
        row.ciphertext = STANDARD.encode(bytes);
        store.update_secret(&row).unwrap();
        assert!(vault.get_secret("token").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn crud_update_delete_and_kinds() {
        let (vault, _store, dir) = setup("crud");
        let m = vault
            .create("sec1", SecretKind::SshPassword, "password123")
            .unwrap();
        assert_eq!(m.masked_preview, "••••••••");
        assert_eq!(vault.list().unwrap().len(), 1);
        assert!(vault.create("sec1", SecretKind::Generic, "x").is_err());
        let updated = vault
            .update(&m.id, Some("sec1-renamed"), Some(SecretKind::Generic), Some("new-secret-abcd"))
            .unwrap();
        assert_eq!(updated.name, "sec1-renamed");
        assert_eq!(updated.masked_preview, "••••••••abcd");
        assert_eq!(vault.get_secret("sec1-renamed").unwrap(), "new-secret-abcd");
        let deleted = vault.delete(&m.id).unwrap().unwrap();
        assert_eq!(deleted.name, "sec1-renamed");
        assert!(vault.get_secret("sec1-renamed").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn key_file_has_private_permissions() {
        let dir = temp_dir("keyfile");
        let key1 = load_or_create_key(&dir).unwrap();
        let key2 = load_or_create_key(&dir).unwrap();
        assert_eq!(key1, key2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(dir.join("vault.key")).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn parses_hex_and_base64_keys() {
        let hex_key = "00".repeat(32);
        assert_eq!(parse_key(&hex_key).unwrap(), [0u8; 32]);
        let b64 = STANDARD.encode([3u8; 32]);
        assert_eq!(parse_key(&b64).unwrap(), [3u8; 32]);
        assert!(parse_key("short").is_err());
    }
}
