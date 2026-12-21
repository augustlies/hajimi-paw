use crate::db::Store;
use chrono::Utc;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct Audit {
    path: PathBuf,
    max_bytes: u64,
    lock: Arc<Mutex<()>>,
    store: Option<Arc<Store>>,
}

impl Audit {
    /// JSONL-only audit (kept for backwards compatibility and tests).
    #[allow(dead_code)]
    pub async fn new(state: &Path, max_bytes: u64) -> std::io::Result<Self> {
        Self::build(state, max_bytes, None).await
    }

    /// Audit writing both JSONL and the SQLite `audit_logs` table.
    pub async fn with_store(
        state: &Path,
        max_bytes: u64,
        store: Arc<Store>,
    ) -> std::io::Result<Self> {
        Self::build(state, max_bytes, Some(store)).await
    }

    async fn build(
        state: &Path,
        max_bytes: u64,
        store: Option<Arc<Store>>,
    ) -> std::io::Result<Self> {
        tokio::fs::create_dir_all(state).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).await?;
        }
        let path = state.join("audit.log");
        if tokio::fs::metadata(&path).await.is_err() {
            let _ = tokio::fs::File::create(&path).await;
        }
        set_private(&path).await?;
        Ok(Self {
            path,
            max_bytes: max_bytes.max(1),
            lock: Arc::new(Mutex::new(())),
            store,
        })
    }

    #[allow(dead_code)]
    pub async fn record(
        &self,
        tool: &str,
        summary: serde_json::Value,
        result: serde_json::Value,
        subject: &str,
        elapsed_ms: u128,
    ) {
        self.record_target(tool, "", summary, result, subject, elapsed_ms)
            .await;
    }

    pub async fn record_target(
        &self,
        tool: &str,
        target: &str,
        summary: serde_json::Value,
        result: serde_json::Value,
        subject: &str,
        elapsed_ms: u128,
    ) {
        let _guard = self.lock.lock().await;
        let redacted_summary = redact_value(summary);
        let redacted_result = redact_value(result);
        let time = Utc::now().to_rfc3339();
        let line = json!({
            "time": time,
            "tool": tool,
            "target": target,
            "summary": redacted_summary,
            "result": redacted_result,
            "duration_ms": elapsed_ms,
            "caller_subject": subject
        })
        .to_string()
            + "\n";
        if let Some(store) = &self.store {
            let _ = store.insert_audit(
                &time,
                tool,
                target,
                &redacted_summary,
                &redacted_result,
                elapsed_ms,
                subject,
            );
        }
        if let Ok(meta) = tokio::fs::metadata(&self.path).await {
            let threshold = self.max_bytes / 2;
            if meta.len() > 0 && meta.len() + line.len() as u64 > threshold {
                let backup = self.path.with_extension("log.1");
                let _ = tokio::fs::remove_file(&backup).await;
                let _ = tokio::fs::rename(&self.path, backup).await;
                let _ = tokio::fs::File::create(&self.path).await;
                let _ = set_private(&self.path).await;
            }
        }
        if let Ok(mut f) = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await
        {
            use tokio::io::AsyncWriteExt;
            let _ = f.write_all(line.as_bytes()).await;
        }
    }
}

async fn set_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
}

pub fn redact_value(v: serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => serde_json::Value::String(redact(&s)),
        serde_json::Value::Array(a) => {
            serde_json::Value::Array(a.into_iter().map(redact_value).collect())
        }
        serde_json::Value::Object(o) => serde_json::Value::Object(
            o.into_iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "password"
                            | "secret"
                            | "token"
                            | "client_secret"
                            | "private_key"
                            | "authorization"
                            | "api_key"
                    ) && !v.is_null()
                    {
                        (k, serde_json::Value::String("[REDACTED]".into()))
                    } else {
                        (k, redact_value(v))
                    }
                })
                .collect(),
        ),
        x => x,
    }
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in ["GEMINI_MCP_", "HAJIMI_PAW_"] {
        let mut pos = 0;
        loop {
            let upper = out.to_ascii_uppercase();
            let Some(found) = upper.get(pos..).and_then(|s| s.find(prefix)) else {
                break;
            };
            let start_key = pos + found;
            let Some(eq_rel) = out[start_key..].find('=') else {
                pos = start_key + prefix.len();
                continue;
            };
            let value_start = start_key + eq_rel + 1;
            let end = out[value_start..]
                .find(|c: char| c.is_whitespace() || c == ',' || c == ';')
                .map_or(out.len(), |n| value_start + n);
            out.replace_range(value_start..end, "[REDACTED]");
            pos = value_start + 10;
        }
    }
    for key in [
        "password",
        "passwd",
        "secret",
        "token",
        "authorization",
        "mcp_auth_token",
        "oauth_admin_password",
        "oauth_signing_key",
        "vault_key",
        "api_key",
        "private_key",
    ] {
        let mut pos = 0;
        loop {
            let lower = out.to_ascii_lowercase();
            let Some(found) = lower.get(pos..).and_then(|s| s.find(key)) else {
                break;
            };
            let i = pos + found;
            let Some(eq) = out[i..].find(['=', ':']) else {
                pos = i + key.len();
                continue;
            };
            let eq = i + eq;
            let mut start = eq + 1;
            while start < out.len() && out.as_bytes()[start].is_ascii_whitespace() {
                start += 1;
            }
            // Only redact quoted/unquoted scalar values; skip structural braces.
            if start < out.len() && matches!(out.as_bytes()[start], b'{' | b'[') {
                pos = i + key.len();
                continue;
            }
            if key == "authorization" && out[start..].to_ascii_lowercase().starts_with("bearer ") {
                start += 7;
            }
            let mut quote = None;
            if start < out.len() && matches!(out.as_bytes()[start], b'"' | b'\'') {
                quote = Some(out.as_bytes()[start]);
                start += 1;
            }
            let end = out[start..]
                .find(|c: char| {
                    if let Some(q) = quote {
                        c as u8 == q || c.is_whitespace() || c == ',' || c == ';'
                    } else {
                        c.is_whitespace() || c == ',' || c == ';' || c == '}' || c == ']'
                    }
                })
                .map_or(out.len(), |n| start + n);
            if end > start {
                out.replace_range(start..end, "[REDACTED]");
            }
            pos = start + 10;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_redacted() {
        let s = redact("password=hunter2 token:abc Authorization: Bearer xyz");
        assert!(!s.contains("hunter2"));
        assert!(!s.contains("abc"));
        assert!(!s.contains("xyz"));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_environment_credentials_and_special_passwords() {
        for input in [
            "GEMINI_MCP_SECRET=abc123",
            "HAJIMI_PAW_VAULT_KEY=deadbeef",
            "Authorization: Bearer bearer-token",
            "password=p@ss!word#x",
            r#"{"client_secret":"s3cr3t-value","token":"tok"}"#,
        ] {
            let redacted = redact(input);
            for raw in ["abc123", "deadbeef", "bearer-token", "p@ss!word#x", "s3cr3t-value"] {
                assert!(!redacted.contains(raw), "{input} -> {redacted}");
            }
        }
    }

    #[test]
    fn redacts_sensitive_object_fields() {
        let out = redact_value(json!({"password": "hunter2", "nested": {"token": "abc"}, "ok": true}));
        assert_eq!(out["password"], "[REDACTED]");
        assert_eq!(out["nested"]["token"], "[REDACTED]");
        assert_eq!(out["ok"], true);
    }

    #[tokio::test]
    async fn rotation_bounds_size_and_keeps_private_mode() {
        let dir = std::env::temp_dir().join(format!("gemini-audit-{}", std::process::id()));
        let _ = tokio::fs::remove_dir_all(&dir).await;
        let audit = Audit::new(&dir, 1200).await.unwrap();
        for _ in 0..30 {
            audit
                .record("test", json!({"x": "a".repeat(35)}), json!({}), "user", 1)
                .await;
        }
        let current = dir.join("audit.log");
        let old = dir.join("audit.log.1");
        let total = tokio::fs::metadata(&current).await.unwrap().len()
            + tokio::fs::metadata(&old)
                .await
                .map(|m| m.len())
                .unwrap_or(0);
        assert!(total <= 1200, "total size {total}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(current).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn writes_to_sqlite_with_target() {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-audit-db-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let store = Arc::new(Store::open(&dir.join("test.db")).unwrap());
        let audit = Audit::with_store(&dir, 100_000, store.clone()).await.unwrap();
        audit
            .record_target(
                "shell_exec",
                "local",
                json!({"command": "TOKEN=supersecret printenv"}),
                json!({"ok": true}),
                "admin",
                12,
            )
            .await;
        let rows = store.query_audit(Some("local"), Some("shell_exec"), 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["target"], "local");
        assert!(!rows[0].to_string().contains("supersecret"));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}
