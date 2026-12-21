//! SQLite persistence for nodes, encrypted vault metadata, audit logs and settings.

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    pub target: String,
    pub kind: String,
    pub config: Value,
    pub description: String,
    pub tags: Vec<String>,
    pub enabled: bool,
    pub safety_profile: String,
    pub allowed_paths: Vec<String>,
    pub last_status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub masked_preview: String,
    pub sync_status: String,
    pub remote_id: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct SecretRow {
    pub meta: SecretMeta,
    pub nonce: String,
    pub ciphertext: String,
}

pub fn now() -> String {
    Utc::now().to_rfc3339()
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    path: PathBuf,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS nodes (
                 target TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 config TEXT NOT NULL DEFAULT '{}',
                 description TEXT NOT NULL DEFAULT '',
                 tags TEXT NOT NULL DEFAULT '[]',
                 enabled INTEGER NOT NULL DEFAULT 1,
                 safety_profile TEXT NOT NULL DEFAULT 'guarded',
                 allowed_paths TEXT NOT NULL DEFAULT '[]',
                 last_status TEXT NOT NULL DEFAULT 'unknown',
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS vault_secrets (
                 id TEXT PRIMARY KEY,
                 name TEXT NOT NULL UNIQUE,
                 kind TEXT NOT NULL,
                 nonce TEXT NOT NULL,
                 ciphertext TEXT NOT NULL,
                 masked_preview TEXT NOT NULL,
                 sync_status TEXT NOT NULL DEFAULT 'local',
                 remote_id TEXT,
                 updated_at TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_logs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 time TEXT NOT NULL,
                 tool TEXT NOT NULL,
                 target TEXT NOT NULL DEFAULT '',
                 summary TEXT NOT NULL,
                 result TEXT NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 caller_subject TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(id DESC);
             CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_logs(tool);
             CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_logs(target);
             CREATE TABLE IF NOT EXISTS settings (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL,
                 updated_at TEXT NOT NULL
             );",
        )
        .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_path_buf(),
        })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn
            .lock()
            .map_err(|_| "database lock poisoned".to_string())
    }

    // ---------- Nodes ----------
    pub fn ensure_node(&self, node: &NodeRecord) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT OR IGNORE INTO nodes
             (target, kind, config, description, tags, enabled, safety_profile, allowed_paths, last_status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                node.target,
                node.kind,
                node.config.to_string(),
                node.description,
                serde_json::to_string(&node.tags).unwrap_or_else(|_| "[]".into()),
                node.enabled as i64,
                node.safety_profile,
                serde_json::to_string(&node.allowed_paths).unwrap_or_else(|_| "[]".into()),
                node.last_status,
                node.created_at,
                node.updated_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_node(&self, target: &str) -> Result<Option<NodeRecord>, String> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT target, kind, config, description, tags, enabled, safety_profile, allowed_paths, last_status, created_at, updated_at
                 FROM nodes WHERE target = ?1",
                params![target],
                row_to_node,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        row.transpose()
    }

    pub fn list_nodes(&self) -> Result<Vec<NodeRecord>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT target, kind, config, description, tags, enabled, safety_profile, allowed_paths, last_status, created_at, updated_at
                 FROM nodes ORDER BY CASE kind WHEN 'local' THEN 0 WHEN 'ssh' THEN 1 ELSE 2 END, target",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], row_to_node)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())??);
        }
        Ok(out)
    }

    pub fn upsert_node(&self, node: &NodeRecord) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO nodes
             (target, kind, config, description, tags, enabled, safety_profile, allowed_paths, last_status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(target) DO UPDATE SET
               kind=excluded.kind, config=excluded.config, description=excluded.description,
               tags=excluded.tags, enabled=excluded.enabled, safety_profile=excluded.safety_profile,
               allowed_paths=excluded.allowed_paths, last_status=excluded.last_status,
               updated_at=excluded.updated_at",
            params![
                node.target,
                node.kind,
                node.config.to_string(),
                node.description,
                serde_json::to_string(&node.tags).unwrap_or_else(|_| "[]".into()),
                node.enabled as i64,
                node.safety_profile,
                serde_json::to_string(&node.allowed_paths).unwrap_or_else(|_| "[]".into()),
                node.last_status,
                node.created_at,
                node.updated_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn update_node_status(&self, target: &str, status: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE nodes SET last_status = ?1, updated_at = ?2 WHERE target = ?3",
            params![status, now(), target],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn delete_node(&self, target: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let n = conn
            .execute("DELETE FROM nodes WHERE target = ?1", params![target])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    // ---------- Vault ----------
    pub fn insert_secret(&self, row: &SecretRow) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO vault_secrets
             (id, name, kind, nonce, ciphertext, masked_preview, sync_status, remote_id, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.meta.id,
                row.meta.name,
                row.meta.kind,
                row.nonce,
                row.ciphertext,
                row.meta.masked_preview,
                row.meta.sync_status,
                row.meta.remote_id,
                row.meta.updated_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn update_secret(&self, row: &SecretRow) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE vault_secrets SET name=?2, kind=?3, nonce=?4, ciphertext=?5,
             masked_preview=?6, sync_status=?7, remote_id=?8, updated_at=?9 WHERE id=?1",
            params![
                row.meta.id,
                row.meta.name,
                row.meta.kind,
                row.nonce,
                row.ciphertext,
                row.meta.masked_preview,
                row.meta.sync_status,
                row.meta.remote_id,
                row.meta.updated_at,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_secret_sync(
        &self,
        id: &str,
        sync_status: &str,
        remote_id: Option<&str>,
    ) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE vault_secrets SET sync_status=?2, remote_id=?3, updated_at=?4 WHERE id=?1",
            params![id, sync_status, remote_id, now()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    fn row_to_secret(row: &rusqlite::Row<'_>) -> rusqlite::Result<SecretRow> {
        Ok(SecretRow {
            meta: SecretMeta {
                id: row.get(0)?,
                name: row.get(1)?,
                kind: row.get(2)?,
                masked_preview: row.get(5)?,
                sync_status: row.get(6)?,
                remote_id: row.get(7)?,
                updated_at: row.get(8)?,
            },
            nonce: row.get(3)?,
            ciphertext: row.get(4)?,
        })
    }

    pub fn list_secret_rows(&self) -> Result<Vec<SecretRow>, String> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, name, kind, nonce, ciphertext, masked_preview, sync_status, remote_id, updated_at
                 FROM vault_secrets ORDER BY name",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], Self::row_to_secret)
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    pub fn list_secrets(&self) -> Result<Vec<SecretMeta>, String> {
        Ok(self
            .list_secret_rows()?
            .into_iter()
            .map(|r| r.meta)
            .collect())
    }

    pub fn get_secret_row(&self, id: &str) -> Result<Option<SecretRow>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, kind, nonce, ciphertext, masked_preview, sync_status, remote_id, updated_at
             FROM vault_secrets WHERE id = ?1",
            params![id],
            Self::row_to_secret,
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn get_secret_row_by_name(&self, name: &str) -> Result<Option<SecretRow>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, name, kind, nonce, ciphertext, masked_preview, sync_status, remote_id, updated_at
             FROM vault_secrets WHERE name = ?1",
            params![name],
            Self::row_to_secret,
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn delete_secret(&self, id: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let n = conn
            .execute("DELETE FROM vault_secrets WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    #[allow(dead_code)]
    pub fn delete_secret_by_name(&self, name: &str) -> Result<bool, String> {
        let conn = self.lock()?;
        let n = conn
            .execute("DELETE FROM vault_secrets WHERE name = ?1", params![name])
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    // ---------- Settings ----------
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            params![key, value, now()],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn delete_setting(&self, key: &str) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM settings WHERE key = ?1", params![key])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---------- Audit ----------
    pub fn insert_audit(
        &self,
        time: &str,
        tool: &str,
        target: &str,
        summary: &Value,
        result: &Value,
        duration_ms: u128,
        subject: &str,
    ) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO audit_logs (time, tool, target, summary, result, duration_ms, caller_subject)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                time,
                tool,
                target,
                summary.to_string(),
                result.to_string(),
                duration_ms.min(i64::MAX as u128) as i64,
                subject,
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn query_audit(
        &self,
        target: Option<&str>,
        tool: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        let conn = self.lock()?;
        let limit = limit.clamp(1, 1000) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT id, time, tool, target, summary, result, duration_ms, caller_subject
                 FROM audit_logs
                 WHERE (?1 IS NULL OR target = ?1) AND (?2 IS NULL OR tool = ?2)
                 ORDER BY id DESC LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![target, tool, limit], |row| {
                let id: i64 = row.get(0)?;
                let time: String = row.get(1)?;
                let tool: String = row.get(2)?;
                let target: String = row.get(3)?;
                let summary: String = row.get(4)?;
                let result: String = row.get(5)?;
                let duration_ms: i64 = row.get(6)?;
                let caller_subject: String = row.get(7)?;
                Ok(serde_json::json!({
                    "id": id,
                    "time": time,
                    "tool": tool,
                    "target": target,
                    "summary": serde_json::from_str::<Value>(&summary).unwrap_or(Value::String(summary)),
                    "result": serde_json::from_str::<Value>(&result).unwrap_or(Value::String(result)),
                    "duration_ms": duration_ms,
                    "caller_subject": caller_subject,
                }))
            })
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }
}

fn row_to_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<NodeRecord, String>> {
    let target: String = row.get(0)?;
    let kind: String = row.get(1)?;
    let config_raw: String = row.get(2)?;
    let description: String = row.get(3)?;
    let tags_raw: String = row.get(4)?;
    let enabled: i64 = row.get(5)?;
    let safety_profile: String = row.get(6)?;
    let allowed_raw: String = row.get(7)?;
    let last_status: String = row.get(8)?;
    let created_at: String = row.get(9)?;
    let updated_at: String = row.get(10)?;
    let config = serde_json::from_str(&config_raw).unwrap_or(Value::Object(Default::default()));
    let tags = serde_json::from_str(&tags_raw).unwrap_or_default();
    let allowed_paths = serde_json::from_str(&allowed_raw).unwrap_or_default();
    Ok(Ok(NodeRecord {
        target,
        kind,
        config,
        description,
        tags,
        enabled: enabled != 0,
        safety_profile,
        allowed_paths,
        last_status,
        created_at,
        updated_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_store(name: &str) -> Store {
        let path = std::env::temp_dir().join(format!(
            "hajimi-db-{name}-{}-{}.db",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        Store::open(&path).unwrap()
    }

    #[test]
    fn node_crud_and_roundtrip() {
        let store = temp_store("nodes");
        let node = NodeRecord {
            target: "vps1".into(),
            kind: "ssh".into(),
            config: json!({"host":"1.2.3.4","port":22,"user":"root","secret_name":"key1"}),
            description: "test node".into(),
            tags: vec!["prod".into(), "eu".into()],
            enabled: true,
            safety_profile: "guarded".into(),
            allowed_paths: vec!["/srv".into()],
            last_status: "unknown".into(),
            created_at: now(),
            updated_at: now(),
        };
        store.upsert_node(&node).unwrap();
        let got = store.get_node("vps1").unwrap().unwrap();
        assert_eq!(got.tags, vec!["prod", "eu"]);
        assert_eq!(got.config["host"], "1.2.3.4");
        assert_eq!(got.allowed_paths, vec!["/srv"]);
        store.update_node_status("vps1", "online").unwrap();
        assert_eq!(store.get_node("vps1").unwrap().unwrap().last_status, "online");
        assert_eq!(store.list_nodes().unwrap().len(), 1);
        assert!(store.delete_node("vps1").unwrap());
        assert!(store.get_node("vps1").unwrap().is_none());
    }

    #[test]
    fn audit_query_filters_by_target_and_tool() {
        let store = temp_store("audit");
        store
            .insert_audit("t1", "shell_exec", "local", &json!({"command":"ls"}), &json!({"ok":true}), 5, "admin")
            .unwrap();
        store
            .insert_audit("t2", "file_read", "vps1", &json!({"path":"/x"}), &json!({"ok":true}), 2, "admin")
            .unwrap();
        assert_eq!(store.query_audit(None, None, 10).unwrap().len(), 2);
        assert_eq!(store.query_audit(Some("vps1"), None, 10).unwrap().len(), 1);
        assert_eq!(store.query_audit(None, Some("shell_exec"), 10).unwrap().len(), 1);
        let latest = &store.query_audit(None, None, 1).unwrap()[0];
        assert_eq!(latest["tool"], "file_read");
    }

    #[test]
    fn settings_roundtrip() {
        let store = temp_store("settings");
        assert!(store.get_setting("k").unwrap().is_none());
        store.set_setting("k", "v1").unwrap();
        assert_eq!(store.get_setting("k").unwrap().as_deref(), Some("v1"));
        store.set_setting("k", "v2").unwrap();
        assert_eq!(store.get_setting("k").unwrap().as_deref(), Some("v2"));
        store.delete_setting("k").unwrap();
        assert!(store.get_setting("k").unwrap().is_none());
    }
}
