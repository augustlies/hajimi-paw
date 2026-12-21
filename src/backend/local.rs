use super::{NodeBackend, ShellOutput};
use crate::{jobs::JobManager, output::truncate, util};
use async_trait::async_trait;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone)]
pub struct LocalBackend {
    pub jobs: JobManager,
    pub default_cwd: String,
}

impl LocalBackend {
    pub fn new(jobs: JobManager, default_cwd: String) -> Self {
        Self { jobs, default_cwd }
    }
}

#[async_trait]
impl NodeBackend for LocalBackend {
    fn kind(&self) -> &'static str {
        "local"
    }

    async fn shell_exec(
        &self,
        command: &str,
        cwd: &str,
        timeout_secs: u64,
        stdin: Option<&str>,
    ) -> Result<ShellOutput, String> {
        let cwd = if cwd.trim().is_empty() {
            self.default_cwd.as_str()
        } else {
            cwd
        };
        let (code, stdout, stderr, timed_out) =
            crate::jobs::run_shell(command, cwd, timeout_secs, stdin).await?;
        Ok(ShellOutput {
            exit_code: code,
            stdout,
            stderr,
            timed_out,
        })
    }

    async fn file_read(&self, path: &str, offset: usize, limit: usize) -> Result<Value, String> {
        let bytes = tokio::fs::read(path).await.map_err(|e| e.to_string())?;
        let (offset, shown, total) = util::read_page(&bytes, offset, limit)?;
        Ok(json!({
            "ok": true,
            "path": path,
            "offset": offset,
            "lines": shown,
            "total_lines": total
        }))
    }

    async fn file_write(&self, path: &str, content: &str) -> Result<Value, String> {
        let p = Path::new(path);
        if let Ok(meta) = tokio::fs::metadata(p).await {
            if meta.is_file() {
                util::backup_file(p).map_err(|e| e.to_string())?;
            }
        }
        if let Some(parent) = p.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| e.to_string())?;
        }
        tokio::fs::write(p, content.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "path": path, "bytes": content.len()}))
    }

    async fn file_edit(&self, path: &str, old: &str, new: &str) -> Result<Value, String> {
        let bytes = tokio::fs::read(path).await.map_err(|e| e.to_string())?;
        let text = String::from_utf8(bytes)
            .map_err(|_| "binary file rejected (not UTF-8)".to_string())?;
        let updated = util::exact_replace(&text, old, new)?;
        util::backup_file(Path::new(path)).map_err(|e| e.to_string())?;
        tokio::fs::write(path, updated)
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "path": path}))
    }

    async fn dir_list(&self, path: &str) -> Result<Value, String> {
        let mut rd = tokio::fs::read_dir(path).await.map_err(|e| e.to_string())?;
        let mut entries = Vec::new();
        while let Ok(Some(e)) = rd.next_entry().await {
            let meta = e.metadata().await.ok();
            entries.push(json!({
                "name": e.file_name().to_string_lossy(),
                "type": meta.as_ref().map(|m| if m.is_dir() { "directory" } else if m.is_file() { "file" } else { "other" }),
                "size": meta.as_ref().map(|m| m.len()),
                "modified": meta.and_then(|m| m.modified().ok()).map(|t| format!("{:?}", t))
            }));
        }
        Ok(json!({"ok": true, "path": path, "entries": entries}))
    }

    async fn system_info(&self) -> Result<Value, String> {
        let uptime = tokio::fs::read_to_string("/proc/uptime")
            .await
            .unwrap_or_default();
        let load = tokio::fs::read_to_string("/proc/loadavg")
            .await
            .unwrap_or_default();
        let mem = tokio::fs::read_to_string("/proc/meminfo")
            .await
            .unwrap_or_default();
        let host = tokio::fs::read_to_string("/etc/hostname")
            .await
            .unwrap_or_default();
        let (_, disk, _, _) = crate::jobs::run_shell("df -h /", "/", 10, None)
            .await
            .unwrap_or((None, String::new(), String::new(), false));
        let (_, ports, _, _) =
            crate::jobs::run_shell("ss -ltn 2>/dev/null || true", "/", 10, None)
                .await
                .unwrap_or((None, String::new(), String::new(), false));
        let (_, services, _, _) = crate::jobs::run_shell(
            "for s in xray docker cloudflared hajimi-paw gemini-mcp; do printf '%s=' \"$s\"; systemctl is-active \"$s\" 2>/dev/null || true; done",
            "/",
            10,
            None,
        )
        .await
        .unwrap_or((None, String::new(), String::new(), false));
        Ok(json!({
            "ok": true,
            "hostname": host.trim(),
            "uptime": uptime.trim(),
            "load": load.trim(),
            "memory": mem.lines().take(8).collect::<Vec<_>>(),
            "disk": disk,
            "services": services,
            "listening_ports": ports
        }))
    }

    async fn job_start(&self, command: &str, cwd: &str) -> Result<String, String> {
        let cwd = if cwd.trim().is_empty() {
            self.default_cwd.clone()
        } else {
            cwd.to_string()
        };
        self.jobs.start(command.to_string(), cwd, Vec::new()).await
    }

    async fn job_output(&self, job_id: &str, tail_lines: usize) -> Result<Value, String> {
        self.jobs.output(job_id, tail_lines).await
    }

    async fn job_kill(&self, job_id: &str) -> Result<Value, String> {
        self.jobs.kill(job_id).await
    }

    async fn job_list(&self) -> Result<Vec<Value>, String> {
        Ok(self
            .jobs
            .list()
            .await
            .into_iter()
            .map(|j| {
                json!({
                    "id": j.id,
                    "job_id": j.id,
                    "command": j.command,
                    "status": j.status,
                    "exit_code": j.exit_code,
                    "pid": j.pid,
                    "target": "local",
                    "kind": "local"
                })
            })
            .collect())
    }

    async fn raw_read(&self, path: &str) -> Result<Vec<u8>, String> {
        tokio::fs::read(path).await.map_err(|e| e.to_string())
    }

    async fn raw_write(&self, path: &str, data: &[u8]) -> Result<Value, String> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| e.to_string())?;
        }
        tokio::fs::write(p, data).await.map_err(|e| e.to_string())?;
        Ok(json!({"ok": true, "path": path, "bytes": data.len()}))
    }
}

// Keep truncate referenced for consistency if needed by other modules.
#[allow(dead_code)]
fn _truncate(bytes: &[u8]) -> String {
    truncate(bytes)
}
