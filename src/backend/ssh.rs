//! Zero-touch SSH backend: invokes the system `ssh`/`scp` binaries with
//! ephemeral 0600 key files or an askpass helper, never requiring an agent on
//! the target VPS.

use super::remote_jobs::{RemoteJob, RemoteJobs, remote_job_id};
use super::{NodeBackend, ShellOutput};
use crate::output::truncate;
use crate::util::{self, shell_quote};
use crate::vault::{SecretKind, Vault};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConfig {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_user")]
    pub user: String,
    pub secret_name: String,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub default_cwd: Option<String>,
}

fn default_port() -> u16 {
    22
}
fn default_user() -> String {
    "root".into()
}

impl SshConfig {
    pub fn from_value(value: &Value) -> Result<Self, String> {
        let cfg: SshConfig =
            serde_json::from_value(value.clone()).map_err(|e| format!("invalid ssh config: {e}"))?;
        if cfg.host.trim().is_empty() {
            return Err("ssh host is required".into());
        }
        if cfg.secret_name.trim().is_empty() {
            return Err("ssh secret_name is required".into());
        }
        Ok(cfg)
    }
    fn user_host(&self) -> String {
        if self.user.trim().is_empty() {
            self.host.clone()
        } else {
            format!("{}@{}", self.user, self.host)
        }
    }
}

struct AuthContext {
    key_path: Option<PathBuf>,
    askpass_path: Option<PathBuf>,
    password: Option<String>,
    cleanup: Vec<PathBuf>,
}

impl Drop for AuthContext {
    fn drop(&mut self) {
        for f in &self.cleanup {
            let _ = std::fs::remove_file(f);
        }
    }
}

#[derive(Clone)]
pub struct SshBackend {
    pub target: String,
    pub cfg: SshConfig,
    pub vault: Arc<Vault>,
    pub state_dir: PathBuf,
    jobs: RemoteJobs,
}

impl SshBackend {
    pub fn new(
        target: String,
        cfg: SshConfig,
        vault: Arc<Vault>,
        state_dir: PathBuf,
    ) -> Self {
        let jobs = RemoteJobs::new(&state_dir);
        Self {
            target,
            cfg,
            vault,
            state_dir,
            jobs,
        }
    }

    pub fn default_cwd(&self) -> String {
        self.cfg
            .default_cwd
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/".into())
    }

    fn auth(&self) -> Result<AuthContext, String> {
        let (meta, secret) = self.vault.get_secret_with_meta(&self.cfg.secret_name)?;
        let kind = SecretKind::parse(&meta.kind)?;
        let run_dir = self.state_dir.join("run");
        std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700));
        }
        let nonce = format!(
            "{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let mut cleanup = Vec::new();
        let use_key = kind == SecretKind::SshKey
            || (kind == SecretKind::Generic && secret.contains("PRIVATE KEY"));
        if use_key {
            let path = run_dir.join(format!("{nonce}.key"));
            let mut body = secret;
            if !body.ends_with('\n') {
                body.push('\n');
            }
            std::fs::write(&path, body).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| e.to_string())?;
            }
            cleanup.push(path.clone());
            Ok(AuthContext {
                key_path: Some(path),
                askpass_path: None,
                password: None,
                cleanup,
            })
        } else {
            let path = run_dir.join(format!("{nonce}.askpass"));
            let script = "#!/bin/sh\nprintf '%s\\n' \"$HAJIMI_SSH_PASSWORD\"\n";
            std::fs::write(&path, script).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| e.to_string())?;
            }
            cleanup.push(path.clone());
            Ok(AuthContext {
                key_path: None,
                askpass_path: Some(path),
                password: Some(secret),
                cleanup,
            })
        }
    }

    fn apply_args(&self, cmd: &mut Command, auth: &AuthContext, scp_port: bool) {
        let known_hosts = self.state_dir.join("known_hosts");
        cmd.arg("-o")
            .arg("StrictHostKeyChecking=accept-new")
            .arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-o")
            .arg("LogLevel=ERROR")
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", known_hosts.display()));
        if scp_port {
            cmd.arg("-P").arg(self.cfg.port.to_string());
        } else {
            cmd.arg("-p").arg(self.cfg.port.to_string());
        }
        if let Some(jump) = self.cfg.proxy_jump.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("-J").arg(jump);
        }
        if let Some(key) = &auth.key_path {
            cmd.arg("-i")
                .arg(key)
                .arg("-o")
                .arg("IdentitiesOnly=yes")
                .arg("-o")
                .arg("BatchMode=yes");
        } else if let Some(askpass) = &auth.askpass_path {
            cmd.env("SSH_ASKPASS", askpass)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":0")
                .env(
                    "HAJIMI_SSH_PASSWORD",
                    auth.password.as_deref().unwrap_or_default(),
                )
                .arg("-o")
                .arg("BatchMode=no")
                .arg("-o")
                .arg("PreferredAuthentications=password")
                .arg("-o")
                .arg("PubkeyAuthentication=no");
        }
        // Never leak service secrets into ssh child environments.
        cmd.env_remove("OAUTH_SIGNING_KEY")
            .env_remove("OAUTH_ADMIN_PASSWORD")
            .env_remove("HAJIMI_PAW_VAULT_KEY")
            .env_remove("GEMINI_MCP_VAULT_KEY");
    }

    async fn run_ssh_bytes(
        &self,
        remote_command: &str,
        stdin: Option<Vec<u8>>,
        timeout_secs: u64,
    ) -> Result<(Option<i32>, Vec<u8>, Vec<u8>, bool), String> {
        let auth = self.auth()?;
        let mut cmd = Command::new("ssh");
        cmd.arg("-T");
        self.apply_args(&mut cmd, &auth, false);
        cmd.arg(self.cfg.user_host()).arg(remote_command);
        let result = run_child(cmd, stdin, timeout_secs).await;
        drop(auth);
        result
    }

    async fn run_ssh(
        &self,
        remote_command: &str,
        stdin: Option<&str>,
        timeout_secs: u64,
    ) -> Result<ShellOutput, String> {
        let (code, out, err, timed_out) = self
            .run_ssh_bytes(
                remote_command,
                stdin.map(|s| s.as_bytes().to_vec()),
                timeout_secs,
            )
            .await?;
        Ok(ShellOutput {
            exit_code: code,
            stdout: truncate(&out),
            stderr: truncate(&err),
            timed_out,
        })
    }

    async fn ssh_stdout(&self, remote_command: &str, timeout_secs: u64) -> Result<Vec<u8>, String> {
        let (code, out, err, timed_out) = self
            .run_ssh_bytes(remote_command, None, timeout_secs)
            .await?;
        if timed_out {
            return Err("ssh command timed out".into());
        }
        if code != Some(0) {
            return Err(format!(
                "remote command failed (exit {:?}): {}",
                code,
                String::from_utf8_lossy(&err).trim()
            ));
        }
        Ok(out)
    }

    pub async fn scp_upload(&self, local_path: &str, remote_path: &str) -> Result<(), String> {
        let auth = self.auth()?;
        let mut cmd = Command::new("scp");
        cmd.arg("-T");
        self.apply_args(&mut cmd, &auth, true);
        cmd.arg(local_path)
            .arg(format!("{}:{}", self.cfg.user_host(), remote_path));
        let (code, _out, err, timed_out) = run_child(cmd, None, 120).await?;
        drop(auth);
        if timed_out || code != Some(0) {
            return Err(format!(
                "scp upload failed: {}",
                String::from_utf8_lossy(&err).trim()
            ));
        }
        Ok(())
    }

    pub async fn scp_download(&self, remote_path: &str, local_path: &str) -> Result<(), String> {
        let auth = self.auth()?;
        let mut cmd = Command::new("scp");
        cmd.arg("-T");
        self.apply_args(&mut cmd, &auth, true);
        cmd.arg(format!("{}:{}", self.cfg.user_host(), remote_path))
            .arg(local_path);
        let (code, _out, err, timed_out) = run_child(cmd, None, 120).await?;
        drop(auth);
        if timed_out || code != Some(0) {
            return Err(format!(
                "scp download failed: {}",
                String::from_utf8_lossy(&err).trim()
            ));
        }
        Ok(())
    }
}

async fn run_child(
    mut cmd: Command,
    stdin: Option<Vec<u8>>,
    timeout_secs: u64,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>, bool), String> {
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(data) = stdin {
        if let Some(mut i) = child.stdin.take() {
            let _ = i.write_all(&data).await;
        }
    } else {
        drop(child.stdin.take());
    }
    let mut out = child.stdout.take().ok_or_else(|| "missing stdout".to_string())?;
    let mut err = child.stderr.take().ok_or_else(|| "missing stderr".to_string())?;
    let readers = tokio::spawn(async move {
        let mut o = Vec::new();
        let mut e = Vec::new();
        let _ = tokio::join!(out.read_to_end(&mut o), err.read_to_end(&mut e));
        (o, e)
    });
    let waited = timeout(Duration::from_secs(timeout_secs.max(1)), child.wait()).await;
    let (code, timed_out) = match waited {
        Ok(Ok(status)) => (status.code(), false),
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, true)
        }
    };
    let (o, e) = readers.await.unwrap_or_default();
    Ok((code, o, e, timed_out))
}

#[async_trait]
impl NodeBackend for SshBackend {
    fn kind(&self) -> &'static str {
        "ssh"
    }

    async fn shell_exec(
        &self,
        command: &str,
        cwd: &str,
        timeout_secs: u64,
        stdin: Option<&str>,
    ) -> Result<ShellOutput, String> {
        let cwd = if cwd.trim().is_empty() {
            self.default_cwd()
        } else {
            cwd.to_string()
        };
        let remote = format!(
            "cd -- {} && bash -lc {}",
            shell_quote(&cwd),
            shell_quote(command)
        );
        self.run_ssh(&remote, stdin, timeout_secs).await
    }

    async fn file_read(&self, path: &str, offset: usize, limit: usize) -> Result<Value, String> {
        let bytes = self.raw_read(path).await?;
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
        self.raw_write(path, content.as_bytes()).await?;
        Ok(json!({"ok": true, "path": path, "bytes": content.len()}))
    }

    async fn file_edit(&self, path: &str, old: &str, new: &str) -> Result<Value, String> {
        let bytes = self.raw_read(path).await?;
        let text = String::from_utf8(bytes)
            .map_err(|_| "binary file rejected (not UTF-8)".to_string())?;
        let updated = util::exact_replace(&text, old, new)?;
        self.raw_write(path, updated.as_bytes()).await?;
        Ok(json!({"ok": true, "path": path}))
    }

    async fn dir_list(&self, path: &str) -> Result<Value, String> {
        let remote = format!(
            "p={p}\nif [ ! -d \"$p\" ]; then echo 'not a directory' >&2; exit 1; fi\nfind \"$p\" -mindepth 1 -maxdepth 1 -printf '%f\\t%y\\t%s\\t%T@\\n' 2>/dev/null",
            p = shell_quote(path)
        );
        let out = self.ssh_stdout(&remote, 30).await?;
        let text = String::from_utf8_lossy(&out);
        let mut entries = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.splitn(4, '\t').collect();
            if parts.len() < 4 {
                continue;
            }
            let kind = match parts[1] {
                "d" => "directory",
                "f" => "file",
                _ => "other",
            };
            let modified = parts[3]
                .parse::<f64>()
                .ok()
                .and_then(|secs| chrono::DateTime::from_timestamp(secs as i64, 0))
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_else(|| parts[3].to_string());
            entries.push(json!({
                "name": parts[0],
                "type": kind,
                "size": parts[2].parse::<u64>().unwrap_or(0),
                "modified": modified
            }));
        }
        Ok(json!({"ok": true, "path": path, "entries": entries}))
    }

    async fn system_info(&self) -> Result<Value, String> {
        let remote = r#"echo __HOST__; hostname 2>/dev/null || true
echo __UPTIME__; cat /proc/uptime 2>/dev/null || true
echo __LOAD__; cat /proc/loadavg 2>/dev/null || true
echo __MEM__; head -n 8 /proc/meminfo 2>/dev/null || true
echo __DISK__; df -h / 2>/dev/null || true
echo __PORTS__; (ss -ltn 2>/dev/null || true)
echo __SERVICES__; for s in xray docker cloudflared hajimi-paw gemini-mcp; do printf '%s=' "$s"; systemctl is-active "$s" 2>/dev/null || true; done
echo __END__"#;
        let output = self.run_ssh(remote, None, 20).await?;
        let mut sections: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
        let mut current = "";
        for line in output.stdout.lines() {
            if line.starts_with("__") && line.ends_with("__") {
                current = match line {
                    "__HOST__" => "host",
                    "__UPTIME__" => "uptime",
                    "__LOAD__" => "load",
                    "__MEM__" => "mem",
                    "__DISK__" => "disk",
                    "__PORTS__" => "ports",
                    "__SERVICES__" => "services",
                    _ => current,
                };
                sections.entry(current).or_default();
            } else if !current.is_empty() {
                sections.entry(current).or_default().push(line);
            }
        }
        let join = |k: &str| sections.get(k).map(|v| v.join("\n")).unwrap_or_default();
        Ok(json!({
            "ok": true,
            "hostname": join("host").trim(),
            "uptime": join("uptime").trim(),
            "load": join("load").trim(),
            "memory": sections.get("mem").cloned().unwrap_or_default(),
            "disk": join("disk"),
            "services": join("services"),
            "listening_ports": join("ports")
        }))
    }

    async fn job_start(&self, command: &str, cwd: &str) -> Result<String, String> {
        let cwd = if cwd.trim().is_empty() {
            self.default_cwd()
        } else {
            cwd.to_string()
        };
        let id = remote_job_id("ssh", &self.target);
        let log_path = format!("/tmp/hajimi-paw-jobs/{id}.log");
        let inner = format!("cd -- {} && {}", shell_quote(&cwd), command);
        let remote = format!(
            "mkdir -p /tmp/hajimi-paw-jobs && setsid bash -lc {inner} > {log} 2>&1 < /dev/null & echo $!",
            inner = shell_quote(&inner),
            log = shell_quote(&log_path)
        );
        let out = self.ssh_stdout(&remote, 15).await?;
        let pid = String::from_utf8_lossy(&out)
            .lines()
            .rev()
            .find_map(|l| l.trim().parse::<i64>().ok());
        let job = RemoteJob {
            id: id.clone(),
            target: self.target.clone(),
            kind: "ssh".into(),
            command: command.to_string(),
            cwd,
            pid,
            log_path,
            status: "running".into(),
            exit_code: None,
            created_at: Utc::now().to_rfc3339(),
        };
        self.jobs.save(&job)?;
        Ok(id)
    }

    async fn job_output(&self, job_id: &str, tail_lines: usize) -> Result<Value, String> {
        let mut job = self.jobs.load(job_id)?;
        let remote = format!(
            "tail -n {} -- {} 2>/dev/null || true",
            tail_lines.clamp(1, 10_000),
            shell_quote(&job.log_path)
        );
        let output = self
            .run_ssh(&remote, None, 15)
            .await
            .map(|o| o.stdout)
            .unwrap_or_default();
        if job.status == "running" {
            if let Some(pid) = job.pid {
                let check = format!(
                    "if kill -0 {} >/dev/null 2>&1; then printf running; else printf exited; fi",
                    pid
                );
                if let Ok(status) = self.ssh_stdout(&check, 10).await {
                    let s = String::from_utf8_lossy(&status).trim().to_string();
                    if !s.is_empty() && s != job.status {
                        job.status = s;
                        let _ = self.jobs.save(&job);
                    }
                }
            }
        }
        Ok(json!({
            "job_id": job.id,
            "target": job.target,
            "status": job.status,
            "exit_code": job.exit_code,
            "pid": job.pid,
            "output": output
        }))
    }

    async fn job_kill(&self, job_id: &str) -> Result<Value, String> {
        let mut job = self.jobs.load(job_id)?;
        if job.status != "running" {
            return Ok(json!({"job_id": job.id, "status": job.status, "message": "already finished"}));
        }
        if let Some(pid) = job.pid {
            let remote = format!(
                "kill -TERM -- -{pid} 2>/dev/null || kill -TERM {pid} 2>/dev/null || true"
            );
            let _ = self.run_ssh(&remote, None, 10).await;
        }
        job.status = "killed".into();
        job.exit_code = Some(137);
        self.jobs.save(&job)?;
        Ok(json!({"job_id": job.id, "status": "killed"}))
    }

    async fn job_list(&self) -> Result<Vec<Value>, String> {
        Ok(self
            .jobs
            .list(Some(&self.target))
            .into_iter()
            .map(|j| {
                json!({
                    "id": j.id,
                    "job_id": j.id,
                    "command": j.command,
                    "status": j.status,
                    "exit_code": j.exit_code,
                    "pid": j.pid,
                    "target": j.target,
                    "kind": j.kind
                })
            })
            .collect())
    }

    async fn raw_read(&self, path: &str) -> Result<Vec<u8>, String> {
        let remote = format!("cat -- {}", shell_quote(path));
        self.ssh_stdout(&remote, 60).await
    }

    async fn raw_write(&self, path: &str, data: &[u8]) -> Result<Value, String> {
        let p = shell_quote(path);
        let remote = format!(
            "set -e\np={p}\nmkdir -p -- \"$(dirname -- \"$p\")\"\nif [ -f \"$p\" ]; then cp -- \"$p\" \"$p.bak\"; fi\ncat > \"$p\""
        );
        let (code, _out, err, timed_out) = self
            .run_ssh_bytes(&remote, Some(data.to_vec()), 60)
            .await?;
        if timed_out || code != Some(0) {
            return Err(format!(
                "remote write failed: {}",
                String::from_utf8_lossy(&err).trim()
            ));
        }
        Ok(json!({"ok": true, "path": path, "bytes": data.len()}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_parses_and_validates() {
        let cfg = SshConfig::from_value(&json!({
            "host": "203.0.113.10",
            "user": "deploy",
            "secret_name": "vps-key"
        }))
        .unwrap();
        assert_eq!(cfg.port, 22);
        assert_eq!(cfg.user, "deploy");
        assert!(SshConfig::from_value(&json!({"host": "", "secret_name": "x"})).is_err());
        assert!(SshConfig::from_value(&json!({"host": "h"})).is_err());
    }

    #[test]
    fn ssh_config_defaults() {
        let cfg = SshConfig::from_value(&json!({"host":"h","secret_name":"s"})).unwrap();
        assert_eq!(cfg.port, 22);
        assert_eq!(cfg.user, "root");
    }

    #[test]
    fn shell_escaping_safe_for_remote_commands() {
        let p = shell_quote("/tmp/a b; rm -rf /");
        assert_eq!(p, "'/tmp/a b; rm -rf /'");
        let quoted = shell_quote("echo 'hi' && touch /tmp/x");
        assert_eq!(quoted, "'echo '\\''hi'\\'' && touch /tmp/x'");
    }
}
