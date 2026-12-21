//! InstaBox provider backend (`https://api.instabox.sh/v1` by default).
//! Supports multiple API tokens per provider (one backend per machine).

use super::remote_jobs::{RemoteJob, RemoteJobs, remote_job_id};
use super::{NodeBackend, ShellOutput};
use crate::output::truncate;
use crate::util::{self, shell_quote};
use async_trait::async_trait;
use chrono::Utc;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Machine {
    pub id: String,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub raw_status: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Template {
    pub id: String,
    pub name: String,
    #[serde(flatten)]
    pub extra: Value,
}

fn normalize_status(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "running" | "online" | "active" | "ready" => "online".into(),
        "suspended" | "paused" | "hibernated" => "suspended".into(),
        "stopped" | "offline" | "exited" | "terminated" | "dead" => "offline".into(),
        "error" | "failed" | "crashed" => "error".into(),
        "starting" | "booting" | "pending" | "creating" | "resuming" => "starting".into(),
        other if other.is_empty() => "unknown".into(),
        other => other.to_string(),
    }
}

/// Parse machine listings from several common API envelope shapes.
pub fn parse_machines(value: &Value) -> Result<Vec<Machine>, String> {
    let array = if let Some(a) = value.as_array() {
        a
    } else if let Some(a) = value
        .get("machines")
        .or_else(|| value.get("data"))
        .or_else(|| value.get("items"))
        .and_then(Value::as_array)
    {
        a
    } else if value.is_object() {
        // Single machine object.
        return parse_machine(value).map(|m| vec![m]);
    } else {
        return Err("unexpected InstaBox machines response".into());
    };
    let mut out = Vec::new();
    for item in array {
        out.push(parse_machine(item)?);
    }
    Ok(out)
}

fn parse_machine(value: &Value) -> Result<Machine, String> {
    let id = value
        .get("id")
        .or_else(|| value.get("machine_id"))
        .or_else(|| value.get("uuid"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .ok_or_else(|| "InstaBox machine missing id".to_string())?;
    let name = value
        .get("name")
        .or_else(|| value.get("machine_name"))
        .or_else(|| value.get("hostname"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| id.clone());
    let raw_status = value
        .get("status")
        .or_else(|| value.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    Ok(Machine {
        id,
        name,
        status: normalize_status(&raw_status),
        raw_status,
    })
}

pub fn parse_templates(value: &Value) -> Vec<Template> {
    let arr = value
        .as_array()
        .or_else(|| value.get("templates").and_then(Value::as_array))
        .or_else(|| value.get("data").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default();
    arr.into_iter()
        .filter_map(|item| {
            let id = item
                .get("id")
                .or_else(|| item.get("slug"))
                .and_then(Value::as_str)?
                .to_string();
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let mut map = item.as_object().cloned().unwrap_or_default();
            map.remove("id");
            map.remove("name");
            Some(Template {
                id,
                name,
                extra: Value::Object(map),
            })
        })
        .collect()
}

/// Parse an exec API response into a normalized shell output.
pub fn parse_exec_response(value: &Value) -> ShellOutput {
    let v = value.get("data").filter(|d| d.is_object()).unwrap_or(value);
    let exit_code = v
        .get("exit_code")
        .or_else(|| v.get("exitCode"))
        .or_else(|| v.get("code"))
        .or_else(|| v.get("returncode"))
        .and_then(|c| c.as_i64())
        .map(|c| c as i32);
    let stdout = v
        .get("stdout")
        .or_else(|| v.get("output"))
        .or_else(|| v.get("result"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let stderr = v
        .get("stderr")
        .or_else(|| v.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let timed_out = v
        .get("timed_out")
        .or_else(|| v.get("timeout"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    ShellOutput {
        exit_code,
        stdout: truncate(stdout.as_bytes()),
        stderr: truncate(stderr.as_bytes()),
        timed_out,
    }
}

fn pct_encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Clone)]
pub struct InstaBoxClient {
    pub base_url: String,
    token: String,
    http: Client,
}

impl InstaBoxClient {
    pub fn new(base_url: String, token: String) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            http,
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout_secs: u64,
    ) -> Result<(u16, Value), String> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .request(method.clone(), &url)
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(timeout_secs.clamp(1, 300)));
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("InstaBox {method} {path} failed: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| e.to_string())?;
        if text.trim().is_empty() {
            return Ok((status, Value::Null));
        }
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        Ok((status, value))
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout_secs: u64,
    ) -> Result<Value, String> {
        let (status, value) = self.send(method, path, body, timeout_secs).await?;
        if !(200..300).contains(&status) {
            return Err(format!(
                "InstaBox API error {status}: {}",
                value.to_string().chars().take(300).collect::<String>()
            ));
        }
        Ok(value)
    }

    pub async fn list_machines(&self) -> Result<Vec<Machine>, String> {
        let v = self
            .request(Method::GET, "/machines", None, 15)
            .await?;
        parse_machines(&v)
    }

    pub async fn list_templates(&self) -> Result<Vec<Template>, String> {
        let v = self
            .request(Method::GET, "/templates", None, 15)
            .await?;
        Ok(parse_templates(&v))
    }

    pub async fn create_machine(&self, payload: Value) -> Result<Value, String> {
        self.request(Method::POST, "/machines", Some(payload), 60)
            .await
    }

    pub async fn machine_action(
        &self,
        machine_id: &str,
        action: &str,
        extra: Value,
    ) -> Result<Value, String> {
        let id = pct_encode(machine_id);
        let mut body = extra;
        if body.is_null() {
            body = json!({});
        }
        if action == "delete" {
            return self
                .request(Method::DELETE, &format!("/machines/{id}"), None, 60)
                .await;
        }
        let (status, value) = self
            .send(
                Method::POST,
                &format!("/machines/{id}/{action}"),
                Some(body.clone()),
                60,
            )
            .await?;
        if status == 404 || status == 405 {
            let (status2, value2) = self
                .send(
                    Method::POST,
                    &format!("/machines/{id}/actions/{action}"),
                    Some(body),
                    60,
                )
                .await?;
            if (200..300).contains(&status2) {
                return Ok(value2);
            }
            return Err(format!(
                "InstaBox action '{action}' failed ({status2}): {}",
                value2.to_string().chars().take(300).collect::<String>()
            ));
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "InstaBox action '{action}' failed ({status}): {}",
                value.to_string().chars().take(300).collect::<String>()
            ));
        }
        Ok(value)
    }
}

#[derive(Clone)]
pub struct InstaBoxBackend {
    pub target: String,
    pub client: InstaBoxClient,
    pub machine_id: String,
    pub machine_name: String,
    jobs: RemoteJobs,
    default_cwd: String,
}

impl InstaBoxBackend {
    pub fn new(
        target: String,
        client: InstaBoxClient,
        machine_id: String,
        machine_name: String,
        state_dir: PathBuf,
        default_cwd: Option<String>,
    ) -> Self {
        let jobs = RemoteJobs::new(&state_dir);
        Self {
            target,
            client,
            machine_id,
            machine_name,
            jobs,
            default_cwd: default_cwd.unwrap_or_else(|| "/".into()),
        }
    }

    async fn exec(
        &self,
        command: &str,
        cwd: &str,
        timeout_secs: u64,
        stdin: Option<&str>,
    ) -> Result<ShellOutput, String> {
        let id = pct_encode(&self.machine_id);
        let body = json!({
            "command": command,
            "cwd": if cwd.trim().is_empty() { self.default_cwd.as_str() } else { cwd },
            "timeout_secs": timeout_secs,
            "stdin": stdin
        });
        let v = self
            .client
            .request(
                Method::POST,
                &format!("/machines/{id}/exec"),
                Some(body),
                timeout_secs + 15,
            )
            .await?;
        Ok(parse_exec_response(&v))
    }

    async fn file_content_get(&self, path: &str) -> Result<Vec<u8>, String> {
        let id = pct_encode(&self.machine_id);
        let path_q = pct_encode(path);
        let resp = self
            .client
            .http
            .get(format!(
                "{}/machines/{id}/files/content?path={path_q}",
                self.client.base_url
            ))
            .bearer_auth(&self.client.token)
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .map_err(|e| format!("InstaBox file read failed: {e}"))?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
        if !status.is_success() {
            return Err(format!(
                "InstaBox file read returned {status}: {}",
                String::from_utf8_lossy(&bytes).chars().take(240).collect::<String>()
            ));
        }
        let text = String::from_utf8_lossy(&bytes).to_string();
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if let Some(c) = v
                .get("content")
                .or_else(|| v.get("data").and_then(|d| d.get("content")))
                .and_then(Value::as_str)
            {
                return Ok(c.as_bytes().to_vec());
            }
        }
        Ok(bytes.to_vec())
    }
}

#[async_trait]
impl NodeBackend for InstaBoxBackend {
    fn kind(&self) -> &'static str {
        "instabox"
    }

    async fn shell_exec(
        &self,
        command: &str,
        cwd: &str,
        timeout_secs: u64,
        stdin: Option<&str>,
    ) -> Result<ShellOutput, String> {
        self.exec(command, cwd, timeout_secs, stdin).await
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
        let id = pct_encode(&self.machine_id);
        let path_q = pct_encode(path);
        let v = self
            .client
            .request(
                Method::GET,
                &format!("/machines/{id}/files?path={path_q}"),
                None,
                30,
            )
            .await?;
        let arr = v
            .as_array()
            .or_else(|| v.get("entries").and_then(Value::as_array))
            .or_else(|| v.get("files").and_then(Value::as_array))
            .or_else(|| v.get("data").and_then(Value::as_array))
            .cloned()
            .unwrap_or_default();
        let entries: Vec<Value> = arr
            .into_iter()
            .map(|e| {
                let name = e
                    .get("name")
                    .or_else(|| e.get("path"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let is_dir = e
                    .get("is_dir")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || e.get("type").and_then(Value::as_str) == Some("directory")
                    || e.get("kind").and_then(Value::as_str) == Some("dir");
                let modified = e
                    .get("modified")
                    .or_else(|| e.get("mtime"))
                    .or_else(|| e.get("modified_at"))
                    .cloned()
                    .unwrap_or(Value::Null);
                json!({
                    "name": name,
                    "type": if is_dir { "directory" } else { "file" },
                    "size": e.get("size").cloned().unwrap_or(json!(0)),
                    "modified": modified
                })
            })
            .collect();
        Ok(json!({"ok": true, "path": path, "entries": entries}))
    }

    async fn system_info(&self) -> Result<Value, String> {
        let id = pct_encode(&self.machine_id);
        let metrics = self
            .client
            .request(Method::GET, &format!("/machines/{id}/metrics"), None, 15)
            .await;
        let disk = self
            .client
            .request(Method::GET, &format!("/machines/{id}/disk"), None, 15)
            .await;
        if metrics.is_err() && disk.is_err() {
            return Err(format!(
                "InstaBox system_info failed: metrics={:?}; disk={:?}",
                metrics.err(),
                disk.err()
            ));
        }
        let metrics = metrics.unwrap_or(Value::Null);
        let disk = disk.unwrap_or(Value::Null);
        let hostname = metrics
            .get("hostname")
            .and_then(Value::as_str)
            .unwrap_or(&self.machine_name);
        Ok(json!({
            "ok": true,
            "hostname": hostname,
            "machine_id": self.machine_id,
            "metrics": metrics,
            "disk": disk
        }))
    }

    async fn job_start(&self, command: &str, cwd: &str) -> Result<String, String> {
        let cwd = if cwd.trim().is_empty() {
            self.default_cwd.clone()
        } else {
            cwd.to_string()
        };
        let id = remote_job_id("ib", &self.target);
        let log_path = format!("/tmp/hajimi-paw-jobs/{id}.log");
        let inner = format!("cd -- {} && {}", shell_quote(&cwd), command);
        let remote = format!(
            "mkdir -p /tmp/hajimi-paw-jobs && setsid bash -lc {inner} > {log} 2>&1 < /dev/null & echo $!",
            inner = shell_quote(&inner),
            log = shell_quote(&log_path)
        );
        let out = self.exec(&remote, "/", 20, None).await?;
        let pid = out
            .stdout
            .lines()
            .rev()
            .find_map(|l| l.trim().parse::<i64>().ok());
        let job = RemoteJob {
            id: id.clone(),
            target: self.target.clone(),
            kind: "instabox".into(),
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
        let cmd = format!(
            "tail -n {} -- {} 2>/dev/null || true",
            tail_lines.clamp(1, 10_000),
            shell_quote(&job.log_path)
        );
        let output = self
            .exec(&cmd, "/", 15, None)
            .await
            .map(|o| o.stdout)
            .unwrap_or_default();
        if job.status == "running" {
            if let Some(pid) = job.pid {
                let cmd = format!(
                    "if kill -0 {pid} >/dev/null 2>&1; then printf running; else printf exited; fi"
                );
                if let Ok(o) = self.exec(&cmd, "/", 10, None).await {
                    let s = o.stdout.trim().to_string();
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
            let cmd = format!(
                "kill -TERM -- -{pid} 2>/dev/null || kill -TERM {pid} 2>/dev/null || true"
            );
            let _ = self.exec(&cmd, "/", 10, None).await;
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
        self.file_content_get(path).await
    }

    async fn raw_write(&self, path: &str, data: &[u8]) -> Result<Value, String> {
        let id = pct_encode(&self.machine_id);
        let path_q = pct_encode(path);
        let content = String::from_utf8_lossy(data).to_string();
        let v = self
            .client
            .request(
                Method::PUT,
                &format!("/machines/{id}/files/content?path={path_q}"),
                Some(json!({"path": path, "content": content})),
                60,
            )
            .await?;
        Ok(json!({"ok": true, "path": path, "bytes": data.len(), "response": v}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiple_machine_envelopes() {
        let direct = json!([
            {"id": "m1", "name": "alpha", "status": "running"},
            {"machine_id": 42, "hostname": "beta", "state": "suspended"}
        ]);
        let machines = parse_machines(&direct).unwrap();
        assert_eq!(machines.len(), 2);
        assert_eq!(machines[0].status, "online");
        assert_eq!(machines[1].id, "42");
        assert_eq!(machines[1].name, "beta");
        assert_eq!(machines[1].status, "suspended");

        let wrapped = json!({"machines": [{"id": "x", "name": "x", "status": "stopped"}]});
        let m = parse_machines(&wrapped).unwrap();
        assert_eq!(m[0].status, "offline");

        let data = json!({"data": [{"id": "y", "status": "error"}]});
        let m = parse_machines(&data).unwrap();
        assert_eq!(m[0].name, "y");
        assert_eq!(m[0].status, "error");
    }

    #[test]
    fn parses_exec_response_variants() {
        let out = parse_exec_response(&json!({
            "stdout": "hello\n",
            "stderr": "warn",
            "exit_code": 0
        }));
        assert_eq!(out.stdout, "hello\n");
        assert_eq!(out.stderr, "warn");
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);

        let out = parse_exec_response(&json!({
            "data": {"output": "nested", "returncode": 7, "timeout": true}
        }));
        assert_eq!(out.stdout, "nested");
        assert_eq!(out.exit_code, Some(7));
        assert!(out.timed_out);
    }

    #[test]
    fn parses_templates() {
        let t = parse_templates(&json!({"templates": [{"id": "ubuntu", "name": "Ubuntu 24.04", "cpu": 2}]}));
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].id, "ubuntu");
        assert_eq!(t[0].extra["cpu"], 2);
    }

    #[test]
    fn percent_encodes_paths() {
        assert_eq!(pct_encode("a b/c?d"), "a%20b%2Fc%3Fd");
    }

    #[tokio::test]
    async fn client_queries_mock_server_with_bearer_token() {
        use mcp_server_core::axum::{Router, routing::get, extract::State, Json};
        let app = Router::new().route(
            "/machines",
            get(|State(_auth): State<String>, headers: mcp_server_core::axum::http::HeaderMap| async move {
                let token = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if token != "Bearer test-token" {
                    return (mcp_server_core::axum::http::StatusCode::UNAUTHORIZED, Json(json!({"error":"no"})));
                }
                (mcp_server_core::axum::http::StatusCode::OK, Json(json!({"machines":[{"id":"m1","name":"demo","status":"running"}]})))
            }),
        ).with_state("test-token".to_string());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = mcp_server_core::axum::serve(listener, app).await;
        });
        let client = InstaBoxClient::new(format!("http://{addr}"), "test-token".into());
        let machines = client.list_machines().await.unwrap();
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].name, "demo");
        assert_eq!(machines[0].status, "online");
        let bad = InstaBoxClient::new(format!("http://{addr}"), "wrong".into());
        assert!(bad.list_machines().await.is_err());
        handle.abort();
    }
}
