use crate::{
    audit::Audit,
    backend::{NodeBackend},
    db::NodeRecord,
    nodes::{NodeManager, NodePatch},
    safety::{self, SafetyProfile},
};
use mcp_server_core::axum::http::request::Parts;
use mcp_server_core::caller::Caller;
use mcp_server_core::rmcp::handler::server::router::tool::ToolRouter;
use mcp_server_core::rmcp::handler::server::tool::Extension;
use mcp_server_core::rmcp::handler::server::wrapper::Parameters;
use mcp_server_core::rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig,
};
use mcp_server_core::rmcp::schemars::{self, JsonSchema};
use mcp_server_core::rmcp::{
    ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Instant;

#[derive(Clone)]
pub struct Tools {
    pub audit: Audit,
    pub nodes: NodeManager,
    #[allow(dead_code)]
    pub tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ShellArgs {
    pub command: String,
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
    pub stdin: Option<String>,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct JobStartArgs {
    pub command: String,
    pub cwd: Option<String>,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct JobOutputArgs {
    pub job_id: String,
    pub tail_lines: Option<usize>,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct JobKillArgs {
    pub job_id: String,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct JobListArgs {
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct FileReadArgs {
    pub path: String,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct FileWriteArgs {
    pub path: String,
    pub content: String,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct FileEditArgs {
    pub path: String,
    pub old: String,
    pub new: String,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct DirListArgs {
    pub path: String,
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct SystemInfoArgs {
    pub target: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
pub struct NodeManageArgs {
    pub action: String,
    pub target: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub secret_name: Option<String>,
    pub proxy_jump: Option<String>,
    pub default_cwd: Option<String>,
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub safety_profile: Option<String>,
    pub allowed_paths: Option<Vec<String>>,
}
#[derive(Deserialize, JsonSchema)]
pub struct SandboxManageArgs {
    pub action: String,
    pub provider_secret: String,
    #[serde(alias = "target")]
    pub machine: Option<String>,
    pub template: Option<String>,
    pub name: Option<String>,
    pub cpu: Option<u64>,
    pub memory_mb: Option<u64>,
    pub disk_gb: Option<u64>,
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
}
#[derive(Deserialize, JsonSchema)]
pub struct NodeTransferArgs {
    pub from: String,
    pub to: String,
    pub path: String,
    pub dest_path: Option<String>,
}

#[tool_router]
impl Tools {
    pub fn new(audit: Audit, nodes: NodeManager) -> Self {
        Self {
            audit,
            nodes,
            tool_router: Self::tool_router(),
        }
    }

    fn subject(parts: &Parts) -> String {
        parts
            .extensions
            .get::<Caller>()
            .map(|c| c.subject.clone())
            .unwrap_or_else(|| "unknown".into())
    }

    async fn finish(
        &self,
        tool: &str,
        target: &str,
        started: Instant,
        summary: Value,
        result: Value,
        parts: &Parts,
    ) -> Result<CallToolResult, McpError> {
        self.audit
            .record_target(
                tool,
                target,
                summary,
                result.clone(),
                &Self::subject(parts),
                started.elapsed().as_millis(),
            )
            .await;
        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".into()),
        )]))
    }

    async fn failure(
        &self,
        tool: &str,
        target: &str,
        started: Instant,
        summary: Value,
        message: impl Into<String>,
        parts: &Parts,
    ) -> Result<CallToolResult, McpError> {
        let result = json!({"ok":false,"error":message.into()});
        self.audit
            .record_target(
                tool,
                target,
                summary,
                result.clone(),
                &Self::subject(parts),
                started.elapsed().as_millis(),
            )
            .await;
        Ok(CallToolResult::error(vec![ContentBlock::text(
            serde_json::to_string(&result).unwrap(),
        )]))
    }

    async fn prepare(
        &self,
        tool: &str,
        target: Option<&str>,
    ) -> Result<(String, NodeRecord, Box<dyn NodeBackend>), String> {
        let target = target.unwrap_or_default().trim();
        let target = if target.is_empty() { "local" } else { target };
        let (record, backend) = self.nodes.resolve(target).await?;
        if !record.enabled {
            return Err(format!(
                "node '{}' is disabled/paused; enable it in the Web UI",
                record.target
            ));
        }
        let profile = SafetyProfile::parse(&record.safety_profile)?;
        if !profile.allows_tool(tool) {
            return Err(format!(
                "blocked by safety profile '{}': tool '{}' is not allowed on target '{}'",
                profile.as_str(),
                tool,
                record.target
            ));
        }
        Ok((record.target.clone(), record, backend))
    }

    fn effective_cwd(&self, record: &NodeRecord, requested: Option<String>) -> String {
        if let Some(c) = requested.filter(|s| !s.trim().is_empty()) {
            return c;
        }
        match record.kind.as_str() {
            "local" => self.nodes.default_cwd.clone(),
            _ => record
                .config
                .get("default_cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| "/".into()),
        }
    }

    fn check_path(record: &NodeRecord, path: &str) -> Result<(), String> {
        if safety::path_allowed(&record.allowed_paths, path) {
            Ok(())
        } else {
            Err(format!(
                "path '{}' is not allowed on target '{}' (allowed_paths restriction)",
                path, record.target
            ))
        }
    }

    async fn job_target(&self, explicit: Option<&str>, job_id: &str) -> String {
        if let Some(t) = explicit.map(str::trim).filter(|t| !t.is_empty()) {
            return t.to_string();
        }
        let remote = crate::backend::remote_jobs::RemoteJobs::new(&self.nodes.state_dir);
        if let Ok(job) = remote.load(job_id) {
            return job.target;
        }
        "local".to_string()
    }

    #[tool(
        description = "Execute a bash command on a node (default local). Returns exit code, stdout, and stderr.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn shell_exec(
        &self,
        Parameters(a): Parameters<ShellArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"command": a.command, "cwd": a.cwd, "target": target_label});
        let (target, record, backend) = match self.prepare("shell_exec", a.target.as_deref()).await
        {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("shell_exec", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        let cwd = self.effective_cwd(&record, a.cwd.clone());
        if let Err(e) = Self::check_path(&record, &cwd) {
            return self
                .failure("shell_exec", &target, started, summary, e, &parts)
                .await;
        }
        let profile = match SafetyProfile::parse(&record.safety_profile) {
            Ok(p) => p,
            Err(e) => {
                return self
                    .failure("shell_exec", &target, started, summary, e, &parts)
                    .await
            }
        };
        if profile.needs_command_guard() {
            if let Some(reason) = safety::blocked(&a.command) {
                return self
                    .failure("shell_exec", &target, started, summary, reason, &parts)
                    .await;
            }
        }
        let timeout_secs = a.timeout_secs.unwrap_or(120).clamp(1, 600);
        match backend
            .shell_exec(&a.command, &cwd, timeout_secs, a.stdin.as_deref())
            .await
        {
            Ok(out) => {
                let mut result = out.to_json();
                result["target"] = json!(target);
                self.finish("shell_exec", &target, started, summary, result, &parts)
                    .await
            }
            Err(e) => {
                self.failure("shell_exec", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Start a command in the background on a node (default local) and return a persistent job id.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn job_start(
        &self,
        Parameters(a): Parameters<JobStartArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"command": a.command, "cwd": a.cwd, "target": target_label});
        let (target, record, backend) = match self.prepare("job_start", a.target.as_deref()).await
        {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("job_start", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        let cwd = self.effective_cwd(&record, a.cwd.clone());
        if let Err(e) = Self::check_path(&record, &cwd) {
            return self
                .failure("job_start", &target, started, summary, e, &parts)
                .await;
        }
        let profile = match SafetyProfile::parse(&record.safety_profile) {
            Ok(p) => p,
            Err(e) => {
                return self
                    .failure("job_start", &target, started, summary, e, &parts)
                    .await
            }
        };
        if profile.needs_command_guard() {
            if let Some(reason) = safety::blocked(&a.command) {
                return self
                    .failure("job_start", &target, started, summary, reason, &parts)
                    .await;
            }
        }
        match backend.job_start(&a.command, &cwd).await {
            Ok(id) => {
                let result = json!({"ok": true, "job_id": id, "status": "running", "target": target});
                self.finish("job_start", &target, started, summary, result, &parts)
                    .await
            }
            Err(e) => {
                self.failure("job_start", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Read the tail of a background job log and its status.",
        annotations(read_only_hint = true)
    )]
    async fn job_output(
        &self,
        Parameters(a): Parameters<JobOutputArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = self
            .job_target(a.target.as_deref(), &a.job_id)
            .await;
        let summary = json!({"job_id": a.job_id, "target": target_label});
        let (target, _record, backend) = match self
            .prepare("job_output", Some(&target_label))
            .await
        {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("job_output", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        match backend
            .job_output(&a.job_id, a.tail_lines.unwrap_or(200))
            .await
        {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("job_output", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("job_output", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Kill a background job and its entire process group.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn job_kill(
        &self,
        Parameters(a): Parameters<JobKillArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = self.job_target(a.target.as_deref(), &a.job_id).await;
        let summary = json!({"job_id": a.job_id, "target": target_label});
        let (target, _record, backend) = match self.prepare("job_kill", Some(&target_label)).await {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("job_kill", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        match backend.job_kill(&a.job_id).await {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("job_kill", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("job_kill", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "List all known background jobs (optionally filtered to one target).",
        annotations(read_only_hint = true)
    )]
    async fn job_list(
        &self,
        Parameters(a): Parameters<JobListArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let summary = json!({"target": a.target});
        if let Some(t) = a.target.as_deref().filter(|t| !t.trim().is_empty()) {
            let (target, _record, backend) = match self.prepare("job_list", Some(t)).await {
                Ok(v) => v,
                Err(e) => {
                    return self
                        .failure("job_list", t, started, summary, e, &parts)
                        .await
                }
            };
            match backend.job_list().await {
                Ok(jobs) => {
                    self.finish(
                        "job_list",
                        &target,
                        started,
                        summary,
                        json!({"ok": true, "target": target, "jobs": jobs}),
                        &parts,
                    )
                    .await
                }
                Err(e) => {
                    self.failure("job_list", &target, started, summary, e, &parts)
                        .await
                }
            }
        } else {
            let jobs = self.nodes.list_all_jobs().await;
            self.finish(
                "job_list",
                "all",
                started,
                summary,
                json!({"ok": true, "jobs": jobs}),
                &parts,
            )
            .await
        }
    }

    #[tool(
        description = "Read a UTF-8 text file with line numbers and pagination on a node (default local).",
        annotations(read_only_hint = true)
    )]
    async fn file_read(
        &self,
        Parameters(a): Parameters<FileReadArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"path": a.path, "target": target_label});
        let (target, record, backend) = match self.prepare("file_read", a.target.as_deref()).await {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("file_read", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        if let Err(e) = Self::check_path(&record, &a.path) {
            return self
                .failure("file_read", &target, started, summary, e, &parts)
                .await;
        }
        match backend
            .file_read(
                &a.path,
                a.offset.unwrap_or(1),
                a.limit.unwrap_or(200),
            )
            .await
        {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("file_read", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("file_read", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Write a UTF-8 text file on a node (default local). Overwrites existing files (local keeps a .bak backup).",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn file_write(
        &self,
        Parameters(a): Parameters<FileWriteArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"path": a.path, "bytes": a.content.len(), "target": target_label});
        let (target, record, backend) = match self.prepare("file_write", a.target.as_deref()).await {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("file_write", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        if let Err(e) = Self::check_path(&record, &a.path) {
            return self
                .failure("file_write", &target, started, summary, e, &parts)
                .await;
        }
        match backend.file_write(&a.path, &a.content).await {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("file_write", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("file_write", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Replace an exact unique substring in a UTF-8 file on a node (default local).",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn file_edit(
        &self,
        Parameters(a): Parameters<FileEditArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"path": a.path, "target": target_label});
        let (target, record, backend) = match self.prepare("file_edit", a.target.as_deref()).await {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("file_edit", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        if let Err(e) = Self::check_path(&record, &a.path) {
            return self
                .failure("file_edit", &target, started, summary, e, &parts)
                .await;
        }
        match backend.file_edit(&a.path, &a.old, &a.new).await {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("file_edit", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("file_edit", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "List directory entries on a node (default local).",
        annotations(read_only_hint = true)
    )]
    async fn dir_list(
        &self,
        Parameters(a): Parameters<DirListArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"path": a.path, "target": target_label});
        let (target, record, backend) = match self.prepare("dir_list", a.target.as_deref()).await {
            Ok(v) => v,
            Err(e) => {
                return self
                    .failure("dir_list", &target_label, started, summary, e, &parts)
                    .await
            }
        };
        if let Err(e) = Self::check_path(&record, &a.path) {
            return self
                .failure("dir_list", &target, started, summary, e, &parts)
                .await;
        }
        match backend.dir_list(&a.path).await {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("dir_list", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("dir_list", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Return host system information (load, memory, disk, listening ports, services) for a node (default local).",
        annotations(read_only_hint = true)
    )]
    async fn system_info(
        &self,
        Parameters(a): Parameters<SystemInfoArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "local".into());
        let summary = json!({"target": target_label});
        let (target, _record, backend) =
            match self.prepare("system_info", a.target.as_deref()).await {
                Ok(v) => v,
                Err(e) => {
                    return self
                        .failure("system_info", &target_label, started, summary, e, &parts)
                        .await
                }
            };
        match backend.system_info().await {
            Ok(mut v) => {
                if v.get("target").is_none() {
                    v["target"] = json!(target);
                }
                self.finish("system_info", &target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("system_info", &target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "List all nodes (local, SSH, InstaBox) with target, kind, status, enabled, safety_profile, tags and description.",
        annotations(read_only_hint = true)
    )]
    async fn node_list(
        &self,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        match self.nodes.list_nodes().await {
            Ok(nodes) => {
                self.finish(
                    "node_list",
                    "hub",
                    started,
                    json!({}),
                    json!({"ok": true, "nodes": nodes}),
                    &parts,
                )
                .await
            }
            Err(e) => {
                self.failure("node_list", "hub", started, json!({}), e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Chat-Ops node management: action add_ssh|update|test|remove. add_ssh references a Vault secret_name (never raw private keys). Chat-Ops cannot weaken safety_profile or clear/expand allowed_paths; relaxing restrictions is only permitted via the Web UI.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn node_manage(
        &self,
        Parameters(a): Parameters<NodeManageArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let target_label = a.target.clone().unwrap_or_else(|| "hub".into());
        let summary = json!({"action": a.action, "target": a.target});
        let result: Result<Value, String> = match a.action.as_str() {
            "add_ssh" => (|| -> Result<Value, String> {
                let host = a
                    .host
                    .clone()
                    .ok_or_else(|| "host is required for add_ssh".to_string())
                    .and_then(|h| {
                        if h.trim().is_empty() {
                            Err("host is required for add_ssh".into())
                        } else {
                            Ok(h)
                        }
                    });
                let secret_name = a
                    .secret_name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        "secret_name is required for add_ssh (store keys in Vault; raw private keys are never accepted in chat)".to_string()
                    });
                let profile = match a.safety_profile.as_deref() {
                    Some(raw) => SafetyProfile::parse(raw)?,
                    None => SafetyProfile::default(),
                };
                if profile == SafetyProfile::Full {
                    Err("blocked: Chat-Ops cannot create a node with safety_profile 'full'; use the Web UI".into())
                } else {
                    let host = host?;
                    let secret_name = secret_name?;
                    let rec = self.nodes.add_ssh(
                        a.target.clone(),
                        host,
                        a.port,
                        a.user.clone(),
                        secret_name,
                        a.proxy_jump.clone(),
                        a.default_cwd.clone(),
                        a.description.clone(),
                        a.tags.clone().unwrap_or_default(),
                        Some(profile.as_str().to_string()),
                        a.allowed_paths.clone().unwrap_or_default(),
                        a.enabled.unwrap_or(true),
                    )?;
                    Ok(json!({"ok": true, "action": "add_ssh", "node": node_json(&rec)}))
                }
            })(),
            "update" => {
                let target = a
                    .target
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| "target is required for update".to_string());
                match target {
                    Err(e) => Err(e),
                    Ok(target) => {
                        let patch = NodePatch {
                            description: a.description.clone(),
                            tags: a.tags.clone(),
                            enabled: a.enabled,
                            safety_profile: a.safety_profile.clone(),
                            allowed_paths: a.allowed_paths.clone(),
                            config: None,
                        };
                        // Chat-Ops boundary: allow_relax = false.
                        self.nodes
                            .update_node(&target, patch, false)
                            .await
                            .map(|rec| {
                                json!({"ok": true, "action": "update", "node": node_json(&rec)})
                            })
                    }
                }
            }
            "test" => {
                let target = a
                    .target
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| "target is required for test".to_string());
                match target {
                    Err(e) => Err(e),
                    Ok(target) => self.nodes.test_node(&target).await,
                }
            }
            "remove" => {
                let target = a
                    .target
                    .clone()
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| "target is required for remove".to_string());
                match target {
                    Err(e) => Err(e),
                    Ok(target) => self.nodes.remove_node(&target).await.map(|removed| {
                        json!({"ok": true, "action": "remove", "target": target, "removed": removed})
                    }),
                }
            }
            other => Err(format!(
                "unknown node_manage action '{other}' (expected add_ssh, update, test, remove)"
            )),
        };
        let audit_target = a
            .target
            .clone()
            .unwrap_or_else(|| target_label.clone());
        match result {
            Ok(v) => {
                self.finish("node_manage", &audit_target, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("node_manage", &audit_target, started, summary, e, &parts)
                    .await
            }
        }
    }

    #[tool(
        description = "Chat-Ops InstaBox sandbox lifecycle: action list_templates|create|wake|start|stop|suspend|snapshot|fork|delete, referencing a provider_secret (instabox_token) in Vault.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn sandbox_manage(
        &self,
        Parameters(a): Parameters<SandboxManageArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let audit_target = a
            .machine
            .clone()
            .unwrap_or_else(|| a.provider_secret.clone());
        let summary = json!({"action": a.action, "provider_secret": a.provider_secret, "machine": a.machine});
        let mut payload = serde_json::Map::new();
        if let Some(Value::Object(map)) = a.params.clone() {
            for (k, v) in map {
                if !v.is_null() {
                    payload.insert(k, v);
                }
            }
        }
        let mut insert = |key: &str, val: Option<Value>| {
            if let Some(v) = val {
                if !v.is_null() {
                    payload.insert(key.to_string(), v);
                }
            }
        };
        insert("template", a.template.clone().map(Value::String));
        insert("name", a.name.clone().map(Value::String));
        insert("cpu", a.cpu.map(|v| json!(v)));
        insert("memory_mb", a.memory_mb.map(|v| json!(v)));
        insert("disk_gb", a.disk_gb.map(|v| json!(v)));
        insert("snapshot_name", a.snapshot_name.clone().map(Value::String));
        match self
            .nodes
            .sandbox_action(
                &a.provider_secret,
                &a.action,
                a.machine.as_deref(),
                Value::Object(payload),
            )
            .await
        {
            Ok(v) => {
                self.finish(
                    "sandbox_manage",
                    &audit_target,
                    started,
                    summary,
                    v,
                    &parts,
                )
                .await
            }
            Err(e) => {
                self.failure(
                    "sandbox_manage",
                    &audit_target,
                    started,
                    summary,
                    e,
                    &parts,
                )
                .await
            }
        }
    }

    #[tool(
        description = "Transfer a file between two nodes without passing content through the LLM: direct SSH/SCP when local<->SSH, otherwise hub-relayed streaming. Parameters: from, to, path, optional dest_path.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn node_transfer(
        &self,
        Parameters(a): Parameters<NodeTransferArgs>,
        Extension(parts): Extension<Parts>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let summary = json!({"from": a.from, "to": a.to, "path": a.path, "dest_path": a.dest_path});
        let check = async {
            for (role, target) in [("source", &a.from), ("destination", &a.to)] {
                let rec = self.nodes.record_for_target(target).await?;
                if !rec.enabled {
                    return Err(format!(
                        "{} node '{}' is disabled/paused; enable it in the Web UI",
                        role, rec.target
                    ));
                }
                let profile = SafetyProfile::parse(&rec.safety_profile)?;
                if profile == SafetyProfile::Readonly {
                    return Err(format!(
                        "blocked: {} node '{}' has safety_profile 'readonly'; node_transfer requires guarded or full",
                        role, rec.target
                    ));
                }
                if role == "source" {
                    Self::check_path(&rec, &a.path)?;
                } else {
                    Self::check_path(&rec, a.dest_path.as_deref().unwrap_or(&a.path))?;
                }
            }
            Ok::<(), String>(())
        };
        if let Err(e) = check.await {
            return self
                .failure("node_transfer", &a.from, started, summary, e, &parts)
                .await;
        }
        match self
            .nodes
            .transfer(&a.from, &a.to, &a.path, a.dest_path.as_deref())
            .await
        {
            Ok(v) => {
                self.finish("node_transfer", &a.from, started, summary, v, &parts)
                    .await
            }
            Err(e) => {
                self.failure("node_transfer", &a.from, started, summary, e, &parts)
                    .await
            }
        }
    }
}

fn node_json(rec: &NodeRecord) -> Value {
    json!({
        "target": rec.target,
        "kind": rec.kind,
        "enabled": rec.enabled,
        "safety_profile": rec.safety_profile,
        "allowed_paths": rec.allowed_paths,
        "tags": rec.tags,
        "description": rec.description,
        "config": rec.config,
        "last_status": rec.last_status
    })
}

#[tool_handler]
impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("hajimi-paw", "2.0.0"))
            .with_instructions(
            "hajimi-paw v2.0 multi-node operations Hub. Use target (default local) to choose a node; manage nodes with node_list/node_manage/sandbox_manage and transfer files with node_transfer.",
        )
    }
}

#[allow(dead_code)]
fn _schema_placeholder(_: HashMap<String, Value>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;
    use crate::vault::{SecretKind, Vault};
    use std::sync::Arc;

    async fn setup(name: &str) -> (Tools, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-tools-{name}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("db.sqlite")).unwrap());
        let vault = Arc::new(Vault::new(store.clone(), [9u8; 32]));
        let nodes = NodeManager::new(
            store.clone(),
            vault,
            dir.clone(),
            dir.to_string_lossy().to_string(),
            "http://127.0.0.1:9".into(),
        )
        .await
        .unwrap();
        let audit = Audit::with_store(&dir, 1_000_000, store).await.unwrap();
        let tools = Tools::new(audit, nodes);
        (tools, dir)
    }

    fn parts() -> Extension<Parts> {
        let (parts, _) = mcp_server_core::axum::http::Request::builder()
            .body(())
            .unwrap()
            .into_parts();
        Extension(parts)
    }

    #[tokio::test]
    async fn tool_router_exposes_exactly_fourteen_tools() {
        let (tools, dir) = setup("router").await;
        let names: Vec<String> = tools
            .tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        for expected in [
            "shell_exec", "job_start", "job_output", "job_kill", "job_list", "file_read",
            "file_write", "file_edit", "dir_list", "system_info", "node_list", "node_manage",
            "sandbox_manage", "node_transfer",
        ] {
            assert!(names.contains(&expected.to_string()), "missing tool {expected}");
        }
        assert_eq!(names.len(), 14, "tools: {names:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn node_list_and_shell_exec_on_local_work() {
        let (tools, dir) = setup("local-exec").await;
        let out = tools
            .node_list(Extension(parts().0))
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("local"));
        let out = tools
            .shell_exec(
                Parameters(ShellArgs {
                    command: "printf hello-v2".into(),
                    cwd: None,
                    timeout_secs: Some(5),
                    stdin: None,
                    target: None,
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("hello-v2"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn chat_ops_cannot_weaken_safety_profile_or_clear_paths_via_mcp() {
        let (tools, dir) = setup("boundary").await;
        // Seed a vault key and a guarded SSH node.
        let meta = tools
            .nodes
            .vault
            .create("key1", SecretKind::SshKey, "PRIVATE-KEY-MATERIAL")
            .unwrap();
        assert_eq!(meta.name, "key1");
        tools
            .nodes
            .add_ssh(
                Some("vps".into()),
                "203.0.113.5".into(),
                None,
                Some("root".into()),
                "key1".into(),
                None,
                None,
                None,
                vec![],
                None,
                vec!["/srv/app".into()],
                true,
            )
            .unwrap();
        // Attempt to weaken guarded -> full through the MCP tool.
        let out = tools
            .node_manage(
                Parameters(NodeManageArgs {
                    action: "update".into(),
                    target: Some("vps".into()),
                    host: None,
                    port: None,
                    user: None,
                    secret_name: None,
                    proxy_jump: None,
                    default_cwd: None,
                    description: None,
                    tags: None,
                    enabled: Some(true),
                    safety_profile: Some("full".into()),
                    allowed_paths: None,
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("cannot weaken safety_profile"), "{text}");
        // Attempt to clear allowed_paths through the MCP tool.
        let out = tools
            .node_manage(
                Parameters(NodeManageArgs {
                    action: "update".into(),
                    target: Some("vps".into()),
                    host: None,
                    port: None,
                    user: None,
                    secret_name: None,
                    proxy_jump: None,
                    default_cwd: None,
                    description: None,
                    tags: None,
                    enabled: None,
                    safety_profile: None,
                    allowed_paths: Some(vec![]),
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("cannot clear allowed_paths"), "{text}");
        // Attempt to add a full-profile node through chat.
        let out = tools
            .node_manage(
                Parameters(NodeManageArgs {
                    action: "add_ssh".into(),
                    target: Some("other".into()),
                    host: Some("203.0.113.9".into()),
                    port: None,
                    user: None,
                    secret_name: Some("key1".into()),
                    proxy_jump: None,
                    default_cwd: None,
                    description: None,
                    tags: None,
                    enabled: None,
                    safety_profile: Some("full".into()),
                    allowed_paths: None,
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("cannot create a node with safety_profile"), "{text}");
        // Stored node remains unchanged.
        let rec = tools.nodes.record_for_target("vps").await.unwrap();
        assert_eq!(rec.safety_profile, "guarded");
        assert_eq!(rec.allowed_paths, vec!["/srv/app".to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn readonly_profile_blocks_mutating_tools_and_allowed_paths_enforced() {
        let (tools, dir) = setup("readonly").await;
        tools
            .nodes
            .vault
            .create("key2", SecretKind::SshKey, "KEY")
            .unwrap();
        tools
            .nodes
            .add_ssh(
                Some("ro".into()),
                "203.0.113.6".into(),
                None,
                None,
                "key2".into(),
                None,
                None,
                None,
                vec![],
                Some("readonly".into()),
                vec!["/tmp".into()],
                true,
            )
            .unwrap();
        let out = tools
            .shell_exec(
                Parameters(ShellArgs {
                    command: "echo hi".into(),
                    cwd: None,
                    timeout_secs: None,
                    stdin: None,
                    target: Some("ro".into()),
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("blocked by safety profile"), "{text}");
        let out = tools
            .file_read(
                Parameters(FileReadArgs {
                    path: "/etc/passwd".into(),
                    offset: None,
                    limit: None,
                    target: Some("ro".into()),
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("not allowed on target"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn node_transfer_local_works() {
        let (tools, dir) = setup("transfer").await;
        let src = dir.join("a.txt");
        let dst = dir.join("b.txt");
        std::fs::write(&src, "move-me").unwrap();
        let out = tools
            .node_transfer(
                Parameters(NodeTransferArgs {
                    from: "local".into(),
                    to: "local".into(),
                    path: src.to_string_lossy().to_string(),
                    dest_path: Some(dst.to_string_lossy().to_string()),
                }),
                Extension(parts().0),
            )
            .await
            .unwrap();
        let text = format!("{:?}", out.content);
        assert!(text.contains("direct_local"), "{text}");
        assert_eq!(std::fs::read_to_string(dst).unwrap(), "move-me");
        let _ = std::fs::remove_dir_all(dir);
    }
}
