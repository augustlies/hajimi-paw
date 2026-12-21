//! Multi-node registry and backend resolution (Local, SSH, InstaBox).

use crate::backend::instabox::{InstaBoxBackend, InstaBoxClient, Machine};
use crate::backend::local::LocalBackend;
use crate::backend::remote_jobs::RemoteJobs;
use crate::backend::ssh::{SshBackend, SshConfig};
use crate::backend::NodeBackend;
use crate::db::{now, NodeRecord, Store};
use crate::jobs::JobManager;
use crate::safety::{
    self, SafetyProfile,
};
use crate::vault::{SecretKind, Vault};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct NodeView {
    pub target: String,
    pub kind: String,
    pub status: String,
    pub enabled: bool,
    pub safety_profile: String,
    pub allowed_paths: Vec<String>,
    pub tags: Vec<String>,
    pub description: String,
    pub last_status: String,
    pub config: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NodePatch {
    pub description: Option<String>,
    pub tags: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub safety_profile: Option<String>,
    pub allowed_paths: Option<Vec<String>>,
    pub config: Option<Value>,
}

#[derive(Debug, Clone)]
struct InstaBoxMachineInfo {
    target: String,
    token_name: String,
    token_value: String,
    machine: Machine,
}

#[derive(Clone)]
pub struct NodeManager {
    pub store: Arc<Store>,
    pub vault: Arc<Vault>,
    pub state_dir: PathBuf,
    pub local_jobs: JobManager,
    pub default_cwd: String,
    pub instabox_base: String,
}

impl NodeManager {
    pub async fn new(
        store: Arc<Store>,
        vault: Arc<Vault>,
        state_dir: PathBuf,
        default_cwd: String,
        instabox_base: String,
    ) -> Result<Self, String> {
        let local_jobs = JobManager::new(state_dir.join("jobs"))
            .await
            .map_err(|e| format!("jobs dir: {e}"))?;
        let mgr = Self {
            store,
            vault,
            state_dir,
            local_jobs,
            default_cwd,
            instabox_base,
        };
        mgr.ensure_local()?;
        Ok(mgr)
    }

    fn ensure_local(&self) -> Result<(), String> {
        let ts = now();
        let local = NodeRecord {
            target: "local".into(),
            kind: "local".into(),
            config: json!({}),
            description: "Hub host".into(),
            tags: vec!["local".into()],
            enabled: true,
            safety_profile: "guarded".into(),
            allowed_paths: vec![],
            last_status: "online".into(),
            created_at: ts.clone(),
            updated_at: ts,
        };
        self.store.ensure_node(&local)
    }

    pub fn local_backend(&self) -> LocalBackend {
        LocalBackend::new(self.local_jobs.clone(), self.default_cwd.clone())
    }

    fn instabox_token_secrets(&self) -> Result<Vec<(String, String)>, String> {
        let metas = self.vault.list_by_kind(SecretKind::InstaboxToken)?;
        let mut out = Vec::new();
        for meta in metas {
            if let Ok(secret) = self.vault.get_secret_by_id(&meta.id) {
                out.push((meta.name, secret));
            }
        }
        Ok(out)
    }

    async fn all_instabox_machines(&self) -> Vec<InstaBoxMachineInfo> {
        let Ok(tokens) = self.instabox_token_secrets() else {
            return Vec::new();
        };
        let mut raw: Vec<(String, String, Machine)> = Vec::new();
        for (token_name, token_value) in tokens {
            let client = InstaBoxClient::new(self.instabox_base.clone(), token_value.clone());
            if let Ok(machines) = client.list_machines().await {
                for m in machines {
                    raw.push((token_name.clone(), token_value.clone(), m));
                }
            }
        }
        let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        for (_, _, m) in &raw {
            *counts.entry(m.name.clone()).or_insert(0) += 1;
        }
        raw.into_iter()
            .map(|(token_name, token_value, machine)| {
                let target = if counts.get(&machine.name).copied().unwrap_or(0) > 1 {
                    format!("ib:{}:{}", sanitize_component(&token_name), sanitize_component(&machine.name))
                } else {
                    format!("ib:{}", sanitize_component(&machine.name))
                };
                InstaBoxMachineInfo {
                    target,
                    token_name,
                    token_value,
                    machine,
                }
            })
            .collect()
    }

    fn view_from_record(&self, record: &NodeRecord) -> NodeView {
        let status = if !record.enabled {
            "paused".to_string()
        } else if record.kind == "local" {
            "online".to_string()
        } else if record.last_status.is_empty() || record.last_status == "unknown" {
            "online".to_string()
        } else {
            record.last_status.clone()
        };
        NodeView {
            target: record.target.clone(),
            kind: record.kind.clone(),
            status,
            enabled: record.enabled,
            safety_profile: record.safety_profile.clone(),
            allowed_paths: record.allowed_paths.clone(),
            tags: record.tags.clone(),
            description: record.description.clone(),
            last_status: record.last_status.clone(),
            config: record.config.clone(),
        }
    }

    /// List all nodes: stored local/SSH nodes plus dynamic InstaBox machines
    /// discovered across every token in the vault.
    pub async fn list_nodes(&self) -> Result<Vec<NodeView>, String> {
        let mut views = Vec::new();
        let stored = self.store.list_nodes()?;
        let mut seen = std::collections::HashSet::new();
        for record in &stored {
            seen.insert(record.target.clone());
            views.push(self.view_from_record(record));
        }
        for info in self.all_instabox_machines().await {
            if seen.contains(&info.target) {
                continue;
            }
            let override_rec = self.store.get_node(&info.target)?;
            let view = if let Some(mut rec) = override_rec {
                if rec.kind != "instabox" {
                    rec.kind = "instabox".into();
                }
                rec.config = json!({
                    "machine_id": info.machine.id,
                    "machine_name": info.machine.name,
                    "secret_name": info.token_name,
                    "raw_status": info.machine.raw_status,
                });
                rec.last_status = info.machine.status.clone();
                rec.enabled = rec.enabled && info.machine.status != "offline";
                self.view_from_record(&rec)
            } else {
                NodeView {
                    target: info.target.clone(),
                    kind: "instabox".into(),
                    status: info.machine.status.clone(),
                    enabled: true,
                    safety_profile: "guarded".into(),
                    allowed_paths: vec![],
                    tags: vec!["sandbox".into()],
                    description: format!("InstaBox machine {}", info.machine.name),
                    last_status: info.machine.status.clone(),
                    config: json!({
                        "machine_id": info.machine.id,
                        "machine_name": info.machine.name,
                        "secret_name": info.token_name,
                        "raw_status": info.machine.raw_status,
                    }),
                }
            };
            views.push(view);
        }
        Ok(views)
    }

    async fn base_record_for_target(&self, target: &str) -> Result<NodeRecord, String> {
        let target = normalize_target(target);
        if target == "local" {
            return self
                .store
                .get_node("local")?
                .ok_or_else(|| "local node missing".to_string());
        }
        if let Some(rec) = self.store.get_node(&target)? {
            return Ok(rec);
        }
        if target.starts_with("ib:") {
            let infos = self.all_instabox_machines().await;
            let info = infos
                .iter()
                .find(|i| i.target == target)
                .ok_or_else(|| format!("InstaBox target '{target}' not found"))?;
            let ts = now();
            return Ok(NodeRecord {
                target: target.clone(),
                kind: "instabox".into(),
                config: json!({
                    "machine_id": info.machine.id,
                    "machine_name": info.machine.name,
                    "secret_name": info.token_name,
                }),
                description: format!("InstaBox machine {}", info.machine.name),
                tags: vec!["sandbox".into()],
                enabled: true,
                safety_profile: "guarded".into(),
                allowed_paths: vec![],
                last_status: info.machine.status.clone(),
                created_at: ts.clone(),
                updated_at: ts,
            });
        }
        Err(format!("unknown node target '{target}'"))
    }

    async fn resolve_instabox(
        &self,
        target: &str,
    ) -> Result<(NodeRecord, Box<dyn NodeBackend>), String> {
        let infos = self.all_instabox_machines().await;
        let info = infos
            .iter()
            .find(|i| i.target == target)
            .ok_or_else(|| format!("InstaBox target '{target}' not found (check token/machine name)"))?;
        let record = match self.store.get_node(target)? {
            Some(mut rec) => {
                rec.kind = "instabox".into();
                rec.config = json!({
                    "machine_id": info.machine.id,
                    "machine_name": info.machine.name,
                    "secret_name": info.token_name,
                    "token_name": info.token_name,
                    "raw_status": info.machine.raw_status,
                });
                rec
            }
            None => NodeRecord {
                target: target.to_string(),
                kind: "instabox".into(),
                config: json!({
                    "machine_id": info.machine.id,
                    "machine_name": info.machine.name,
                    "secret_name": info.token_name,
                    "token_name": info.token_name,
                }),
                description: format!("InstaBox machine {}", info.machine.name),
                tags: vec!["sandbox".into()],
                enabled: true,
                safety_profile: "guarded".into(),
                allowed_paths: vec![],
                last_status: info.machine.status.clone(),
                created_at: now(),
                updated_at: now(),
            },
        };
        let client = InstaBoxClient::new(self.instabox_base.clone(), info.token_value.clone());
        let backend = InstaBoxBackend::new(
            target.to_string(),
            client,
            info.machine.id.clone(),
            info.machine.name.clone(),
            self.state_dir.clone(),
            record
                .config
                .get("default_cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or_else(|| Some("/".into())),
        );
        Ok((record, Box::new(backend)))
    }

    fn resolve_ssh_record(&self, record: &NodeRecord) -> Result<SshBackend, String> {
        let cfg = SshConfig::from_value(&record.config)?;
        Ok(SshBackend::new(
            record.target.clone(),
            cfg,
            self.vault.clone(),
            self.state_dir.clone(),
        ))
    }

    /// Resolve a target to its node record and concrete backend.
    pub async fn resolve(
        &self,
        target: &str,
    ) -> Result<(NodeRecord, Box<dyn NodeBackend>), String> {
        let target = normalize_target(target);
        if target == "local" {
            let rec = self.base_record_for_target("local").await?;
            return Ok((rec, Box::new(self.local_backend())));
        }
        if target.starts_with("ib:") {
            return self.resolve_instabox(&target).await;
        }
        let record = self
            .base_record_for_target(&target)
            .await?;
        match record.kind.as_str() {
            "local" => Ok((record, Box::new(self.local_backend()))),
            "ssh" => {
                let backend = self.resolve_ssh_record(&record)?;
                Ok((record, Box::new(backend)))
            }
            "instabox" => self.resolve_instabox(&target).await,
            other => Err(format!("unsupported node kind '{other}'")),
        }
    }

    pub async fn record_for_target(&self, target: &str) -> Result<NodeRecord, String> {
        self.base_record_for_target(target).await
    }

    pub fn validate_ssh_secret(&self, secret_name: &str) -> Result<(), String> {
        let row = self
            .store
            .get_secret_row_by_name(secret_name)?
            .ok_or_else(|| format!("vault secret '{secret_name}' not found"))?;
        let kind = SecretKind::parse(&row.meta.kind)?;
        if !matches!(
            kind,
            SecretKind::SshKey | SecretKind::SshPassword | SecretKind::Generic
        ) {
            return Err(format!(
                "vault secret '{secret_name}' has kind '{}' but SSH requires ssh_key or ssh_password",
                row.meta.kind
            ));
        }
        Ok(())
    }

    pub fn add_ssh(
        &self,
        target: Option<String>,
        host: String,
        port: Option<u16>,
        user: Option<String>,
        secret_name: String,
        proxy_jump: Option<String>,
        default_cwd: Option<String>,
        description: Option<String>,
        tags: Vec<String>,
        safety_profile: Option<String>,
        allowed_paths: Vec<String>,
        enabled: bool,
    ) -> Result<NodeRecord, String> {
        let host = host.trim().to_string();
        if host.is_empty() {
            return Err("host is required".into());
        }
        let user = user
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| "root".into());
        self.validate_ssh_secret(secret_name.trim())?;
        let target = target
            .filter(|t| !t.trim().is_empty())
            .map(|t| normalize_target(&t))
            .unwrap_or_else(|| format!("ssh:{}@{}", user, host));
        if target == "local" || target.contains('/') || target.contains(' ') {
            return Err("invalid node target".into());
        }
        if self.store.get_node(&target)?.is_some() {
            return Err(format!("node '{target}' already exists"));
        }
        let profile = safety_profile
            .as_deref()
            .map(SafetyProfile::parse)
            .transpose()?
            .unwrap_or_default();
        let ts = now();
        let record = NodeRecord {
            target,
            kind: "ssh".into(),
            config: json!({
                "host": host,
                "port": port.unwrap_or(22),
                "user": user,
                "secret_name": secret_name.trim(),
                "proxy_jump": proxy_jump.filter(|s| !s.trim().is_empty()),
                "default_cwd": default_cwd.filter(|s| !s.trim().is_empty()),
            }),
            description: description.unwrap_or_default(),
            tags: normalize_tags(tags),
            enabled,
            safety_profile: profile.as_str().to_string(),
            allowed_paths: normalize_paths(allowed_paths),
            last_status: "unknown".into(),
            created_at: ts.clone(),
            updated_at: ts,
        };
        self.store.upsert_node(&record)?;
        Ok(record)
    }

    /// Update a node. When `allow_relax` is false (Chat-Ops), safety-profile
    /// weakening, clearing allowed_paths and allow-list expansion are rejected.
    pub async fn update_node(
        &self,
        target: &str,
        patch: NodePatch,
        allow_relax: bool,
    ) -> Result<NodeRecord, String> {
        let target = normalize_target(target);
        if target == "local" && patch.config.is_some() {
            return Err("local node config cannot be replaced".into());
        }
        let mut record = self.base_record_for_target(&target).await?;
        let current_profile = SafetyProfile::parse(&record.safety_profile)?;
        let proposed_profile = patch
            .safety_profile
            .as_deref()
            .map(SafetyProfile::parse)
            .transpose()?;
        if !allow_relax {
            safety::check_chat_profile_change(current_profile, proposed_profile)?;
            safety::check_chat_allowed_paths_change(
                &record.allowed_paths,
                patch.allowed_paths.as_deref(),
            )?;
        }
        if let Some(profile) = proposed_profile {
            record.safety_profile = profile.as_str().to_string();
        }
        if let Some(desc) = patch.description {
            record.description = desc;
        }
        if let Some(tags) = patch.tags {
            record.tags = normalize_tags(tags);
        }
        if let Some(enabled) = patch.enabled {
            if target == "local" && !enabled && !allow_relax {
                return Err("blocked: Chat-Ops cannot disable the local node".into());
            }
            if target == "local" && !enabled {
                return Err("local node cannot be disabled".into());
            }
            record.enabled = enabled;
        }
        if let Some(paths) = patch.allowed_paths {
            record.allowed_paths = normalize_paths(paths);
        }
        if let Some(cfg) = patch.config {
            if record.kind == "ssh" {
                let merged = merge_config(&record.config, cfg);
                // Validate by parsing.
                let _ = SshConfig::from_value(&merged)?;
                if let Some(secret) = merged.get("secret_name").and_then(Value::as_str) {
                    self.validate_ssh_secret(secret)?;
                }
                record.config = merged;
            } else if record.kind == "instabox" {
                record.config = merge_config(&record.config, cfg);
            } else {
                return Err("config updates are only supported for ssh and instabox nodes".into());
            }
        }
        record.updated_at = now();
        self.store.upsert_node(&record)?;
        Ok(record)
    }

    pub async fn remove_node(&self, target: &str) -> Result<bool, String> {
        let target = normalize_target(target);
        if target == "local" {
            return Err("local node cannot be removed".into());
        }
        self.store.delete_node(&target)
    }

    pub async fn test_node(&self, target: &str) -> Result<Value, String> {
        let target = normalize_target(target);
        let (record, backend) = self.resolve(&target).await?;
        let started = std::time::Instant::now();
        match backend.test_connection().await {
            Ok(msg) => {
                if self.store.get_node(&target)?.is_some() {
                    self.store.update_node_status(&target, "online")?;
                }
                Ok(json!({
                    "ok": true,
                    "target": target,
                    "kind": record.kind,
                    "status": "online",
                    "message": msg,
                    "duration_ms": started.elapsed().as_millis()
                }))
            }
            Err(e) => {
                if self.store.get_node(&target)?.is_some() {
                    let _ = self.store.update_node_status(&target, "offline");
                }
                Ok(json!({
                    "ok": false,
                    "target": target,
                    "kind": record.kind,
                    "status": "offline",
                    "error": e,
                    "duration_ms": started.elapsed().as_millis()
                }))
            }
        }
    }

    pub async fn list_all_jobs(&self) -> Vec<Value> {
        let mut jobs = self.local_backend().job_list().await.unwrap_or_default();
        let remote = RemoteJobs::new(&self.state_dir);
        for j in remote.list(None) {
            jobs.push(json!({
                "id": j.id,
                "job_id": j.id,
                "command": j.command,
                "status": j.status,
                "exit_code": j.exit_code,
                "pid": j.pid,
                "target": j.target,
                "kind": j.kind
            }));
        }
        jobs
    }

    pub async fn kill_job(&self, job_id: &str, target: Option<&str>) -> Result<Value, String> {
        let target = target.map(normalize_target);
        if target.is_none() || target.as_deref() == Some("local") {
            if let Ok(v) = self.local_jobs.kill(job_id).await {
                return Ok(v);
            }
            if target.is_some() {
                return Err("unknown job id".into());
            }
        }
        let remote = RemoteJobs::new(&self.state_dir);
        if let Ok(job) = remote.load(job_id) {
            let (_record, backend) = self.resolve(&job.target).await?;
            return backend.job_kill(job_id).await;
        }
        Err("unknown job id".into())
    }

    async fn instabox_info_for_target(
        &self,
        target: &str,
    ) -> Result<InstaBoxMachineInfo, String> {
        let target = normalize_target(target);
        let infos = self.all_instabox_machines().await;
        infos
            .into_iter()
            .find(|i| i.target == target)
            .ok_or_else(|| format!("InstaBox target '{target}' not found"))
    }

    pub async fn instabox_node_action(
        &self,
        target: &str,
        action: &str,
        extra: Value,
    ) -> Result<Value, String> {
        let info = self.instabox_info_for_target(target).await?;
        let client = InstaBoxClient::new(self.instabox_base.clone(), info.token_value.clone());
        let result = client
            .machine_action(&info.machine.id, action, extra)
            .await?;
        Ok(json!({
            "ok": true,
            "target": info.target,
            "machine": info.machine.name,
            "action": action,
            "result": result
        }))
    }

    /// Chat-Ops `sandbox_manage`: lifecycle across a provider secret from the vault.
    pub async fn sandbox_action(
        &self,
        provider_secret: &str,
        action: &str,
        machine: Option<&str>,
        params: Value,
    ) -> Result<Value, String> {
        let (meta, token) = self
            .vault
            .get_secret_with_meta(provider_secret.trim())?;
        if meta.kind != SecretKind::InstaboxToken.as_str() {
            return Err(format!(
                "secret '{provider_secret}' is kind '{}', expected instabox_token",
                meta.kind
            ));
        }
        // Never echo the token in the response.
        let client = InstaBoxClient::new(self.instabox_base.clone(), token);
        match action {
            "list_templates" => {
                let templates = client.list_templates().await?;
                Ok(json!({"ok": true, "action": action, "templates": templates}))
            }
            "create" => {
                let params = sanitize_params(params);
                let result = client.create_machine(params).await?;
                Ok(json!({"ok": true, "action": action, "result": result}))
            }
            "wake" | "start" | "stop" | "suspend" | "snapshot" | "fork" | "delete" => {
                let machine = machine
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .ok_or_else(|| format!("machine/target is required for action '{action}'"))?;
                let machines = client.list_machines().await.unwrap_or_default();
                let id = machines
                    .iter()
                    .find(|m| {
                        m.id == machine
                            || m.name == machine
                            || format!("ib:{}", sanitize_component(&m.name)) == machine
                    })
                    .map(|m| m.id.clone())
                    .unwrap_or_else(|| machine.trim_start_matches("ib:").to_string());
                let extra = sanitize_params(params);
                let result = client.machine_action(&id, action, extra).await?;
                Ok(json!({
                    "ok": true,
                    "action": action,
                    "machine": machine,
                    "result": result
                }))
            }
            other => Err(format!(
                "unknown sandbox action '{other}' (expected list_templates, create, wake, start, stop, suspend, snapshot, fork, delete)"
            )),
        }
    }

    /// Direct peer-to-peer or hub-relayed file transfer between two nodes.
    pub async fn transfer(
        &self,
        from: &str,
        to: &str,
        path: &str,
        dest_path: Option<&str>,
    ) -> Result<Value, String> {
        let from = normalize_target(from);
        let to = normalize_target(to);
        let dest = dest_path
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(path)
            .to_string();
        if from == to && path == dest {
            return Err("source and destination are identical".into());
        }
        let from_rec = self.base_record_for_target(&from).await?;
        let to_rec = self.base_record_for_target(&to).await?;
        if from_rec.kind == "local" && to_rec.kind == "local" {
            let data = self.local_backend().raw_read(path).await?;
            let len = data.len();
            self.local_backend().raw_write(&dest, &data).await?;
            return Ok(json!({
                "ok": true,
                "from": from,
                "to": to,
                "path": path,
                "dest_path": dest,
                "bytes": len,
                "strategy": "direct_local"
            }));
        }
        // Direct SSH/SCP when one side is local.
        if from_rec.kind == "local" && to_rec.kind == "ssh" {
            let ssh = self.resolve_ssh_record(&to_rec)?;
            ssh.scp_upload(path, &dest).await?;
            let bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            return Ok(json!({
                "ok": true,
                "from": from,
                "to": to,
                "path": path,
                "dest_path": dest,
                "bytes": bytes,
                "strategy": "direct_scp"
            }));
        }
        if from_rec.kind == "ssh" && to_rec.kind == "local" {
            let ssh = self.resolve_ssh_record(&from_rec)?;
            if let Some(parent) = std::path::Path::new(&dest).parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            ssh.scp_download(path, &dest).await?;
            let bytes = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
            return Ok(json!({
                "ok": true,
                "from": from,
                "to": to,
                "path": path,
                "dest_path": dest,
                "bytes": bytes,
                "strategy": "direct_scp"
            }));
        }
        // Hub streaming relay (content stays in the Hub, never passed to the LLM).
        let (_r1, from_backend) = self.resolve(&from).await?;
        let (_r2, to_backend) = self.resolve(&to).await?;
        let data = from_backend.raw_read(path).await?;
        let len = data.len();
        to_backend.raw_write(&dest, &data).await?;
        Ok(json!({
            "ok": true,
            "from": from,
            "to": to,
            "path": path,
            "dest_path": dest,
            "bytes": len,
            "strategy": "hub_relay"
        }))
    }
}

fn normalize_target(target: &str) -> String {
    let t = target.trim();
    if t.is_empty() {
        "local".into()
    } else {
        t.to_string()
    }
}

fn sanitize_component(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|c| if c.is_whitespace() || c == '/' || c == ':' { '-' } else { c })
        .collect()
}

fn normalize_tags(tags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn normalize_paths(paths: Vec<String>) -> Vec<String> {
    paths
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn merge_config(base: &Value, patch: Value) -> Value {
    let mut merged = base.clone();
    if let (Some(b), Some(p)) = (merged.as_object_mut(), patch.as_object()) {
        for (k, v) in p {
            if v.is_null() {
                b.remove(k);
            } else {
                b.insert(k.clone(), v.clone());
            }
        }
        Value::Object(b.clone())
    } else {
        patch
    }
}

fn sanitize_params(params: Value) -> Value {
    match params {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter(|(_, v)| !v.is_null())
                .collect(),
        ),
        Value::Null => json!({}),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;

    async fn setup(name: &str) -> (NodeManager, std::path::PathBuf, Arc<Vault>) {
        let dir = std::env::temp_dir().join(format!(
            "hajimi-nodes-{name}-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir.join("db.sqlite")).unwrap());
        let vault = Arc::new(Vault::new(store.clone(), [5u8; 32]));
        let mgr = NodeManager::new(
            store,
            vault.clone(),
            dir.clone(),
            dir.to_string_lossy().to_string(),
            "http://127.0.0.1:9".into(),
        )
        .await
        .unwrap();
        (mgr, dir, vault)
    }

    #[tokio::test]
    async fn local_node_is_seeded_and_resolves() {
        let (mgr, dir, _vault) = setup("local").await;
        let nodes = mgr.list_nodes().await.unwrap();
        assert!(nodes.iter().any(|n| n.target == "local" && n.kind == "local" && n.status == "online"));
        let (rec, backend) = mgr.resolve("").await.unwrap();
        assert_eq!(rec.target, "local");
        assert_eq!(backend.kind(), "local");
        let out = backend.shell_exec("printf hi", "/tmp", 5, None).await.unwrap();
        assert_eq!(out.stdout, "hi");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn add_ssh_requires_vault_secret_and_crud_works() {
        let (mgr, dir, vault) = setup("ssh").await;
        let sec = vault
            .create("vps-key", SecretKind::SshKey, "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----")
            .unwrap();
        assert!(mgr
            .add_ssh(Some("vps1".into()), "203.0.113.5".into(), Some(2222), Some("deploy".into()), "missing".into(), None, None, None, vec![], None, vec![], true)
            .is_err());
        let rec = mgr
            .add_ssh(Some("vps1".into()), "203.0.113.5".into(), Some(2222), Some("deploy".into()), "vps-key".into(), Some("bastion".into()), Some("/srv".into()), Some("prod".into()), vec!["prod".into()], Some("readonly".into()), vec!["/srv".into()], true)
            .unwrap();
        assert_eq!(rec.target, "vps1");
        assert_eq!(rec.safety_profile, "readonly");
        assert_eq!(rec.config["port"], 2222);
        assert_eq!(rec.config["proxy_jump"], "bastion");
        let rec2 = mgr
            .update_node("vps1", NodePatch { description: Some("updated".into()), ..Default::default() }, true)
            .await
            .unwrap();
        assert_eq!(rec2.description, "updated");
        // Chat-Ops cannot weaken readonly to full.
        assert!(mgr
            .update_node("vps1", NodePatch { safety_profile: Some("full".into()), ..Default::default() }, false)
            .await
            .is_err());
        assert!(mgr.remove_node("vps1").await.unwrap());
        assert!(mgr.remove_node("local").await.is_err());
        let _ = sec;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn transfer_local_to_local_relays_through_hub() {
        let (mgr, dir, _vault) = setup("transfer").await;
        let src = dir.join("src.txt");
        let dst = dir.join("dst.txt");
        std::fs::write(&src, "payload-123").unwrap();
        let res = mgr
            .transfer("local", "local", src.to_str().unwrap(), Some(dst.to_str().unwrap()))
            .await
            .unwrap();
        assert_eq!(res["strategy"], "direct_local");
        assert_eq!(std::fs::read_to_string(&dst).unwrap(), "payload-123");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn instabox_tokens_drive_dynamic_node_listing() {
        use mcp_server_core::axum::{Router, routing::get, extract::State, Json};
        let app = Router::new().route(
            "/machines",
            get(|State(token): State<String>, headers: mcp_server_core::axum::http::HeaderMap| async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                let name = if auth == format!("Bearer {token}") { "box-a" } else { "other" };
                Json(json!({"machines":[{"id":"m1","name":name,"status":"running"}]}))
            }),
        ).with_state("tok-test".to_string());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = mcp_server_core::axum::serve(listener, app).await;
        });
        let (mgr, dir, vault) = setup("ib").await;
        vault
            .create("ib-main", SecretKind::InstaboxToken, "tok-test")
            .unwrap();
        let mut mgr = mgr;
        mgr.instabox_base = format!("http://{addr}");
        let nodes = mgr.list_nodes().await.unwrap();
        let ib = nodes.iter().find(|n| n.kind == "instabox").unwrap();
        assert_eq!(ib.target, "ib:box-a");
        assert_eq!(ib.status, "online");
        handle.abort();
        let _ = std::fs::remove_dir_all(dir);
    }
}
