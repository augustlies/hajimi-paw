//! Persistent metadata for background jobs started on remote backends.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteJob {
    pub id: String,
    pub target: String,
    pub kind: String,
    pub command: String,
    pub cwd: String,
    pub pid: Option<i64>,
    pub log_path: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub created_at: String,
}

#[derive(Clone)]
pub struct RemoteJobs {
    dir: PathBuf,
}

impl RemoteJobs {
    pub fn new(state_dir: &Path) -> Self {
        let dir = state_dir.join("remote_jobs");
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Self { dir }
    }

    pub fn save(&self, job: &RemoteJob) -> Result<(), String> {
        let path = self.dir.join(format!("{}.json", crate::util::sanitize_id(&job.id)));
        let data = serde_json::to_string(job).map_err(|e| e.to_string())?;
        std::fs::write(&path, data).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn load(&self, id: &str) -> Result<RemoteJob, String> {
        let path = self.dir.join(format!("{}.json", crate::util::sanitize_id(id)));
        let data = std::fs::read_to_string(path).map_err(|_| "unknown job id".to_string())?;
        serde_json::from_str(&data).map_err(|e| e.to_string())
    }

    pub fn list(&self, target: Option<&str>) -> Vec<RemoteJob> {
        let mut out = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|e| e == "json") {
                    if let Ok(data) = std::fs::read_to_string(entry.path()) {
                        if let Ok(job) = serde_json::from_str::<RemoteJob>(&data) {
                            if target.is_none_or(|t| t == job.target) {
                                out.push(job);
                            }
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        out
    }
}

pub fn remote_job_id(prefix: &str, target: &str) -> String {
    format!(
        "{}-{}-{}-{}",
        prefix,
        crate::util::sanitize_id(target),
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )
}
