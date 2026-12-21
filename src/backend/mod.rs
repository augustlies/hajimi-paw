pub mod instabox;
pub mod local;
pub mod remote_jobs;
pub mod ssh;

use async_trait::async_trait;
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct ShellOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl ShellOutput {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "ok": !self.timed_out && self.exit_code == Some(0),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
        })
    }
}

/// Unified backend implemented by Local, SSH and InstaBox targets.
#[async_trait]
pub trait NodeBackend: Send + Sync {
    #[allow(dead_code)]
    fn kind(&self) -> &'static str;

    async fn shell_exec(
        &self,
        command: &str,
        cwd: &str,
        timeout_secs: u64,
        stdin: Option<&str>,
    ) -> Result<ShellOutput, String>;

    async fn file_read(&self, path: &str, offset: usize, limit: usize) -> Result<Value, String>;
    async fn file_write(&self, path: &str, content: &str) -> Result<Value, String>;
    async fn file_edit(&self, path: &str, old: &str, new: &str) -> Result<Value, String>;
    async fn dir_list(&self, path: &str) -> Result<Value, String>;
    async fn system_info(&self) -> Result<Value, String>;

    async fn job_start(&self, command: &str, cwd: &str) -> Result<String, String>;
    async fn job_output(&self, job_id: &str, tail_lines: usize) -> Result<Value, String>;
    async fn job_kill(&self, job_id: &str) -> Result<Value, String>;
    async fn job_list(&self) -> Result<Vec<Value>, String>;

    async fn raw_read(&self, path: &str) -> Result<Vec<u8>, String>;
    async fn raw_write(&self, path: &str, data: &[u8]) -> Result<Value, String>;

    async fn test_connection(&self) -> Result<String, String> {
        let out = self.shell_exec("printf hajimi-ok", "/", 10, None).await?;
        if out.timed_out || out.exit_code != Some(0) {
            return Err(format!(
                "connection test failed (exit {:?}): {}",
                out.exit_code,
                out.stderr.trim()
            ));
        }
        Ok("connected".into())
    }
}
