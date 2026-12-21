use crate::output::truncate;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::{Duration, timeout};

#[derive(Clone)]
pub struct JobManager {
    dir: PathBuf,
    live: Arc<Mutex<HashMap<String, i32>>>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct JobState {
    pub id: String,
    pub command: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub pid: Option<i32>,
}

impl JobManager {
    pub async fn new(dir: PathBuf) -> std::io::Result<Self> {
        tokio::fs::create_dir_all(&dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await?;
        }
        Ok(Self {
            dir,
            live: Arc::new(Mutex::new(HashMap::new())),
        })
    }
    pub async fn start(
        &self,
        command: String,
        cwd: String,
        env: Vec<(String, String)>,
    ) -> Result<String, String> {
        let id = format!(
            "{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        );
        let log = self.dir.join(format!("{id}.log"));
        let state_path = self.dir.join(format!("{id}.json"));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&log)
            .map_err(|e| e.to_string())?;
        let stderr = file.try_clone().map_err(|e| e.to_string())?;
        let mut cmd = base_command(&command, &cwd, &env);
        cmd.stdout(std::process::Stdio::from(file))
            .stderr(std::process::Stdio::from(stderr));
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        let pid = child.id().map(|p| p as i32);
        if let Some(pid) = pid {
            self.live.lock().unwrap().insert(id.clone(), pid);
        }
        write_state(
            &state_path,
            &JobState {
                id: id.clone(),
                command: command.clone(),
                status: "running".into(),
                exit_code: None,
                pid,
            },
        )
        .await;
        let manager = self.clone();
        let id2 = id.clone();
        tokio::spawn(async move {
            let status = child.wait().await.ok();
            let code = status.and_then(|s| s.code());
            manager.live.lock().unwrap().remove(&id2);
            let mut state = read_state(&state_path).await.unwrap_or(JobState {
                id: id2.clone(),
                command,
                status: "exited".into(),
                exit_code: code,
                pid,
            });
            if state.status != "killed" {
                state.status = "exited".into();
                state.exit_code = code;
            }
            state.pid = pid;
            write_state(&state_path, &state).await;
        });
        Ok(id)
    }
    pub async fn output(&self, id: &str, tail: usize) -> Result<serde_json::Value, String> {
        let state = read_state(&self.dir.join(format!("{id}.json")))
            .await
            .map_err(|_| "unknown job id".to_string())?;
        let text = tokio::fs::read_to_string(self.dir.join(format!("{id}.log")))
            .await
            .unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let from = lines.len().saturating_sub(tail.max(1));
        Ok(
            serde_json::json!({"job_id":id,"status":state.status,"exit_code":state.exit_code,"output":lines[from..].join("\n")}),
        )
    }
    pub async fn kill(&self, id: &str) -> Result<serde_json::Value, String> {
        let path = self.dir.join(format!("{id}.json"));
        let mut state = read_state(&path)
            .await
            .map_err(|_| "unknown job id".to_string())?;
        if state.status != "running" {
            return Ok(
                serde_json::json!({"job_id":id,"status":state.status,"message":"already finished"}),
            );
        }
        if let Some(pid) = state.pid {
            kill_group(pid);
        }
        state.status = "killed".into();
        state.exit_code = Some(137);
        self.live.lock().unwrap().remove(id);
        write_state(&path, &state).await;
        Ok(serde_json::json!({"job_id":id,"status":"killed"}))
    }
    pub async fn list(&self) -> Vec<JobState> {
        let mut out = Vec::new();
        let Ok(mut entries) = tokio::fs::read_dir(&self.dir).await else {
            return out;
        };
        while let Ok(Some(e)) = entries.next_entry().await {
            if e.path().extension().is_some_and(|x| x == "json") {
                if let Ok(s) = read_state(&e.path()).await {
                    out.push(s);
                }
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

pub fn base_command(command: &str, cwd: &str, env: &[(String, String)]) -> Command {
    let mut c = Command::new("bash");
    c.arg("-lc").arg(command).current_dir(cwd);
    for (k, v) in std::env::vars() {
        if !k.starts_with("GEMINI_MCP_")
            && !k.starts_with("HAJIMI_PAW_")
            && k != "OAUTH_SIGNING_KEY"
            && k != "OAUTH_ADMIN_PASSWORD"
            && k != "MCP_AUTH_TOKEN"
        {
            c.env(k, v);
        }
    }
    c.env(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    for (k, v) in env {
        c.env(k, v);
    }
    #[cfg(unix)]
    {
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    c
}
async fn read_to_end<R: AsyncReadExt + Unpin>(r: &mut R) -> Vec<u8> {
    let mut b = Vec::new();
    let _ = r.read_to_end(&mut b).await;
    b
}
async fn write_state(path: &Path, state: &JobState) {
    if let Ok(s) = serde_json::to_vec(state) {
        let _ = tokio::fs::write(path, s).await;
    }
}
async fn read_state(path: &Path) -> Result<JobState, std::io::Error> {
    serde_json::from_slice(&tokio::fs::read(path).await?).map_err(std::io::Error::other)
}
fn kill_group(pid: i32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!(
            "gemini-jobs-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ))
    }

    #[tokio::test]
    async fn output_is_available_while_job_runs_and_killed_state_is_stable() {
        let dir = temp();
        let manager = JobManager::new(dir.clone()).await.unwrap();
        let id = manager
            .start(
                "for i in 1 2 3 4 5; do echo tick$i; sleep 1; done".into(),
                "/tmp".into(),
                vec![],
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(
            manager.output(&id, 10).await.unwrap()["output"]
                .as_str()
                .unwrap()
                .contains("tick1")
        );
        manager.kill(&id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            read_state(&dir.join(format!("{id}.json")))
                .await
                .unwrap()
                .status,
            "killed"
        );
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn timeout_kills_child_process_group() {
        let dir = temp();
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let pidfile = dir.join("pid");
        let command = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let (_, _, _, timed_out) = run_shell(&command, dir.to_str().unwrap(), 1, None)
            .await
            .unwrap();
        assert!(timed_out);
        let pid: i32 = tokio::fs::read_to_string(&pidfile)
            .await
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        #[cfg(unix)]
        unsafe {
            assert_eq!(libc::kill(pid, 0), -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
        }
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn list_reports_exit_status_and_code() {
        let dir = temp();
        let manager = JobManager::new(dir.clone()).await.unwrap();
        let id = manager
            .start("exit 7".into(), "/tmp".into(), vec![])
            .await
            .unwrap();
        for _ in 0..50 {
            if manager
                .list()
                .await
                .iter()
                .any(|j| j.id == id && j.status == "exited")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let job = manager
            .list()
            .await
            .into_iter()
            .find(|j| j.id == id)
            .unwrap();
        assert_eq!(job.status, "exited");
        assert_eq!(job.exit_code, Some(7));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
}

pub async fn run_shell(
    command: &str,
    cwd: &str,
    timeout_secs: u64,
    stdin: Option<&str>,
) -> Result<(Option<i32>, String, String, bool), String> {
    let mut cmd = base_command(command, cwd, &[]);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child: Child = cmd.spawn().map_err(|e| e.to_string())?;
    let pid = child.id().map(|x| x as i32);
    if let Some(input) = stdin {
        if let Some(mut i) = child.stdin.take() {
            let _ = i.write_all(input.as_bytes()).await;
        }
    }
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let readers =
        tokio::spawn(async move { tokio::join!(read_to_end(&mut out), read_to_end(&mut err)) });
    let waited = timeout(Duration::from_secs(timeout_secs), child.wait()).await;
    let (code, timed_out) = match waited {
        Ok(Ok(s)) => (s.code(), false),
        _ => {
            if let Some(p) = pid {
                kill_group(p);
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            (None, true)
        }
    };
    let (o, e) = readers.await.unwrap_or_default();
    Ok((code, truncate(&o), truncate(&e), timed_out))
}
