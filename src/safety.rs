use chrono::{NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Per-node safety profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SafetyProfile {
    /// Default: applies anti-suicide and destructive command checks.
    Guarded,
    /// Minimal restrictions, intended for disposable sandboxes.
    Full,
    /// Read-only tools only.
    Readonly,
}

impl SafetyProfile {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "guarded" => Ok(Self::Guarded),
            "full" => Ok(Self::Full),
            "readonly" | "read-only" => Ok(Self::Readonly),
            other => Err(format!(
                "invalid safety_profile '{other}' (expected guarded, full, or readonly)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Guarded => "guarded",
            Self::Full => "full",
            Self::Readonly => "readonly",
        }
    }

    /// Higher means stricter. Used to prevent Chat-Ops from weakening a profile.
    pub fn strictness(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Guarded => 1,
            Self::Readonly => 2,
        }
    }

    /// Whether `tool` is allowed under this profile.
    pub fn allows_tool(self, tool: &str) -> bool {
        match self {
            Self::Full | Self::Guarded => true,
            Self::Readonly => matches!(
                tool,
                "file_read" | "dir_list" | "system_info" | "job_list" | "job_output"
            ),
        }
    }

    pub fn needs_command_guard(self) -> bool {
        matches!(self, Self::Guarded)
    }
}

impl Default for SafetyProfile {
    fn default() -> Self {
        Self::Guarded
    }
}

/// Lexically normalize a path (handles `.` and `..` without touching the filesystem).
pub fn normalize_path(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Check `path` against a node's `allowed_paths` (empty = unrestricted).
/// A path is allowed when it is equal to or inside one of the allowed roots.
pub fn path_allowed(allowed: &[String], path: &str) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let candidate = normalize_path(path);
    allowed.iter().any(|root| {
        if root.trim().is_empty() {
            return false;
        }
        let root = normalize_path(root);
        candidate == root || candidate.starts_with(&root)
    })
}

/// Chat-Ops security boundary: validate a proposed profile change.
/// Returns `Err` if the change weakens (relaxes) the current profile.
pub fn check_chat_profile_change(
    current: SafetyProfile,
    proposed: Option<SafetyProfile>,
) -> Result<(), String> {
    let Some(proposed) = proposed else {
        return Ok(());
    };
    if proposed.strictness() < current.strictness() {
        return Err(format!(
            "blocked: Chat-Ops cannot weaken safety_profile from {} to {}; use the Web UI",
            current.as_str(),
            proposed.as_str()
        ));
    }
    Ok(())
}

/// Chat-Ops security boundary: validate a proposed allowed_paths change.
/// Clearing a non-empty list and expanding/relaxing a restricted list are rejected.
pub fn check_chat_allowed_paths_change(
    current: &[String],
    proposed: Option<&[String]>,
) -> Result<(), String> {
    let Some(proposed) = proposed else {
        return Ok(());
    };
    if proposed.is_empty() {
        if current.is_empty() {
            return Ok(());
        }
        return Err(
            "blocked: Chat-Ops cannot clear allowed_paths; use the Web UI".into(),
        );
    }
    if current.is_empty() {
        // Going from unrestricted to restricted is allowed (it only tightens).
        return Ok(());
    }
    // Every proposed path must already be contained within the current allow-list.
    for path in proposed {
        if !path_allowed(current, path) {
            return Err(format!(
                "blocked: Chat-Ops cannot relax allowed_paths (new path '{path}' is outside the current allow-list); use the Web UI"
            ));
        }
    }
    Ok(())
}

/// Anti-suicide / destructive command rules. Only explicit patterns are blocked.
pub fn blocked(command: &str) -> Option<&'static str> {
    for simple in split_commands(command) {
        let words = shell_words(&simple);
        if words.is_empty() {
            continue;
        }
        let lower: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
        let mut start = 0;
        while lower.get(start).is_some_and(|w| w == "sudo") {
            start += 1;
        }
        while lower.get(start).is_some_and(|w| w.starts_with('-')) {
            start += 1;
        }
        let Some(exe) = lower.get(start) else {
            continue;
        };
        let first = exe.rsplit('/').next().unwrap_or(exe);
        let args = &lower[start + 1..];
        if matches!(first, "shutdown" | "reboot" | "poweroff" | "halt") {
            return Some("shutdown/reboot/poweroff/halt is blocked to keep the VM reachable");
        }
        if first == "rm"
            && args.iter().any(|w| {
                matches!(w.as_str(), "-r" | "-f" | "-rf" | "-fr")
                    || w.starts_with("-rf")
                    || w.starts_with("-fr")
            })
            && args
                .iter()
                .any(|w| w == "/" || w.starts_with("/*") || w == "--no-preserve-root")
        {
            return Some("recursive deletion of the root filesystem is blocked");
        }
        if first == "systemctl" || first == "service" {
            let action_index = args
                .iter()
                .position(|w| matches!(w.as_str(), "stop" | "disable" | "restart" | "kill"));
            if let Some(i) = action_index {
                let target = if first == "service" {
                    args.first()
                } else {
                    args.get(i + 1)
                };
                if target.is_some_and(|t| critical(t)) {
                    return Some(
                        "stopping or disabling a critical service is blocked to keep the VM reachable",
                    );
                }
            }
        }
        if matches!(first, "pkill" | "killall") && args.iter().any(|w| critical(w)) {
            return Some("killing a critical service process is blocked");
        }
        if first == "kill" && args.iter().any(|w| critical(w)) {
            return Some("killing a critical service process is blocked");
        }
        let mut whole = lower.clone();
        whole[0] = first.to_string();
        if openbot_blocked(&whole) {
            return Some("starting OpenBot on ava is blocked until 2026-12-25");
        }
    }
    None
}

fn critical(s: &str) -> bool {
    let s =
        s.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.' && c != '_');
    let s = s
        .trim_start_matches('-')
        .strip_suffix(".service")
        .or_else(|| s.trim_start_matches('-').strip_suffix(".socket"))
        .unwrap_or(s.trim_start_matches('-'));
    matches!(
        s,
        "sshd"
            | "ssh"
            | "xray"
            | "gemini-mcp"
            | "hajimi-paw"
            | "cloudflared"
            | "cloudflared-gemini-mcp"
    )
}

fn openbot_blocked(words: &[String]) -> bool {
    let until = crate::config::block_openbot_until()
        .parse::<NaiveDate>()
        .or_else(|_| NaiveDate::parse_from_str(
            &crate::config::block_openbot_until(), "%Y-%m-%d"))
        .ok()
        .or_else(|| NaiveDate::from_ymd_opt(2026, 12, 25))
        .unwrap();
    let today = Utc::now().date_naive();
    if today >= until || !words.iter().any(|w| w.contains("openbot")) {
        return false;
    }
    if words.first().is_some_and(|w| w == "docker") {
        return words
            .iter()
            .any(|w| matches!(w.as_str(), "up" | "run" | "start"));
    }
    words.first().is_some_and(|w| w == "systemctl")
        && words
            .iter()
            .any(|w| matches!(w.as_str(), "start" | "enable"))
}

fn split_commands(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote = None;
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if q == c => quote = None,
            (None, ';' | '\n' | '&' | '|') => {
                out.push(s[start..i].to_string());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(s[start..].to_string());
    out
}

fn shell_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in s.chars() {
        match (quote, c) {
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), c) if q == c => quote = None,
            (None, c) if c.is_whitespace() => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            (_, c) => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_commands_and_sudo_variants() {
        for c in [
            "systemctl stop sshd",
            "service ssh stop",
            "pkill xray",
            "killall cloudflared",
            "systemctl disable gemini-mcp.service",
            "systemctl stop hajimi-paw",
            "sudo systemctl stop sshd",
            "sudo reboot",
            "sudo rm -rf /",
            "/usr/bin/systemctl stop xray",
            "systemctl --user stop cloudflared-gemini-mcp",
            "systemctl stop sshd.socket",
            "kill -9 sshd",
            "kill $(pgrep xray)",
        ] {
            assert!(blocked(c).is_some(), "{c}");
        }
    }

    #[test]
    fn allows_safe_similar_commands() {
        for c in [
            "systemctl status sshd",
            "systemctl restart docker",
            "echo reboot",
            "rm -rf /tmp/foo",
            "sudo rm -rf /tmp/foo",
            "systemctl status cloudflared",
            "kill -9 1234",
            "docker ps openbot",
        ] {
            assert!(blocked(c).is_none(), "{c}");
        }
    }

    #[test]
    fn blocks_root_removal_and_openbot() {
        assert!(blocked("rm -rf /").is_some());
        assert!(blocked("rm -fr /*").is_some());
        assert!(blocked("docker compose up -d openbot").is_some());
        assert!(blocked("systemctl status openbot").is_none());
    }

    #[test]
    fn readonly_allows_only_read_tools() {
        for t in ["file_read", "dir_list", "system_info", "job_list", "job_output"] {
            assert!(SafetyProfile::Readonly.allows_tool(t), "{t}");
        }
        for t in [
            "shell_exec",
            "file_write",
            "file_edit",
            "job_start",
            "job_kill",
            "node_transfer",
        ] {
            assert!(!SafetyProfile::Readonly.allows_tool(t), "{t}");
        }
        assert!(SafetyProfile::Guarded.allows_tool("shell_exec"));
        assert!(SafetyProfile::Full.allows_tool("file_write"));
    }

    #[test]
    fn profile_parsing_and_strictness() {
        assert_eq!(SafetyProfile::parse("GUARDED").unwrap(), SafetyProfile::Guarded);
        assert_eq!(SafetyProfile::parse("read-only").unwrap(), SafetyProfile::Readonly);
        assert!(SafetyProfile::parse("yolo").is_err());
        assert!(SafetyProfile::Readonly.strictness() > SafetyProfile::Guarded.strictness());
        assert!(SafetyProfile::Guarded.strictness() > SafetyProfile::Full.strictness());
    }

    #[test]
    fn allowed_paths_prefix_and_traversal() {
        let allowed = vec!["/srv/app".to_string(), "/tmp/work".to_string()];
        assert!(path_allowed(&allowed, "/srv/app/file.txt"));
        assert!(path_allowed(&allowed, "/srv/app"));
        assert!(path_allowed(&allowed, "/srv/app/../app/x"));
        assert!(!path_allowed(&allowed, "/srv/app2/file"));
        assert!(!path_allowed(&allowed, "/etc/passwd"));
        assert!(!path_allowed(&allowed, "/srv/app/../../etc/passwd"));
        assert!(path_allowed(&[], "/anywhere"));
    }

    #[test]
    fn chat_ops_cannot_weaken_safety_profile() {
        assert!(check_chat_profile_change(SafetyProfile::Guarded, Some(SafetyProfile::Full)).is_err());
        assert!(check_chat_profile_change(SafetyProfile::Readonly, Some(SafetyProfile::Guarded)).is_err());
        assert!(check_chat_profile_change(SafetyProfile::Full, Some(SafetyProfile::Guarded)).is_ok());
        assert!(check_chat_profile_change(SafetyProfile::Guarded, Some(SafetyProfile::Readonly)).is_ok());
        assert!(check_chat_profile_change(SafetyProfile::Guarded, None).is_ok());
    }

    #[test]
    fn chat_ops_cannot_clear_or_expand_allowed_paths() {
        let current = vec!["/srv/app".to_string()];
        assert!(check_chat_allowed_paths_change(&current, Some(&[])).is_err());
        assert!(check_chat_allowed_paths_change(
            &current,
            Some(&["/srv/app".into(), "/etc".into()])
        )
        .is_err());
        assert!(check_chat_allowed_paths_change(
            &current,
            Some(&["/srv/app/sub".into()])
        )
        .is_ok());
        // Tightening from unrestricted is fine; clearing unrestricted is a no-op.
        assert!(check_chat_allowed_paths_change(&[], Some(&["/tmp".into()])).is_ok());
        assert!(check_chat_allowed_paths_change(&[], Some(&[])).is_ok());
    }
}
