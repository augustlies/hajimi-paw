//! Environment configuration helpers with backward compatibility for legacy
//! `GEMINI_MCP_*` variables.

use std::path::PathBuf;

/// Read a plain or prefixed variable. Precedence:
/// `HAJIMI_PAW_<name>`, `<name>`, `GEMINI_MCP_<name>`.
pub fn env_value(name: &str) -> Option<String> {
    let prefixed = format!("HAJIMI_PAW_{name}");
    let legacy = format!("GEMINI_MCP_{name}");
    for key in [prefixed.as_str(), name, legacy.as_str()] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Read one of the compatibility names explicitly (already suffixed), preferring
/// `HAJIMI_PAW_*` over `GEMINI_MCP_*`.
pub fn env_compat(suffix: &str) -> Option<String> {
    for prefix in ["HAJIMI_PAW_", "GEMINI_MCP_"] {
        if let Ok(v) = std::env::var(format!("{prefix}{suffix}")) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

pub fn env_bool(suffix: &str, default: bool) -> bool {
    env_compat(suffix)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(default)
}

pub fn env_u64(suffix: &str, default: u64) -> u64 {
    env_compat(suffix)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// State directory: `HAJIMI_PAW_STATE_DIR` / `GEMINI_MCP_STATE_DIR` /
/// `~/.local/state/hajimi-paw`.
pub fn state_dir() -> PathBuf {
    if let Some(v) = env_compat("STATE_DIR") {
        return PathBuf::from(v);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"));
    home.join(".local/state/hajimi-paw")
}

/// Default working directory for commands: `HAJIMI_PAW_DEFAULT_CWD` /
/// `GEMINI_MCP_DEFAULT_CWD` / `$HOME`.
pub fn default_cwd() -> String {
    env_compat("DEFAULT_CWD").unwrap_or_else(|| std::env::var("HOME").unwrap_or_else(|_| "/tmp".into()))
}

/// Vault master key environment variable (`HAJIMI_PAW_VAULT_KEY`).
pub fn vault_key_env() -> Option<String> {
    env_compat("VAULT_KEY")
}

/// InstaBox API base URL.
pub fn instabox_api_base() -> String {
    env_compat("INSTABOX_API_BASE").unwrap_or_else(|| "https://api.instabox.sh/v1".into())
}

/// Allow binding to a non-loopback interface when explicitly requested (Docker).
pub fn allow_non_loopback() -> bool {
    env_bool("ALLOW_NON_LOOPBACK", false)
}

/// Optional hard override for the Web UI session signing key.
pub fn web_session_key_env() -> Option<String> {
    env_compat("SESSION_KEY")
}

/// Legacy-compatible block-openbot deadline.
pub fn block_openbot_until() -> String {
    env_compat("BLOCK_OPENBOT_UNTIL").unwrap_or_else(|| "2026-12-25".into())
}

/// Core EnvReader lookup: supports HAJIMI_PAW_*, plain and legacy GEMINI_MCP_* keys.
pub fn core_env(key: &str) -> Option<String> {
    env_value(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_compat_prefers_hajimi_prefix() {
        // Use a unique suffix to avoid cross-test interference.
        unsafe {
            std::env::set_var("HAJIMI_PAW_TEST_SUFFIX_X", "new");
            std::env::set_var("GEMINI_MCP_TEST_SUFFIX_X", "old");
        }
        assert_eq!(env_compat("TEST_SUFFIX_X").as_deref(), Some("new"));
        unsafe {
            std::env::remove_var("HAJIMI_PAW_TEST_SUFFIX_X");
        }
        assert_eq!(env_compat("TEST_SUFFIX_X").as_deref(), Some("old"));
        unsafe {
            std::env::remove_var("GEMINI_MCP_TEST_SUFFIX_X");
        }
    }

    #[test]
    fn core_env_prefers_prefixed() {
        unsafe {
            std::env::set_var("HAJIMI_PAW_CORE_TEST_Y", "a");
            std::env::set_var("CORE_TEST_Y", "b");
        }
        assert_eq!(core_env("CORE_TEST_Y").as_deref(), Some("a"));
        unsafe {
            std::env::remove_var("HAJIMI_PAW_CORE_TEST_Y");
            std::env::remove_var("CORE_TEST_Y");
        }
    }
}
