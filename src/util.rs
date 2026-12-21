use std::path::{Path, PathBuf};

pub fn exact_replace(text: &str, old: &str, new: &str) -> Result<String, String> {
    let count = text.matches(old).count();
    if count != 1 {
        return Err(format!("old must match exactly once; found {count}"));
    }
    Ok(text.replacen(old, new, 1))
}

pub fn backup_file(path: &Path) -> std::io::Result<()> {
    let bak = PathBuf::from(format!("{}.bak", path.display()));
    std::fs::copy(path, bak).map(|_| ())
}

pub fn read_page(bytes: &[u8], offset: usize, limit: usize) -> Result<(usize, String, usize), String> {
    if bytes.contains(&0) {
        return Err("binary file rejected (contains NUL bytes)".into());
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| "binary file rejected (not UTF-8)".to_string())?;
    let offset = offset.max(1);
    let limit = limit.min(10_000);
    let lines: Vec<&str> = text.lines().collect();
    let start = offset - 1;
    let shown = if start < lines.len() {
        lines[start..(start + limit).min(lines.len())]
            .iter()
            .enumerate()
            .map(|(i, l)| format!("{}\t{}", start + i + 1, l))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        String::new()
    };
    Ok((offset, shown, lines.len()))
}

/// POSIX single-quote escaping: safe to interpolate arbitrary data into a
/// remote shell command.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Sanitize a target name for use in file names / job ids.
pub fn sanitize_id(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edit_requires_one_match() {
        assert!(exact_replace("abc", "z", "x").is_err());
        assert!(exact_replace("a a", "a", "x").is_err());
        assert_eq!(exact_replace("a b", "a", "x").unwrap(), "x b");
    }

    #[test]
    fn backup_keeps_only_previous_content() {
        let path = std::env::temp_dir().join(format!("gemini-backup-{}", std::process::id()));
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&bak);
        std::fs::write(&path, "first").unwrap();
        std::fs::write(&path, "second").unwrap();
        assert!(!bak.exists());
        backup_file(&path).unwrap();
        std::fs::write(&path, "third").unwrap();
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "second");
        backup_file(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "third");
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(bak);
    }

    #[test]
    fn read_page_rejects_binary_and_paginates() {
        assert!(read_page(b"a\0b", 1, 10).is_err());
        assert!(read_page(&[0xff], 1, 10).is_err());
        assert_eq!(
            read_page(b"one\ntwo\nthree", 2, 1).unwrap(),
            (2, "2\ttwo".into(), 3)
        );
    }

    #[test]
    fn shell_quote_handles_metacharacters_and_quotes() {
        assert_eq!(shell_quote("simple"), "'simple'");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(
            shell_quote("$(rm -rf /); echo `x` | cat && \n"),
            "'$(rm -rf /); echo `x` | cat && \n'"
        );
        // Round-trip through a local shell to verify quoting.
        let input = "hello 'world' \"$HOME\" ; echo pwned";
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!("printf %s {}", shell_quote(input)))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), input);
    }
}
