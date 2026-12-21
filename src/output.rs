pub const MAX_OUTPUT: usize = 64 * 1024;
pub fn truncate(bytes: &[u8]) -> String {
    if bytes.len() <= MAX_OUTPUT {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let head = MAX_OUTPUT / 2;
    let tail = MAX_OUTPUT - head;
    format!(
        "{}\n...[output truncated: {} bytes total]...\n{}",
        String::from_utf8_lossy(&bytes[..head]),
        bytes.len(),
        String::from_utf8_lossy(&bytes[bytes.len() - tail..])
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_head_tail() {
        let s = truncate(&vec![b'x'; MAX_OUTPUT + 10]);
        assert!(s.contains("truncated"));
        assert!(s.len() < MAX_OUTPUT + 100);
    }
}
