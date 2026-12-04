//! RFC 6376 §3.4 canonicalization（纯函数，输入输出都是字节，便于逐字节断言）。
//!
//! 四种组合（header × body 各 simple/relaxed）都必须实现（§3.4 要求 Verifier MUST
//! implement both）。这里的两个已知常量来自 RFC 6376 §3.4.3/§3.4.4，作为自检基准：
//!
//! - simple 空正文哈希（SHA-256 base64）：`frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=`
//! - relaxed 空正文哈希（SHA-256 base64）：`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`

use base64::Engine as _;
use sha2::{Digest, Sha256};

/// header canonicalization 算法（RFC 6376 §3.4.1/§3.4.2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderC14n {
    /// 原样，不改变任何字节（§3.4.1）。
    Simple,
    /// 头名小写、展开续行、折叠空白（§3.4.2）。
    Relaxed,
}

/// body canonicalization 算法（RFC 6376 §3.4.3/§3.4.4）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BodyC14n {
    /// 只把正文末尾的 `*CRLF` 折成单个 CRLF（§3.4.3）。
    Simple,
    /// 删行尾空白、折叠行内空白、忽略末尾空行（§3.4.4）。
    Relaxed,
}

/// `a=` 的签名算法（RFC 6376 §3.3 + RFC 8463）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DkimAlgorithm {
    /// RFC 6376 §3.3.2，256 位摘要。
    RsaSha256,
    /// RFC 8463，Ed25519 签名。
    Ed25519Sha256,
}

impl DkimAlgorithm {
    /// DKIM `a=` 标签值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RsaSha256 => "rsa-sha256",
            Self::Ed25519Sha256 => "ed25519-sha256",
        }
    }

    /// 从 `a=` 解析；`rsa-sha1` 按 RFC 8301 明确拒绝（返回 `None`）。
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "rsa-sha256" => Some(Self::RsaSha256),
            "ed25519-sha256" => Some(Self::Ed25519Sha256),
            _ => None,
        }
    }
}

/// 头字段 canonicalization。输入是**原始字段字节**（含终止 CRLF），输出含终止 CRLF。
///
/// 若输入没有终止 CRLF，先补上（DKIM 头哈希总是以 CRLF 结束每个字段，§3.7）。
pub fn header(raw: &[u8], mode: HeaderC14n) -> Vec<u8> {
    let raw = ensure_crlf(raw);
    match mode {
        HeaderC14n::Simple => raw,
        HeaderC14n::Relaxed => relax_header(&raw),
    }
}

/// 正文 canonicalization。
pub fn body(input: &[u8], mode: BodyC14n) -> Vec<u8> {
    match mode {
        BodyC14n::Simple => simple_body(input),
        BodyC14n::Relaxed => relaxed_body(input),
    }
}

/// 正文 SHA-256 的 base64（`bh=` 的计算值）。
pub fn body_hash(input: &[u8], mode: BodyC14n) -> String {
    let canonical = body(input, mode);
    base64_encode(&Sha256::digest(&canonical))
}

/// base64（标准字母表、带 padding）。
pub fn base64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// base64 解码（忽略所有空白；DKIM 的 `b=`/`bh=` 允许折行）。
pub fn base64_decode(value: &str) -> Option<Vec<u8>> {
    let compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()
}

fn ensure_crlf(raw: &[u8]) -> Vec<u8> {
    let mut out = raw.to_vec();
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn relax_header(raw: &[u8]) -> Vec<u8> {
    let colon = raw
        .iter()
        .position(|byte| *byte == b':')
        .unwrap_or(raw.len());
    let name: String = String::from_utf8_lossy(&raw[..colon])
        .to_ascii_lowercase()
        .trim()
        .to_string();
    let value_end = raw.len().saturating_sub(2).max(colon + 1).min(raw.len());
    let value = &raw[(colon + 1).min(raw.len())..value_end];

    let mut unfolded = Vec::with_capacity(value.len());
    let mut index = 0usize;
    while index < value.len() {
        if value[index] == b'\r' && value.get(index + 1) == Some(&b'\n') {
            // 展开续行：只删 CRLF，续行前的 WSP 留给下一步折叠。
            index += 2;
            continue;
        }
        unfolded.push(value[index]);
        index += 1;
    }
    // 行内 WSP 序列折叠成单个 SP；去掉首尾 WSP。
    let mut collapsed = Vec::with_capacity(unfolded.len());
    let mut last_was_wsp = false;
    for byte in unfolded {
        let is_wsp = byte == b' ' || byte == b'\t';
        if is_wsp {
            if !last_was_wsp {
                collapsed.push(b' ');
            }
            last_was_wsp = true;
        } else {
            collapsed.push(byte);
            last_was_wsp = false;
        }
    }
    while collapsed.last() == Some(&b' ') {
        collapsed.pop();
    }
    while collapsed.first() == Some(&b' ') {
        collapsed.remove(0);
    }

    let mut out = Vec::with_capacity(name.len() + collapsed.len() + 3);
    out.extend_from_slice(name.as_bytes());
    out.push(b':');
    out.extend_from_slice(&collapsed);
    out.extend_from_slice(b"\r\n");
    out
}

fn simple_body(input: &[u8]) -> Vec<u8> {
    let mut end = input.len();
    while end >= 2 && &input[end - 2..end] == b"\r\n" {
        end -= 2;
    }
    let mut out = Vec::with_capacity(end + 2);
    out.extend_from_slice(&input[..end]);
    out.extend_from_slice(b"\r\n");
    out
}

fn relaxed_body(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        // §3.4.4：空正文规范化后是 null input（不是 CRLF）；见常量 47DEQ...
        return Vec::new();
    }
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut start = 0usize;
    while start < input.len() {
        match input[start..]
            .windows(2)
            .position(|window| window == b"\r\n")
        {
            Some(relative) => {
                lines.push(relax_line(&input[start..start + relative]));
                start += relative + 2;
            }
            None => {
                lines.push(relax_line(&input[start..]));
                start = input.len();
            }
        }
    }
    // 忽略正文末尾的空行。
    while lines.last().is_some_and(Vec::is_empty) {
        lines.pop();
    }
    if lines.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn relax_line(line: &[u8]) -> Vec<u8> {
    let mut collapsed = Vec::with_capacity(line.len());
    let mut last_was_wsp = false;
    for byte in line {
        let is_wsp = *byte == b' ' || *byte == b'\t';
        if is_wsp {
            if !last_was_wsp {
                collapsed.push(b' ');
            }
            last_was_wsp = true;
        } else {
            collapsed.push(*byte);
            last_was_wsp = false;
        }
    }
    // 行尾 WSP 全部删除（保留行末 CRLF 由调用方负责）。
    while collapsed.last() == Some(&b' ') {
        collapsed.pop();
    }
    collapsed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_body_hash_constants_match_rfc6376() {
        assert_eq!(
            body_hash(b"", BodyC14n::Simple),
            "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY="
        );
        assert_eq!(
            body_hash(b"", BodyC14n::Relaxed),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn simple_body_collapses_trailing_crlf() {
        assert_eq!(body(b"A\r\n\r\n\r\n", BodyC14n::Simple), b"A\r\n");
        assert_eq!(body(b"A", BodyC14n::Simple), b"A\r\n");
        assert_eq!(body(b"\r\n\r\n", BodyC14n::Simple), b"\r\n");
    }

    #[test]
    fn relaxed_body_matches_rfc6376_example() {
        // RFC 6376 §3.4.5 Example 1 的正文部分。
        let raw = b" C \r\nD \t E\r\n\r\n\r\n";
        assert_eq!(body(raw, BodyC14n::Relaxed), b" C\r\nD E\r\n");
    }

    #[test]
    fn relaxed_body_with_only_blank_lines_is_empty() {
        assert_eq!(body(b"\r\n\r\n", BodyC14n::Relaxed), b"");
    }

    #[test]
    fn relaxed_header_matches_rfc6376_example() {
        // RFC 6376 §3.4.5 Example 1 的头字段。
        let field = b"B : Y\t\r\n\tZ  \r\n";
        assert_eq!(header(field, HeaderC14n::Relaxed), b"b:Y Z\r\n");
        let field = b"A: X\r\n";
        assert_eq!(header(field, HeaderC14n::Relaxed), b"a:X\r\n");
    }

    #[test]
    fn simple_header_is_byte_identical() {
        let field = b"Subject:  hello \r\n\tworld\r\n";
        assert_eq!(header(field, HeaderC14n::Simple), field);
    }

    #[test]
    fn base64_roundtrip_ignores_whitespace() {
        let encoded = base64_encode(b"hello world");
        assert_eq!(base64_decode(&encoded).unwrap(), b"hello world");
        assert_eq!(base64_decode("aGVs\r\nbG8=").unwrap(), b"hello");
    }
}
