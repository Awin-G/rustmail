//! modified UTF-7 邮箱名编码（`RFC 3501 §5.1.3`）。
//!
//! 线上邮箱名是 modified UTF-7，内部（索引 / 日志 / 会话状态）统一 UTF-8。
//! 转换只在**协议边界做一次**（`imap-core.md` §7.10"⚠️ 若磁盘上存在无法解码的旧名，
//! 必须原样回传"由调用方用 [`encode`] 往返表达，编码失败的 UTF-8 名不会被接受）。
//!
//! 规则：
//! - `0x20..=0x7e` 的可见 ASCII 原样传输，`&` 例外（编码为 `&-`）；
//! - 其余字符以 `&` 开头、把 UTF-16BE 码元按 modified base64（`,` 代替 `/`、无 `=`）
//!   编码、以 `-` 结尾；连续非 ASCII 字符合并进同一段。

/// modified base64 字母表（`RFC 3501 §5.1.3` 把 `/` 换成 `,`）。
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// 线上字节 → UTF-8 字符串；不是合法 modified UTF-7 时返回 `None`。
pub fn decode(input: &[u8]) -> Option<String> {
    let mut output = String::with_capacity(input.len());
    let mut index = 0usize;
    while index < input.len() {
        match input[index] {
            b'&' => {
                let rest = &input[index + 1..];
                let end = rest.iter().position(|byte| *byte == b'-')?;
                let payload = &rest[..end];
                if payload.is_empty() {
                    output.push('&');
                } else {
                    let units = decode_base64_utf16(payload)?;
                    for decoded in char::decode_utf16(units) {
                        output.push(decoded.ok()?);
                    }
                }
                index += 1 + end + 1;
            }
            byte if (0x20..=0x7e).contains(&byte) => {
                output.push(char::from(byte));
                index += 1;
            }
            _ => return None,
        }
    }
    Some(output)
}

/// UTF-8 字符串 → 线上字节。
pub fn encode(name: &str) -> Vec<u8> {
    let mut output = Vec::with_capacity(name.len() + 8);
    let mut ascii_run_start = 0usize;
    let bytes = name.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let character = name[index..].chars().next().expect("索引落在字符边界");
        if character == '&' {
            output.extend_from_slice(&bytes[ascii_run_start..index]);
            output.extend_from_slice(b"&-");
            index += 1;
            ascii_run_start = index;
            continue;
        }
        if is_direct(character) {
            index += character.len_utf8();
            continue;
        }
        output.extend_from_slice(&bytes[ascii_run_start..index]);
        // 收集连续的需要编码的字符，合并进同一个 `&...-` 段。
        let mut units: Vec<u16> = Vec::new();
        let run_start = index;
        while index < bytes.len() {
            let character = name[index..].chars().next().expect("索引落在字符边界");
            if is_direct(character) {
                break;
            }
            let mut buffer = [0u16; 2];
            units.extend_from_slice(character.encode_utf16(&mut buffer));
            index += character.len_utf8();
        }
        debug_assert!(index > run_start, "至少编码一个字符");
        output.push(b'&');
        encode_base64_utf16(&units, &mut output);
        output.push(b'-');
        ascii_run_start = index;
    }
    output.extend_from_slice(&bytes[ascii_run_start..]);
    output
}

fn is_direct(character: char) -> bool {
    ('\u{20}'..='\u{7e}').contains(&character)
}

/// 无填充 modified base64 解码为 UTF-16 码元。
fn decode_base64_utf16(payload: &[u8]) -> Option<Vec<u16>> {
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut bytes: Vec<u8> = Vec::with_capacity(payload.len() * 3 / 4 + 1);
    for byte in payload {
        if *byte == b'=' {
            // modified UTF-7 不使用填充；容忍客户端多发的 `=`。
            break;
        }
        let value = B64_ALPHABET.iter().position(|entry| entry == byte)? as u32;
        bits = (bits << 6) | value;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            bytes.push((bits >> bit_count) as u8);
        }
    }
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    Some(
        bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_be_bytes(*pair))
            .collect(),
    )
}

/// UTF-16 码元 → 无填充 modified base64。
fn encode_base64_utf16(units: &[u16], output: &mut Vec<u8>) {
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    for unit in units {
        bits = (bits << 16) | u32::from(*unit);
        bit_count += 16;
        while bit_count >= 6 {
            bit_count -= 6;
            output.push(B64_ALPHABET[((bits >> bit_count) & 0x3f) as usize]);
        }
    }
    if bit_count > 0 {
        output.push(B64_ALPHABET[((bits << (6 - bit_count)) & 0x3f) as usize]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_names_pass_through() {
        assert_eq!(encode("INBOX"), b"INBOX".to_vec());
        assert_eq!(decode(b"INBOX").as_deref(), Some("INBOX"));
        assert_eq!(encode("Sent/2026"), b"Sent/2026".to_vec());
    }

    #[test]
    fn ampersand_is_escaped() {
        assert_eq!(encode("a&b"), b"a&-b".to_vec());
        assert_eq!(decode(b"a&-b").as_deref(), Some("a&b"));
    }

    #[test]
    fn chinese_roundtrip() {
        // RFC 3501 §5.1.3 的样例：`~peter/mail/&U,BTFw-/&ZeVnLIqe-`。
        let encoded = encode("~peter/mail/台北/日本語");
        assert_eq!(encoded, b"~peter/mail/&U,BTFw-/&ZeVnLIqe-".to_vec());
        assert_eq!(decode(&encoded).as_deref(), Some("~peter/mail/台北/日本語"));
    }

    #[test]
    fn consecutive_non_ascii_chars_share_one_shift() {
        let encoded = encode("测试");
        assert!(encoded.starts_with(b"&"), "编码 = {:?}", encoded);
        assert!(encoded.ends_with(b"-"));
        assert_eq!(decode(&encoded).as_deref(), Some("测试"));
    }

    #[test]
    fn surrogate_pair_roundtrip() {
        let name = "📬 mailbox";
        let encoded = encode(name);
        assert_eq!(decode(&encoded).as_deref(), Some(name));
    }

    #[test]
    fn invalid_input_is_rejected() {
        assert!(decode(b"&AOk").is_none(), "缺少结尾 -");
        assert!(decode(b"&!!!!-").is_none(), "非法 base64 字符");
        assert!(decode(b"&\x80-").is_none(), "裸 8-bit 字节");
    }
}
