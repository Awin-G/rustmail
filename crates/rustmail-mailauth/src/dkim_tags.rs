//! DKIM `tag-list` 解析（RFC 6376 §3.2/§3.5）。
//!
//! 从 `dkim.rs` 拆出以控制单文件长度。签名头与公钥 TXT 记录共用同一套 tag 词法：
//! `tag-name = "=" tag-value *(";" tag-name "=" tag-value)`；签名头里的 `b=`/`bh=`/`h=`
//! 值要删除全部 FWS（§3.5），公钥记录的 `p=` 同理（§3.6.2.2）。

use crate::canonicalize::{BodyC14n, HeaderC14n};
use crate::dkim::{DkimFailure, MAX_SIGNED_HEADERS};

#[derive(Debug, Clone, Default)]
pub(crate) struct TagList {
    pairs: Vec<(String, String)>,
    pub(crate) order: Vec<String>,
}

impl TagList {
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(tag, _)| tag == name)
            .map(|(_, value)| value.as_str())
    }
}

/// 解析签名头字段的 tag-list（§3.2）。`strip_whitespace` 用于 `b=`/`bh=` 值内的 FWS。
pub(crate) fn parse_signature_tags(raw: &[u8]) -> Result<TagList, DkimFailure> {
    parse_tag_list(raw, true)
}

pub(crate) fn parse_tag_list(raw: &[u8], is_signature: bool) -> Result<TagList, DkimFailure> {
    let colon = raw
        .iter()
        .position(|byte| *byte == b':')
        .ok_or_else(|| DkimFailure::Malformed("missing colon".to_string()))?;
    let value_end = raw.len().saturating_sub(2).max(colon + 1).min(raw.len());
    parse_tag_values(&raw[(colon + 1).min(raw.len())..value_end], is_signature)
}

/// 解析裸 tag-list（TXT 公钥记录没有头字段冒号，直接传整段文本）。
pub(crate) fn parse_tag_values(value: &[u8], is_signature: bool) -> Result<TagList, DkimFailure> {
    // 展开续行（删除 CRLF，保留 WSP），再按 ';' 切分。
    let mut unfolded = Vec::with_capacity(value.len());
    let mut index = 0usize;
    while index < value.len() {
        if value[index] == b'\r' && value.get(index + 1) == Some(&b'\n') {
            index += 2;
            continue;
        }
        unfolded.push(value[index]);
        index += 1;
    }
    let text = String::from_utf8(unfolded)
        .map_err(|_| DkimFailure::Malformed("tag list is not UTF-8/ASCII".to_string()))?;
    let mut list = TagList::default();
    for segment in text.split(';') {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        let Some((name, value)) = segment.split_once('=') else {
            return Err(DkimFailure::Malformed(format!(
                "tag segment without '=': {segment}"
            )));
        };
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(DkimFailure::Malformed(format!("invalid tag name {name:?}")));
        }
        let value = if is_signature && (name == "b" || name == "bh" || name == "h") {
            value.chars().filter(|ch| !ch.is_whitespace()).collect()
        } else {
            value.trim().to_string()
        };
        if list.pairs.iter().any(|(existing, _)| *existing == name) {
            return Err(DkimFailure::Malformed(format!("duplicate tag {name}")));
        }
        list.order.push(name.clone());
        list.pairs.push((name, value));
    }
    Ok(list)
}

pub(crate) fn parse_signed_headers(value: &str) -> Result<Vec<String>, DkimFailure> {
    let names: Vec<String> = value
        .split(':')
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    if names.is_empty() {
        return Err(DkimFailure::Malformed("empty h= list".to_string()));
    }
    if names.len() > MAX_SIGNED_HEADERS {
        return Err(DkimFailure::Malformed(format!(
            "h= has more than {MAX_SIGNED_HEADERS} entries"
        )));
    }
    Ok(names)
}

pub(crate) fn parse_canonicalization(
    value: Option<&str>,
) -> Result<(HeaderC14n, BodyC14n), DkimFailure> {
    let Some(value) = value else {
        return Ok((HeaderC14n::Simple, BodyC14n::Simple));
    };
    let mut parts = value.split('/');
    let header = match parts.next().unwrap_or_default().trim() {
        "simple" => HeaderC14n::Simple,
        "relaxed" => HeaderC14n::Relaxed,
        other => {
            return Err(DkimFailure::InvalidCanonicalization(other.to_string()));
        }
    };
    let body = match parts.next() {
        None => BodyC14n::Simple,
        Some("simple") => BodyC14n::Simple,
        Some("relaxed") => BodyC14n::Relaxed,
        Some(other) => {
            return Err(DkimFailure::InvalidCanonicalization(other.to_string()));
        }
    };
    if parts.next().is_some() {
        return Err(DkimFailure::InvalidCanonicalization(value.to_string()));
    }
    Ok((header, body))
}
