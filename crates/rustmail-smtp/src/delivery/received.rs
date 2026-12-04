//! `Received:` 头与 RFC 5322 日期。
//!
//! 依据：
//! - `RFC 5321 §4.4`：接收方**前插** `Received:`，含 `FROM`/`BY`/`WITH`/`ID`/`FOR`/日期；
//! - `RFC 3848 §1`：`WITH` 子句按（SMTPUTF8, TLS, AUTH）三维查表（本模块只负责渲染，
//!   组合判定在 [`super::with_clause`]）；
//! - `RFC 5322 §3.3`：日期用带显式偏移的固定格式，不用时区名；
//! - `smtp-extensions.md §4.1`：`FROM` 同时含 EHLO 名与 TCP 对端地址字面量。
//!
//! 所有字段在拼进头部前都经过 [`sanitize`]：外部输入（EHLO 名、地址）不可信，
//! 绝不允许通过 `\r`/`\n` 注入额外头部（`AGENTS.md` §3）。

use std::net::SocketAddr;

use time::OffsetDateTime;

/// 一条接收记录：结构字段与 `Received:` 子句一一对应，同时供审计日志复用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedInfo {
    /// `FROM`：对端 EHLO 名（无则 `unknown`）。
    pub from: String,
    /// TCP 对端（`FROM` 子句里的地址字面量）。
    pub peer: Option<SocketAddr>,
    /// `BY`：本机 canonical 主机名。
    pub by: String,
    /// `WITH`：RFC 3848 传输类型（`ESMTP`/`ESMTPSA`/`UTF8SMTP...`）。
    pub with: &'static str,
    /// 协议标识，仅用于审计（本实现恒 `ESMTP`；`with` 才承载 TLS/AUTH/SMTPUTF8 信息）。
    pub proto: &'static str,
    /// `ID`：本机分配的队列/消息标识。
    pub id: String,
    /// `FOR`：仅在事务只有一个收件人时出现（RFC 5321 §4.4）。
    pub to: Option<String>,
    pub date: OffsetDateTime,
}

/// 渲染为一行 `Received: ...\r\n`（含 CRLF）。
pub fn format_line(info: &ReceivedInfo) -> String {
    let from = sanitize(&info.from);
    let peer = match info.peer {
        Some(addr) => format!(" ({})", sanitize(&address_literal(addr.ip()))),
        None => String::new(),
    };
    let by = sanitize(&info.by);
    let id = sanitize(&info.id);
    let for_clause = match &info.to {
        Some(recipient) => format!(" for <{}>", sanitize(recipient)),
        None => String::new(),
    };
    format!(
        "Received: from {from}{peer} by {by} (rustmail) with {} id {id}{for_clause}; {}\r\n",
        info.with,
        rfc5322_date(info.date),
    )
}

/// RFC 5321 §4.1.3 的地址字面量形式（IPv6 必须带 `IPv6:` 前缀）。
fn address_literal(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => format!("[{v4}]"),
        std::net::IpAddr::V6(v6) => format!("[IPv6:{v6}]"),
    }
}

/// RFC 5322 §3.3 固定格式日期：`Wed, 02 Dec 2026 01:20:00 +0000`。
pub fn rfc5322_date(time: OffsetDateTime) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let weekday = WEEKDAYS[usize::from(time.weekday().number_days_from_sunday())];
    let month = MONTHS[usize::from(u8::from(time.month())) - 1];
    let offset = time.offset().whole_seconds();
    let sign = if offset < 0 { '-' } else { '+' };
    let offset = offset.abs();
    format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        time.day(),
        time.year(),
        time.hour(),
        time.minute(),
        time.second(),
        offset / 3600,
        (offset % 3600) / 60,
    )
}

/// 去控制字符（含 CR/LF）并截断到 255 字节，防止头部注入与超长行。
pub(crate) fn sanitize(value: &str) -> String {
    let mut out = String::with_capacity(value.len().min(255));
    for ch in value.chars() {
        if out.len() >= 255 {
            break;
        }
        let replaced = if ch.is_control() { ' ' } else { ch };
        out.push(replaced);
    }
    out
}

/// 当前 UTC 时间。
pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Unix 秒（存储层 INTERNALDATE 一律 UTC 秒）。
pub fn now_unix() -> i64 {
    now_utc().unix_timestamp()
}

/// 队列/消息标识：`YYYYMMDDTHHMMSSZ-<pid>-<seq>`（按 UTC 排序，进程内唯一）。
pub fn message_id(now: OffsetDateTime, pid: u32, seq: u64) -> String {
    let month = u8::from(now.month());
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z-{pid:06}-{seq:06}",
        now.year(),
        month,
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    #[test]
    fn date_uses_rfc5322_fixed_format_with_numeric_offset() {
        // 2026-12-02T00:30:00Z
        assert_eq!(
            rfc5322_date(at(1_796_171_400)),
            "Wed, 02 Dec 2026 00:30:00 +0000"
        );
    }

    #[test]
    fn date_honours_non_utc_offset() {
        let utc = at(1_796_171_400).to_offset(time::UtcOffset::from_hms(8, 0, 0).unwrap());
        assert_eq!(rfc5322_date(utc), "Wed, 02 Dec 2026 08:30:00 +0800");
    }

    #[test]
    fn received_line_has_all_required_clauses() {
        let info = ReceivedInfo {
            from: "client.example".into(),
            peer: Some("192.0.2.10:2525".parse().unwrap()),
            by: "mail.example.com".into(),
            with: "ESMTPSA",
            proto: "ESMTP",
            id: "20261202T003000Z-0001-000001".into(),
            to: Some("alice@example.com".into()),
            date: at(1_796_171_400),
        };
        let line = format_line(&info);
        assert!(line.starts_with("Received: from client.example ([192.0.2.10]) by mail.example.com (rustmail) with ESMTPSA id "));
        assert!(line.contains("for <alice@example.com>;"));
        assert!(line.ends_with("Wed, 02 Dec 2026 00:30:00 +0000\r\n"));
    }

    #[test]
    fn ipv6_peer_uses_address_literal_form() {
        let info = ReceivedInfo {
            from: "c".into(),
            peer: Some("[2001:db8::1]:25".parse().unwrap()),
            by: "mail.example".into(),
            with: "ESMTP",
            proto: "ESMTP",
            id: "id".into(),
            to: None,
            date: at(0),
        };
        assert!(format_line(&info).contains("([IPv6:2001:db8::1])"));
    }

    #[test]
    fn header_injection_attempts_are_neutralised() {
        let info = ReceivedInfo {
            from: "evil\r\nX-Injected: yes".into(),
            peer: None,
            by: "mail.example".into(),
            with: "ESMTP",
            proto: "ESMTP",
            id: "id\r\nInjected: x".into(),
            to: Some("a@b\r\nInjected: y".into()),
            date: at(0),
        };
        let line = format_line(&info);
        assert_eq!(
            line.matches("\r\n").count(),
            1,
            "只能有行尾一个 CRLF: {line:?}"
        );
        let header_lines: Vec<&str> = line.trim_end_matches("\r\n").split("\r\n").collect();
        assert_eq!(header_lines.len(), 1, "注入的 CRLF 必须被折叠: {line:?}");
        assert!(header_lines[0].starts_with("Received: "));
    }

    #[test]
    fn message_id_is_sortable_and_unique_per_sequence() {
        let now = at(1_796_171_400);
        let a = message_id(now, 1234, 1);
        let b = message_id(now, 1234, 2);
        assert!(a < b);
        assert_eq!(a, "20261202T003000Z-001234-000001");
        assert!(a.is_ascii());
        assert!(!a.contains(['\r', '\n', ' ', '@']));
    }
}
