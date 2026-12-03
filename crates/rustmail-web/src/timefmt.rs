//! RFC 3339 时间工具（UTC）。
//!
//! 管理 API 的时间统一用 RFC 3339（`2026-12-02T01:23:45Z`），内部用 Unix 秒。
//! 为了不把 `chrono`/`time` 拉进依赖树（体积与供应链考虑，见
//! `docs/architecture/security.md` §6），这里用 Howard Hinnant 的
//! days→civil 算法实现格式化与解析，年份范围 0000..=9999。

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Unix 秒时间戳（UTC）。序列化为 RFC 3339 字符串。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ts(pub i64);

impl Ts {
    pub fn now() -> Self {
        Self(now_unix())
    }

    pub fn as_secs(self) -> i64 {
        self.0
    }

    /// RFC 3339 文本（秒级精度，`Z` 结尾）。
    pub fn to_rfc3339(self) -> String {
        format_rfc3339(self.0)
    }
}

impl fmt::Display for Ts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_rfc3339(self.0))
    }
}

impl Serialize for Ts {
    fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&format_rfc3339(self.0))
    }
}

impl<'de> Deserialize<'de> for Ts {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(de)?;
        parse_rfc3339(&raw)
            .map(Ts)
            .ok_or_else(|| serde::de::Error::custom(format!("不是合法的 RFC 3339 时间: {raw}")))
    }
}

/// 当前 Unix 时间（秒）。系统时钟早于 1970 时返回 0。
pub fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

/// Unix 秒 → `YYYY-MM-DDTHH:MM:SSZ`。
pub fn format_rfc3339(secs: i64) -> String {
    let secs = secs.clamp(0, 253_402_300_799); // 9999-12-31T23:59:59Z
    let days = secs.div_euclid(86_400);
    let ofs = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (ofs / 3600, (ofs % 3600) / 60, ofs % 60);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// 解析 RFC 3339：`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`。
///
/// 只接受 UTC 或带偏移的形式（偏移折算到 UTC），拒绝本地时间（无偏移）。
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let num = |s: &str| -> Option<i64> { s.parse::<i64>().ok() };
    let year = num(text.get(0..4)?)?;
    let month = num(text.get(5..7)?)?;
    let day = num(text.get(8..10)?)?;
    let hour = num(text.get(11..13)?)?;
    let minute = num(text.get(14..16)?)?;
    let second = num(text.get(17..19)?)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    // 小数秒（忽略精度，只接受数字）。
    let mut i = 19;
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return None;
        }
    }

    let offset_secs: i64 = match bytes.get(i) {
        Some(b'Z') | Some(b'z') => {
            if i + 1 != bytes.len() {
                return None;
            }
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let rest = text.get(i + 1..)?;
            if rest.len() != 5 || rest.as_bytes()[2] != b':' {
                return None;
            }
            let oh = num(rest.get(0..2)?)?;
            let om = num(rest.get(3..5)?)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let magnitude = oh * 3600 + om * 60;
            if *sign == b'+' { magnitude } else { -magnitude }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    Some(secs)
}

/// 公历日期 → 距 1970-01-01 的天数。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 }; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// 距 1970-01-01 的天数 → 公历日期。
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
        // 闰日与闰年边界。
        assert_eq!(format_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_rfc3339(253_402_300_799), "9999-12-31T23:59:59Z");
    }

    #[test]
    fn round_trips() {
        for secs in [
            0,
            1,
            1_767_225_600,
            1_709_164_800,
            2_000_000_000,
            253_402_300_799,
        ] {
            let text = format_rfc3339(secs);
            assert_eq!(parse_rfc3339(&text), Some(secs), "{text}");
        }
    }

    #[test]
    fn parses_offsets_and_fractions() {
        assert_eq!(
            parse_rfc3339("2026-12-02T09:23:45+08:00"),
            Some(1_796_174_625)
        );
        assert_eq!(
            parse_rfc3339("2026-12-02T01:23:45.123456Z"),
            Some(1_796_174_625)
        );
        assert_eq!(parse_rfc3339("2026-12-02T01:23:45z"), Some(1_796_174_625));
        assert_eq!(parse_rfc3339("2026-12-02T01:23:45"), None);
        assert_eq!(parse_rfc3339("2026-13-02T01:23:45Z"), None);
        assert_eq!(parse_rfc3339(""), None);
        assert_eq!(parse_rfc3339("昨天"), None);
    }

    #[test]
    fn ts_serializes_as_rfc3339() {
        let json = serde_json::to_string(&Ts(0)).unwrap();
        assert_eq!(json, "\"1970-01-01T00:00:00Z\"");
        let back: Ts = serde_json::from_str("\"2026-01-01T00:00:00Z\"").unwrap();
        assert_eq!(back, Ts(1_767_225_600));
        assert!(serde_json::from_str::<Ts>("\"nope\"").is_err());
    }
}
