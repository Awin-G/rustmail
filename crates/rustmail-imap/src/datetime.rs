//! 时间换算：`INTERNALDATE` 回显、`SEARCH` 日期键与 `APPEND` date-time。
//!
//! 存储层的 `internaldate` 是 Unix 秒（UTC，`rustmail-store` §3），协议层的日期键
//! 比较**忽略时间与时区**（`RFC 3501 §6.4.4`），因此这里只提供两个方向的换算：
//!
//! - `civil → unix`：给 `APPEND` 的 `date-time` 与 `SEARCH` 的 `date` 边界用；
//! - `unix → civil`：给 `INTERNALDATE` 回显与日期比较用。
//!
//! 算法是 Howard Hinnant 的 `days_from_civil` / `civil_from_days`（无分支、无查表），
//! 避免为一个格式化引入 `chrono`/`time` 依赖。

/// 一天的秒数。
pub const SECONDS_PER_DAY: i64 = 86_400;

/// 3 字母月份名（英文，`INTERNALDATE` 与 `Date:` 头共用）。
pub const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// 公历日期 → 距 1970-01-01 的天数（可为负）。
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let month = month.clamp(1, 12) as i64;
    let day = day.clamp(1, 31) as i64;
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// 距 1970-01-01 的天数 → 公历 `(year, month, day)`。
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

/// 由「本地时刻 + 时区偏移」得到 Unix 秒；`zone_minutes` 东正西负。
pub fn unix_from_parts(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    zone_minutes: i16,
) -> i64 {
    let days = days_from_civil(year, month, day);
    days * SECONDS_PER_DAY + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
        - i64::from(zone_minutes) * 60
}

/// Unix 秒 → UTC `(year, month, day, hour, minute, second)`。
pub fn utc_parts(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(SECONDS_PER_DAY);
    let seconds = unix.rem_euclid(SECONDS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let hour = (seconds / 3_600) as u32;
    let minute = ((seconds % 3_600) / 60) as u32;
    let second = (seconds % 60) as u32;
    (year, month, day, hour, minute, second)
}

/// Unix 秒所在 UTC 日的起点（`SEARCH ON`/`SINCE`/`BEFORE` 的边界）。
pub fn utc_day_start(unix: i64) -> i64 {
    unix.div_euclid(SECONDS_PER_DAY) * SECONDS_PER_DAY
}

/// Unix 秒所在 UTC 日（自 epoch 起的天数）。
pub fn utc_day(unix: i64) -> i64 {
    unix.div_euclid(SECONDS_PER_DAY)
}

/// 当前 Unix 秒。
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

/// 月份名（大小写不敏感）→ 1..=12。
pub fn month_from_name(name: &[u8]) -> Option<u32> {
    MONTH_NAMES
        .iter()
        .position(|candidate| name.eq_ignore_ascii_case(candidate.as_bytes()))
        .map(|index| index as u32 + 1)
}

/// 按 `INTERNALDATE` 格式回显：`02-Dec-2026 01:23:45 +0000`。
pub fn format_internal_date(unix: i64) -> String {
    let (year, month, day, hour, minute, second) = utc_parts(unix);
    format!(
        "{day:02}-{name}-{year:04} {hour:02}:{minute:02}:{second:02} +0000",
        name = MONTH_NAMES[(month.clamp(1, 12) - 1) as usize],
    )
}

/// `date` 文本（`1-Feb-1994`）→ 该日 UTC 起点（`SEARCH` 日期键比较用）。
pub fn utc_midnight_from_civil(year: i64, month: u32, day: u32) -> i64 {
    days_from_civil(year, month, day) * SECONDS_PER_DAY
}

/// 解析 RFC 5322 `Date:` 头（`SENTON`/`SENTSINCE`/`SENTBEFORE` 用）。
///
/// 只做宽松解析：支持 `[Day,] D Mon YYYY HH:MM[:SS] ±HHMM` 与常见时区缩写，
/// 解析失败返回 `None`（这类邮件按"没有 `Date:` 头"处理，不参与 SENT* 命中）。
pub fn parse_rfc5322_date(value: &str) -> Option<i64> {
    let mut tokens = value.split_ascii_whitespace();
    let mut day: Option<u32> = None;
    let mut month: Option<u32> = None;
    let mut year: Option<i64> = None;
    let mut time: Option<(u32, u32, u32)> = None;
    let mut zone: i16 = 0;

    for token in tokens.by_ref() {
        let token = token.trim_matches(',');
        if token.is_empty() {
            continue;
        }
        if let Some(month_number) = month_from_name(token.as_bytes()) {
            month = Some(month_number);
            continue;
        }
        if day.is_none() && token.len() <= 2 && token.bytes().all(|byte| byte.is_ascii_digit()) {
            day = token.parse().ok();
            continue;
        }
        if let Some((hour, minute, second)) = parse_time_token(token) {
            time = Some((hour, minute, second));
            continue;
        }
        if year.is_none() && token.len() <= 4 && token.bytes().all(|b| b.is_ascii_digit()) {
            let parsed: i64 = token.parse().ok()?;
            // RFC 5322 §4.3 的 obs-year：两位年份 00..49 → 2000..2049，50..99 → 1950..1999。
            year = Some(if token.len() <= 2 {
                if parsed < 50 {
                    2000 + parsed
                } else {
                    1900 + parsed
                }
            } else {
                parsed
            });
            continue;
        }
        if let Some(offset) = parse_zone_token(token) {
            zone = offset;
        }
    }
    let (hour, minute, second) = time?;
    Some(unix_from_parts(
        year?, month?, day?, hour, minute, second, zone,
    ))
}

fn parse_time_token(token: &str) -> Option<(u32, u32, u32)> {
    let mut parts = token.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = match parts.next() {
        Some(second) => second.parse().ok()?,
        None => 0,
    };
    if hour > 23 || minute > 59 || second > 60 || parts.next().is_some() {
        return None;
    }
    Some((hour, minute, second.min(59)))
}

fn parse_zone_token(token: &str) -> Option<i16> {
    let bytes = token.as_bytes();
    if bytes.len() == 5 && matches!(bytes[0], b'+' | b'-') {
        let digits: String = token[1..]
            .chars()
            .filter(|ch| ch.is_ascii_digit())
            .collect();
        if digits.len() != 4 {
            return None;
        }
        let hours: i16 = digits[..2].parse().ok()?;
        let minutes: i16 = digits[2..].parse().ok()?;
        let total = hours * 60 + minutes;
        return Some(if bytes[0] == b'-' { -total } else { total });
    }
    let offset = match token.to_ascii_uppercase().as_str() {
        "UT" | "UTC" | "GMT" | "Z" => 0,
        "EST" => -5 * 60,
        "EDT" => -4 * 60,
        "CST" => -6 * 60,
        "CDT" => -5 * 60,
        "MST" => -7 * 60,
        "MDT" => -6 * 60,
        "PST" => -8 * 60,
        "PDT" => -7 * 60,
        "CET" => 60,
        "CEST" => 2 * 60,
        "JST" => 9 * 60,
        _ => return None,
    };
    Some(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_roundtrip_across_epoch_and_leap_years() {
        for days in [-10_000i64, -1, 0, 1, 11_016, 20_000, 60_000] {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(10_957), (2000, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn unix_parts_roundtrip() {
        for unix in [0i64, 1, 1_000_000_000, 1_798_000_000, -86_400] {
            let (year, month, day, hour, minute, second) = utc_parts(unix);
            assert_eq!(
                unix_from_parts(year, month, day, hour, minute, second, 0),
                unix
            );
        }
    }

    #[test]
    fn zone_offset_is_subtracted() {
        // 1994-02-01 12:34:56 +0800 == 04:34:56 UTC。
        let unix = unix_from_parts(1994, 2, 1, 12, 34, 56, 480);
        assert_eq!(utc_parts(unix), (1994, 2, 1, 4, 34, 56));
    }

    #[test]
    fn internal_date_format_matches_rfc_shape() {
        let unix = unix_from_parts(1994, 2, 1, 12, 34, 56, 0);
        assert_eq!(format_internal_date(unix), "01-Feb-1994 12:34:56 +0000");
    }

    #[test]
    fn rfc5322_date_parsing_handles_common_forms() {
        assert_eq!(
            parse_rfc5322_date("Tue, 1 Feb 1994 12:34:56 +0800"),
            Some(unix_from_parts(1994, 2, 1, 12, 34, 56, 480))
        );
        assert_eq!(
            parse_rfc5322_date("1 Feb 1994 12:34:56 GMT"),
            Some(unix_from_parts(1994, 2, 1, 12, 34, 56, 0))
        );
        assert_eq!(
            parse_rfc5322_date("1 Feb 94 12:34:56 -0500"),
            Some(unix_from_parts(1994, 2, 1, 12, 34, 56, -300))
        );
        assert!(parse_rfc5322_date("not a date").is_none());
    }

    #[test]
    fn day_start_is_floor_not_truncation() {
        assert_eq!(utc_day_start(-1), -86_400);
        assert_eq!(utc_day_start(86_399), 0);
        assert_eq!(utc_day(86_400), 1);
    }
}
