//! `date` / `date-time` 类型（RFC 3501 §9）。
//!
//! - `date`：`SEARCH` 日期键用的 `1-Feb-1994`（可加引号）；
//! - `date-time`：`APPEND` 的 `INTERNALDATE`，形如 `01-Feb-1994 12:34:56 -0800`。
//!
//! 解析只做**格式与范围校验**，不做时区换算；语义层统一按 UTC 日期比较
//! （`imap-core.md` §9.2：日期类键比较时忽略时间与时区）。

/// `date`：日 + 月 + 年（月为 1..=12）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImapDate {
    year: u16,
    month: u8,
    day: u8,
}

impl ImapDate {
    /// 构造并校验范围（日 1..=31、月 1..=12、年任意 4 位数）。
    pub fn new(day: u8, month: u8, year: u16) -> Option<Self> {
        if (1..=31).contains(&day) && (1..=12).contains(&month) && (1900..=9999).contains(&year) {
            Some(Self { year, month, day })
        } else {
            None
        }
    }

    pub const fn day(&self) -> u8 {
        self.day
    }

    pub const fn month(&self) -> u8 {
        self.month
    }

    pub const fn year(&self) -> u16 {
        self.year
    }

    /// 英文月份缩写（回显 `INTERNALDATE` 用）。
    pub fn month_name(&self) -> &'static str {
        month_name(self.month).unwrap_or("Jan")
    }
}

/// `date-time`：`INTERNALDATE`（RFC 3501 §9）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    date: ImapDate,
    hour: u8,
    minute: u8,
    second: u8,
    /// 时区偏移（分钟，东正西负；`+0800` = 480）。
    zone_minutes: i16,
}

impl DateTime {
    /// 构造并校验范围（时 0..=23、分/秒 0..=59、时区偏移绝对值 ≤ 23:59）。
    pub fn new(
        date: ImapDate,
        hour: u8,
        minute: u8,
        second: u8,
        zone_minutes: i16,
    ) -> Option<Self> {
        let zone_ok = (-12 * 60..=14 * 60).contains(&zone_minutes);
        if hour <= 23 && minute <= 59 && second <= 59 && zone_ok {
            Some(Self {
                date,
                hour,
                minute,
                second,
                zone_minutes,
            })
        } else {
            None
        }
    }

    pub const fn date(&self) -> ImapDate {
        self.date
    }

    pub const fn hour(&self) -> u8 {
        self.hour
    }

    pub const fn minute(&self) -> u8 {
        self.minute
    }

    pub const fn second(&self) -> u8 {
        self.second
    }

    pub const fn zone_minutes(&self) -> i16 {
        self.zone_minutes
    }
}

/// 3 字母月份名 → 月份编号（大小写不敏感）。
pub fn month_from_name(name: &[u8]) -> Option<u8> {
    const NAMES: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    NAMES
        .iter()
        .position(|candidate| name.eq_ignore_ascii_case(candidate.as_slice()))
        .map(|index| index as u8 + 1)
}

/// 月份编号 → 3 字母名。
pub fn month_name(month: u8) -> Option<&'static str> {
    const NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    NAMES.get(usize::from(month).checked_sub(1)?).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_names_roundtrip() {
        for month in 1..=12 {
            let name = month_name(month).expect("月份合法");
            assert_eq!(month_from_name(name.as_bytes()), Some(month));
        }
        assert_eq!(month_from_name(b"fEb"), Some(2));
        assert_eq!(month_from_name(b"Foo"), None);
    }

    #[test]
    fn date_range_validation() {
        assert!(ImapDate::new(1, 2, 1994).is_some());
        assert!(ImapDate::new(31, 12, 9999).is_some());
        assert!(ImapDate::new(0, 2, 1994).is_none());
        assert!(ImapDate::new(32, 2, 1994).is_none());
        assert!(ImapDate::new(1, 13, 1994).is_none());
    }

    #[test]
    fn date_time_range_validation() {
        let date = ImapDate::new(1, 2, 1994).expect("日期合法");
        assert!(DateTime::new(date, 23, 59, 59, 480).is_some());
        assert!(DateTime::new(date, 24, 0, 0, 480).is_none());
        assert!(DateTime::new(date, 0, 60, 0, 480).is_none());
        assert!(DateTime::new(date, 0, 0, 0, 60 * 24).is_none());
    }
}
