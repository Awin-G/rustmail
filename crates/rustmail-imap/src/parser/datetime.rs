//! `date` / `date-time` 语法解析（RFC 3501 §9）。
//!
//! 与 [`crate::ast::date`] 的分工：那里是类型与范围校验，这里负责把协议文本
//! 切成字段（`1-Feb-1994`、`01-Feb-1994 12:34:56 -0800`）并映射成类型化错误。

use crate::ast::{DateTime, ImapDate, month_from_name};
use crate::error::ParseError;

/// `date-text = date-day "-" date-month "-" date-year`
/// （`date-day = 1*2DIGIT`，`date-year = 4DIGIT`，月份大小写不敏感）。
pub(crate) fn parse_date_text(bytes: &[u8]) -> Result<ImapDate, ParseError> {
    let mut parts = bytes.split(|byte| *byte == b'-');
    let day = parts.next().ok_or(ParseError::InvalidDate)?;
    let month = parts.next().ok_or(ParseError::InvalidDate)?;
    let year = parts.next().ok_or(ParseError::InvalidDate)?;
    if parts.next().is_some() {
        return Err(ParseError::InvalidDate);
    }
    let day = parse_digit_group(day, 1, 2)?;
    let month = month_from_name(month).ok_or(ParseError::InvalidDate)?;
    let year = parse_digit_group(year, 4, 4)?;
    u8::try_from(day)
        .ok()
        .and_then(|day| ImapDate::new(day, month, u16::try_from(year).ok()?))
        .ok_or(ParseError::InvalidDate)
}

/// `date-time = DQUOTE date-day-fixed "-" date-month "-" date-year SP time SP zone DQUOTE`
/// （`APPEND` 的 `INTERNALDATE`，RFC 3501 §9）。
pub(crate) fn parse_datetime(bytes: &[u8]) -> Result<DateTime, ParseError> {
    // 日期是 7-bit 文本；非 UTF-8 直接判非法（不 panic）。
    let text = std::str::from_utf8(bytes).map_err(|_| ParseError::InvalidDateTime)?;
    let mut parts = text.split_ascii_whitespace();
    let date = parts.next().ok_or(ParseError::InvalidDateTime)?;
    let time = parts.next().ok_or(ParseError::InvalidDateTime)?;
    let zone = parts.next().ok_or(ParseError::InvalidDateTime)?;
    if parts.next().is_some() {
        return Err(ParseError::InvalidDateTime);
    }
    let date = parse_date_text(date.as_bytes()).map_err(|_| ParseError::InvalidDateTime)?;

    let mut time_parts = time.split(':');
    let hour = parse_digit_group(
        time_parts
            .next()
            .ok_or(ParseError::InvalidDateTime)?
            .as_bytes(),
        2,
        2,
    )?;
    let minute = parse_digit_group(
        time_parts
            .next()
            .ok_or(ParseError::InvalidDateTime)?
            .as_bytes(),
        2,
        2,
    )?;
    let second = parse_digit_group(
        time_parts
            .next()
            .ok_or(ParseError::InvalidDateTime)?
            .as_bytes(),
        2,
        2,
    )?;
    if time_parts.next().is_some() {
        return Err(ParseError::InvalidDateTime);
    }

    let (sign, zone_digits) = match zone.as_bytes().split_first() {
        Some((b'+', rest)) => (1i32, rest),
        Some((b'-', rest)) => (-1i32, rest),
        _ => return Err(ParseError::InvalidDateTime),
    };
    let zone_value = parse_digit_group(zone_digits, 4, 4)?;
    let zone_hours = zone_value / 100;
    let zone_minutes = zone_value % 100;
    if zone_minutes > 59 {
        return Err(ParseError::InvalidDateTime);
    }
    let offset = sign * (zone_hours as i32 * 60 + zone_minutes as i32);

    let hour = u8::try_from(hour).map_err(|_| ParseError::InvalidDateTime)?;
    let minute = u8::try_from(minute).map_err(|_| ParseError::InvalidDateTime)?;
    let second = u8::try_from(second).map_err(|_| ParseError::InvalidDateTime)?;
    let offset = i16::try_from(offset).map_err(|_| ParseError::InvalidDateTime)?;
    DateTime::new(date, hour, minute, second, offset).ok_or(ParseError::InvalidDateTime)
}

fn parse_digit_group(bytes: &[u8], min: usize, max: usize) -> Result<u32, ParseError> {
    if bytes.len() < min || bytes.len() > max || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(ParseError::InvalidDate);
    }
    let mut value: u32 = 0;
    for byte in bytes {
        value = value * 10 + u32::from(byte - b'0');
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_date_text_with_optional_leading_zero() {
        assert_eq!(
            parse_date_text(b"1-Feb-1994"),
            ImapDate::new(1, 2, 1994).ok_or(ParseError::InvalidDate)
        );
        assert_eq!(
            parse_date_text(b"01-fEb-1994"),
            ImapDate::new(1, 2, 1994).ok_or(ParseError::InvalidDate)
        );
        assert_eq!(
            parse_date_text(b"32-Feb-1994"),
            Err(ParseError::InvalidDate)
        );
        assert_eq!(parse_date_text(b"1-Foo-1994"), Err(ParseError::InvalidDate));
        assert_eq!(parse_date_text(b"1-Feb-94"), Err(ParseError::InvalidDate));
    }

    #[test]
    fn parses_internaldate() {
        let parsed = parse_datetime(b"01-Feb-1994 12:34:56 -0800").expect("合法 date-time");
        assert_eq!(parsed.date().day(), 1);
        assert_eq!(parsed.hour(), 12);
        assert_eq!(parsed.minute(), 34);
        assert_eq!(parsed.second(), 56);
        assert_eq!(parsed.zone_minutes(), -480);

        assert_eq!(
            parse_datetime(b"01-Feb-1994 25:00:00 +0000"),
            Err(ParseError::InvalidDateTime)
        );
        assert_eq!(
            parse_datetime(b"01-Feb-1994 12:00:00 0000"),
            Err(ParseError::InvalidDateTime)
        );
    }
}
