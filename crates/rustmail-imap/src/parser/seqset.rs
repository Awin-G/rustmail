//! `sequence set` 解析（RFC 3501 §4.3、§9）。
//!
//! 语法：`seq-set = (seq-number / seq-range) *("," seq-number / seq-range)`，
//! `seq-number = nz-number / "*"`，`seq-range = seq-number ":" seq-number`。
//! 条目数上限 [`Limits::max_sequence_set_entries`](crate::limits::Limits::max_sequence_set_entries)。

use crate::ast::{SeqEndpoint, SeqEntry, SequenceSet};
use crate::error::ParseError;

use super::cursor::Cursor;

/// 解析一个 sequence set；调用方需保证游标位于数字或 `*` 处。
pub(crate) fn parse(cur: &mut Cursor<'_>) -> Result<SequenceSet, ParseError> {
    let limit = cur.limits().max_sequence_set_entries;
    let mut entries = Vec::new();
    loop {
        if entries.len() >= limit {
            return Err(ParseError::SequenceSetTooManyEntries { limit });
        }
        let from = parse_endpoint(cur)?;
        let to = if cur.eat(b':') {
            parse_endpoint(cur)?
        } else {
            from
        };
        entries.push(if from == to {
            SeqEntry::single(from)
        } else {
            SeqEntry::range(from, to)
        });
        if !cur.eat(b',') {
            break;
        }
    }
    Ok(SequenceSet::from_entries(entries))
}

fn parse_endpoint(cur: &mut Cursor<'_>) -> Result<SeqEndpoint, ParseError> {
    if cur.eat(b'*') {
        return Ok(SeqEndpoint::Star);
    }
    match cur.peek() {
        Some(byte) if byte.is_ascii_digit() => Ok(SeqEndpoint::Number(cur.parse_nz_number()?)),
        _ => Err(ParseError::InvalidSequenceSet),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn parse_input(input: &[u8]) -> Result<SequenceSet, ParseError> {
        let limits = Limits::default();
        let literals: [crate::parser::cursor::LiteralMeta; 0] = [];
        let mut cursor = Cursor::new(input, &literals, &limits, false);
        let set = parse(&mut cursor)?;
        cursor.finish()?;
        Ok(set)
    }

    #[test]
    fn parses_single_star_and_ranges() {
        let set = parse_input(b"1:*").expect("合法 sequence set");
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.entries()[0],
            SeqEntry::range(SeqEndpoint::Number(1), SeqEndpoint::Star)
        );

        let set = parse_input(b"1,3:5,7").expect("合法 sequence set");
        assert_eq!(set.len(), 3);
        assert_eq!(set.resolve(10), vec![(1, 1), (3, 5), (7, 7)]);
    }

    #[test]
    fn rejects_zero_negative_and_garbage() {
        assert_eq!(parse_input(b"0"), Err(ParseError::InvalidNumber));
        assert_eq!(parse_input(b"-1"), Err(ParseError::InvalidSequenceSet));
        assert_eq!(parse_input(b"1:"), Err(ParseError::InvalidSequenceSet));
        assert_eq!(parse_input(b":1"), Err(ParseError::InvalidSequenceSet));
        assert_eq!(parse_input(b"4294967296"), Err(ParseError::NumberOverflow));
    }

    #[test]
    fn entry_limit_is_enforced() {
        let mut input = Vec::new();
        for index in 0..1025 {
            if index > 0 {
                input.push(b',');
            }
            input.push(b'1');
        }
        assert_eq!(
            parse_input(&input),
            Err(ParseError::SequenceSetTooManyEntries { limit: 1024 })
        );
    }
}
