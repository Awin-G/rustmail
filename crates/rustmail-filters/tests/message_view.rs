//! 头部解析 / 附件名提取 / 正文来源测试。

mod common;

use rustmail_filters::message::{
    BodySource, Header, MAX_ATTACHMENT_NAME_BYTES, MAX_ATTACHMENT_NAMES, MAX_HEADER_BYTES,
    attachment_names_from_headers, parse_header_block,
};

#[test]
fn parse_header_block_basic() {
    let block = b"From: sender@example.org\r\nSubject: Hi\r\n\r\nbody here";
    let parsed = parse_header_block(block);
    assert_eq!(parsed.headers.len(), 2);
    assert_eq!(parsed.headers[0].name, "From");
    assert_eq!(parsed.headers[0].value, "sender@example.org");
    assert_eq!(parsed.headers[1].value, "Hi");
    assert_eq!(parsed.consumed, block.len() - "body here".len());
    assert!(!parsed.truncated);
}

#[test]
fn parse_header_block_unfolds_continuation_lines() {
    let block = b"Subject: part one\r\n part two\r\n\tpart three\r\n\r\nx";
    let parsed = parse_header_block(block);
    assert_eq!(parsed.headers.len(), 1);
    assert_eq!(parsed.headers[0].value, "part one part two part three");
}

#[test]
fn parse_header_block_skips_malformed_lines() {
    let block = b"no-colon-line\r\nGood: yes\r\n: empty-name\r\nBad: ok\r\n\r\n";
    let parsed = parse_header_block(block);
    let names: Vec<&str> = parsed.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, vec!["Good", "Bad"]);
}

#[test]
fn parse_header_block_without_blank_line_still_returns_headers() {
    let block = b"X-A: 1\r\nX-B: 2";
    let parsed = parse_header_block(block);
    assert_eq!(parsed.headers.len(), 2);
    assert_eq!(parsed.consumed, block.len());
}

#[test]
fn parse_header_block_is_bounded() {
    let mut block = Vec::new();
    for index in 0..2000 {
        block.extend_from_slice(format!("X-Filler-{index}: {}\r\n", "v".repeat(64)).as_bytes());
    }
    block.extend_from_slice(b"\r\nbody");
    assert!(block.len() > MAX_HEADER_BYTES);
    let parsed = parse_header_block(&block);
    assert!(parsed.truncated);
    assert!(parsed.consumed <= MAX_HEADER_BYTES);
    assert!(!parsed.headers.is_empty());
}

#[test]
fn attachment_names_from_disposition_and_content_type() {
    let headers = vec![
        Header::new("Content-Type", "application/pdf; name=report.pdf"),
        Header::new(
            "Content-Disposition",
            "attachment; filename=\"annual report 2026.pdf\"",
        ),
        Header::new("Subject", "ignored"),
    ];
    let names = attachment_names_from_headers(&headers);
    assert_eq!(names, vec!["report.pdf", "annual report 2026.pdf"]);
}

#[test]
fn attachment_names_deduplicate_and_bound_length() {
    let long = format!("{}x.pdf", "a".repeat(MAX_ATTACHMENT_NAME_BYTES));
    let headers = vec![
        Header::new("Content-Disposition", "attachment; filename=dup.pdf"),
        Header::new("Content-Disposition", "attachment; filename=\"dup.pdf\""),
        Header::new("Content-Disposition", "attachment; filename=\"dup.pdf\""),
        Header::new(
            "Content-Disposition",
            format!("attachment; filename={long}"),
        ),
        Header::new("Content-Disposition", "attachment; filename=\"bad\nname\""),
    ];
    let names = attachment_names_from_headers(&headers);
    assert_eq!(names, vec!["dup.pdf"]);
    assert!(names.len() <= MAX_ATTACHMENT_NAMES);
}

#[test]
fn header_is_case_insensitive() {
    let header = Header::new("X-Spam-Score", "5");
    assert!(header.is("x-spam-score"));
    assert!(header.is("X-SPAM-SCORE"));
    assert!(!header.is("Spam-Score"));
}

#[test]
fn body_source_take_reader_variants() {
    use std::io::Read;

    let mut absent = BodySource::absent();
    assert!(absent.is_absent());
    assert!(absent.take_reader().is_none());

    let mut bytes = BodySource::bytes(b"hello".to_vec());
    let mut reader = bytes.take_reader().expect("Bytes 应可读");
    let mut out = String::new();
    reader.read_to_string(&mut out).unwrap();
    assert_eq!(out, "hello");
    assert!(bytes.is_absent(), "取走后应变为 Absent");

    let mut from_reader = BodySource::reader(std::io::Cursor::new(b"stream".to_vec()));
    assert!(from_reader.take_reader().is_some());
}

#[test]
fn body_source_missing_path_is_treated_as_absent() {
    let mut source = BodySource::path("/nonexistent/rustmail/filters/body.eml");
    assert!(source.take_reader().is_none());
    assert!(source.is_absent());
}
