//! SMTP 命令解析（RFC 5321 §4.1）。
//!
//! 解析器零拷贝地按"命令词 + 参数切片"工作，产出 [`Command`]；所有错误都是
//! 有类型的 [`SmtpError`]，映射到应答码见 `docs/protocol/smtp-core.md` §4.2。
//! 解析器不持有状态，也不做业务判定（收件人存在性、认证等属于会话/业务层）。

pub mod params;
pub mod path;

pub use params::{
    AuthMechanism, BodyType, MailParams, Notify, Orcpt, RcptParams, RetType, decode_xtext,
    parse_mail_params, parse_rcpt_params,
};
pub use path::{MailPath, Mailbox, split_path_and_rest};

use crate::error::SmtpError;

/// 命令行最大长度（含 CRLF，RFC 5321 §4.5.3.1.4）。
pub const MAX_COMMAND_LINE: usize = 512;
/// DATA 区单行最大长度（含 CRLF，RFC 5321 §4.5.3.1.6）。
pub const MAX_DATA_LINE: usize = 1000;
/// BDAT 单块硬上限；超过无法安全同步，只能 `500` 后 close（smtp-core §10.4.2）。
pub const MAX_BDAT_CHUNK: u64 = 100 * 1024 * 1024;

/// 解析后的 SMTP 命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Ehlo(String),
    Helo(String),
    Mail {
        path: MailPath,
        params: MailParams,
    },
    Rcpt {
        path: MailPath,
        params: RcptParams,
    },
    Data,
    Bdat {
        size: u64,
        last: bool,
    },
    Rset,
    Noop,
    Quit,
    Vrfy(String),
    Help(Option<String>),
    Auth {
        mechanism: AuthMechanism,
        /// Base64 解码后的初始应答；`None` = 未携带初始应答。
        initial: Option<Vec<u8>>,
    },
    StartTls,
}

/// 解析一行命令（不含 CRLF 的载荷）。
pub fn parse_command(payload: &[u8]) -> Result<Command, SmtpError> {
    // RFC 5321 §4.5.3.1.4：含 CRLF 最多 512 octets。
    if payload.len() + 2 > MAX_COMMAND_LINE {
        return Err(SmtpError::LineTooLong);
    }
    if payload.is_empty() {
        return Err(SmtpError::EmptyCommand);
    }
    // 命令与参数不得含控制字符（NUL、裸 CR/LF、HT、DEL）。
    if payload.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(SmtpError::InvalidCharacter);
    }
    let text = std::str::from_utf8(payload).map_err(|_| SmtpError::InvalidCharacter)?;
    let (verb, rest) = match text.split_once(' ') {
        Some((verb, rest)) => (verb, rest),
        None => (text, ""),
    };
    if verb.is_empty() {
        return Err(SmtpError::EmptyCommand);
    }
    let verb = verb.to_ascii_uppercase();
    match verb.as_str() {
        "EHLO" => Ok(Command::Ehlo(parse_helo_domain(rest)?)),
        "HELO" => Ok(Command::Helo(parse_helo_domain(rest)?)),
        "MAIL" => parse_mail(rest),
        "RCPT" => parse_rcpt(rest),
        "DATA" => {
            require_no_args(rest, "DATA")?;
            Ok(Command::Data)
        }
        "BDAT" => parse_bdat(rest),
        "RSET" => {
            require_no_args(rest, "RSET")?;
            Ok(Command::Rset)
        }
        "NOOP" => Ok(Command::Noop), // RFC 5321 §4.1.1.9：参数忽略
        "QUIT" => {
            require_no_args(rest, "QUIT")?;
            Ok(Command::Quit)
        }
        "VRFY" => {
            let arg = rest.trim();
            if arg.is_empty() {
                return Err(SmtpError::MissingArgument);
            }
            Ok(Command::Vrfy(arg.to_string()))
        }
        "HELP" => {
            let arg = rest.trim();
            Ok(Command::Help(if arg.is_empty() {
                None
            } else {
                Some(arg.to_string())
            }))
        }
        "AUTH" => parse_auth(rest),
        "STARTTLS" => {
            require_no_args(rest, "STARTTLS")?;
            Ok(Command::StartTls)
        }
        "EXPN" => Err(SmtpError::UnsupportedCommand("EXPN")),
        "SEND" | "SOML" | "SAML" | "TURN" => Err(SmtpError::UnsupportedCommand(
            // 已识别但本实现不提供（RFC 5321 §4.1.1.7 允许 502）。
            "SEND/SOML/SAML/TURN",
        )),
        _ => Err(SmtpError::UnknownCommand),
    }
}

fn parse_helo_domain(rest: &str) -> Result<String, SmtpError> {
    let arg = rest.trim();
    if arg.is_empty() {
        return Err(SmtpError::MissingArgument);
    }
    if arg.split_whitespace().count() != 1 {
        return Err(SmtpError::InvalidParameter(
            "HELO/EHLO 参数必须是单个主机名",
        ));
    }
    path::validate_helo_domain(arg)?;
    Ok(arg.to_string())
}

fn parse_mail(rest: &str) -> Result<Command, SmtpError> {
    let after = strip_prefix_ascii_case(rest, "FROM:")
        .ok_or(SmtpError::InvalidParameter("MAIL 需要 FROM:"))?;
    let (path, tail) = split_path_and_rest(after, true)?;
    let tail = validate_path_tail(tail, "MAIL FROM")?;
    let params = parse_mail_params(tail.trim_start_matches(' '))?;
    Ok(Command::Mail { path, params })
}

fn parse_rcpt(rest: &str) -> Result<Command, SmtpError> {
    let after =
        strip_prefix_ascii_case(rest, "TO:").ok_or(SmtpError::InvalidParameter("RCPT 需要 TO:"))?;
    let (path, tail) = split_path_and_rest(after, false)?;
    let tail = validate_path_tail(tail, "RCPT TO")?;
    let params = parse_rcpt_params(tail.trim_start_matches(' '))?;
    Ok(Command::Rcpt { path, params })
}

/// 路径后只允许"空"或"空格 + 参数"，`MAIL FROM:<a@b>junk` 属于语法错误。
fn validate_path_tail<'a>(tail: &'a str, what: &'static str) -> Result<&'a str, SmtpError> {
    if tail.is_empty() || tail.starts_with(' ') {
        Ok(tail)
    } else {
        Err(SmtpError::InvalidPath(match what {
            "MAIL FROM" => "MAIL 路径后缺少空格",
            _ => "RCPT 路径后缺少空格",
        }))
    }
}

fn parse_bdat(rest: &str) -> Result<Command, SmtpError> {
    let mut parts = rest.split_whitespace();
    let size = parts.next().ok_or(SmtpError::MissingArgument)?;
    if !size.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SmtpError::InvalidParameter("BDAT 尺寸必须是十进制整数"));
    }
    let size = size
        .parse::<u64>()
        .map_err(|_| SmtpError::InvalidParameter("BDAT 尺寸溢出"))?;
    // BDAT 尺寸错误无法安全同步，按 smtp-core §10.4.11 直接 500 后 close。
    if size > MAX_BDAT_CHUNK {
        return Err(SmtpError::BdatChunkTooBig);
    }
    let last = match parts.next() {
        None => false,
        Some(token) if token.eq_ignore_ascii_case("LAST") => true,
        Some(_) => return Err(SmtpError::InvalidParameter("BDAT 只接受 LAST 标记")),
    };
    if parts.next().is_some() {
        return Err(SmtpError::InvalidParameter("BDAT 参数过多"));
    }
    Ok(Command::Bdat { size, last })
}

fn parse_auth(rest: &str) -> Result<Command, SmtpError> {
    let mut parts = rest.split_whitespace();
    let mechanism = parts.next().ok_or(SmtpError::MissingArgument)?;
    let mechanism = AuthMechanism::parse(mechanism)?;
    let initial = match parts.next() {
        None => None,
        // RFC 4954 §4：零长度初始应答用单个 `=` 表示。
        Some("=") => Some(Vec::new()),
        Some(encoded) => Some(decode_base64(encoded)?),
    };
    if parts.next().is_some() {
        return Err(SmtpError::InvalidParameter("AUTH 参数过多"));
    }
    Ok(Command::Auth { mechanism, initial })
}

fn require_no_args(rest: &str, command: &'static str) -> Result<(), SmtpError> {
    if rest.trim().is_empty() {
        Ok(())
    } else {
        Err(SmtpError::InvalidParameter(match command {
            "DATA" => "DATA 不接受参数",
            "RSET" => "RSET 不接受参数",
            "QUIT" => "QUIT 不接受参数",
            _ => "该命令不接受参数",
        }))
    }
}

fn strip_prefix_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

/// 解码 SASL 初始应答/挑战应答；容忍缺少 `=` 填充的 Base64（互操作性）。
pub fn decode_base64(input: &str) -> Result<Vec<u8>, SmtpError> {
    use base64::Engine as _;
    let standard = base64::engine::general_purpose::STANDARD;
    standard.decode(input).or_else(|_| {
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(input)
            .map_err(|_| SmtpError::InvalidBase64)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<Command, SmtpError> {
        parse_command(input.as_bytes())
    }

    #[test]
    fn command_words_are_case_insensitive() {
        assert_eq!(parse("noop").unwrap(), Command::Noop);
        assert_eq!(parse("NoOp  ignored args").unwrap(), Command::Noop);
        assert_eq!(parse("quit").unwrap(), Command::Quit);
        let cmd = parse("mail from:<a@b.c>").unwrap();
        assert!(matches!(cmd, Command::Mail { .. }));
    }

    #[test]
    fn mail_parses_empty_reverse_path_and_params() {
        let Command::Mail { path, params } = parse("MAIL FROM:<>").unwrap() else {
            panic!("应解析为 MAIL");
        };
        assert!(path.is_empty_path());
        assert!(params.is_empty());

        let Command::Mail { path, params } =
            parse("MAIL FROM:<a@b.c> SIZE=100 BODY=8BITMIME SMTPUTF8").unwrap()
        else {
            panic!("应解析为 MAIL");
        };
        assert_eq!(path.as_mailbox().unwrap().canonical(), "a@b.c");
        assert_eq!(params.size, Some(100));
        assert_eq!(params.body, Some(params::BodyType::EightBitMime));
        assert!(params.smtputf8);
    }

    #[test]
    fn accepts_space_after_colon_and_bare_address_but_not_junk_tail() {
        // 宽容解析（现实实现普遍如此）：冒号后空格、无角括号都接受
        for good in ["MAIL FROM: <a@b.c>", "MAIL FROM:a@b.c"] {
            assert!(parse(good).is_ok(), "应当接受 {good:?}");
        }
        // 路径后紧跟非空格字符仍然是语法错误
        assert!(parse("MAIL FROM:<a@b.c>junk").is_err());
    }

    #[test]
    fn rejects_invalid_mailbox_characters() {
        assert!(parse("MAIL FROM:<a@b_c.d>").is_err());
        let local = "a".repeat(65);
        assert!(parse(&format!("MAIL FROM:<{local}@x.y>")).is_err());
    }

    #[test]
    fn rcpt_requires_to_and_non_empty_path() {
        assert!(parse("RCPT FROM:<a@b.c>").is_err());
        assert!(parse("RCPT TO:<>").is_err());
        let Command::Rcpt { path, params } = parse("RCPT TO:<postmaster> NOTIFY=NEVER").unwrap()
        else {
            panic!("应解析为 RCPT");
        };
        assert_eq!(path.as_mailbox().unwrap().canonical(), "postmaster");
        assert!(params.notify.unwrap().never);
    }

    #[test]
    fn bdat_parsing() {
        assert_eq!(
            parse("BDAT 1024 LAST").unwrap(),
            Command::Bdat {
                size: 1024,
                last: true
            }
        );
        assert!(parse("BDAT").is_err());
        assert!(parse("BDAT abc").is_err());
        assert!(parse("BDAT 1 NOPE").is_err());
        assert_eq!(
            parse(&format!("BDAT {}", MAX_BDAT_CHUNK + 1)).unwrap_err(),
            SmtpError::BdatChunkTooBig
        );
    }

    #[test]
    fn auth_parses_mechanism_and_initial_response() {
        let Command::Auth { mechanism, initial } =
            parse("AUTH PLAIN AGFsaWNlAHNlY3JldA==").unwrap()
        else {
            panic!("应解析为 AUTH");
        };
        assert_eq!(mechanism, AuthMechanism::Plain);
        assert_eq!(initial.unwrap(), b"\0alice\0secret");
        assert!(matches!(
            parse("AUTH LOGIN").unwrap(),
            Command::Auth { initial: None, .. }
        ));
        assert!(matches!(
            parse("AUTH PLAIN =").unwrap(),
            Command::Auth { initial: Some(ref v), .. } if v.is_empty()
        ));
        assert!(parse("AUTH XOAUTH2 abc").is_err());
        assert!(parse("AUTH PLAIN !!!").is_err());
    }

    #[test]
    fn helo_validation() {
        assert_eq!(
            parse("EHLO client.example").unwrap(),
            Command::Ehlo("client.example".into())
        );
        assert!(parse("EHLO").is_err());
        assert!(parse("EHLO two words").is_err());
        assert!(parse("EHLO bad_domain").is_err());
        assert!(parse("EHLO [192.0.2.1]").is_ok());
    }

    #[test]
    fn data_rset_quit_reject_arguments() {
        assert_eq!(parse("DATA").unwrap(), Command::Data);
        assert!(parse("DATA now").is_err());
        assert!(parse("RSET x").is_err());
        assert!(parse("QUIT x").is_err());
        assert!(parse("STARTTLS x").is_err());
    }

    #[test]
    fn vrfy_help_and_unknown() {
        assert_eq!(parse("VRFY user").unwrap(), Command::Vrfy("user".into()));
        assert!(parse("VRFY").is_err());
        assert_eq!(parse("HELP").unwrap(), Command::Help(None));
        assert_eq!(
            parse("HELP MAIL").unwrap(),
            Command::Help(Some("MAIL".into()))
        );
        assert_eq!(parse("FOOBAR").unwrap_err(), SmtpError::UnknownCommand);
        assert_eq!(
            parse("EXPN list").unwrap_err(),
            SmtpError::UnsupportedCommand("EXPN")
        );
    }

    #[test]
    fn overlong_command_line_is_typed_error() {
        let payload = "A".repeat(1001);
        assert_eq!(parse(&payload).unwrap_err(), SmtpError::LineTooLong);
    }

    #[test]
    fn control_characters_are_rejected() {
        assert_eq!(
            parse_command(b"NOOP\0").unwrap_err(),
            SmtpError::InvalidCharacter
        );
        assert_eq!(
            parse_command(b"NOOP\tx").unwrap_err(),
            SmtpError::InvalidCharacter
        );
        assert_eq!(parse_command(b"").unwrap_err(), SmtpError::EmptyCommand);
    }
}
