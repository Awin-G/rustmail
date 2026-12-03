//! 命令分发与逐命令参数解析。
//!
//! 覆盖 `imap-core.md` §5 的完整命令表 + MVP 扩展命令（IDLE / NAMESPACE / ENABLE /
//! MOVE / UNSELECT / ID / COMPRESS / AUTHENTICATE(SASL-IR) / UID 系列 / LITERAL+）。
//! 状态守卫不在这里（`imap-core.md` §14.4：会话层用类型守卫），这里只做语法。

use crate::ast::{
    AString, Command, FetchModifiers, Flag, IdFields, QResyncParams, SelectParams, SortCriterion,
    SortKey, StatusItem, StoreFlags, StoreMode, ThreadAlgorithm,
};
use crate::error::ParseError;

use super::cursor::Cursor;
use super::{datetime, fetch, search, seqset};

/// 解析命令名与参数（游标位于 `tag` 之后）。
pub(crate) fn parse(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let name = cur.take_command_name()?;
    if eq(name, b"CAPABILITY") {
        return no_args(cur, Command::Capability);
    }
    if eq(name, b"NOOP") {
        return no_args(cur, Command::Noop);
    }
    if eq(name, b"LOGOUT") {
        return no_args(cur, Command::Logout);
    }
    if eq(name, b"STARTTLS") {
        return no_args(cur, Command::StartTls);
    }
    if eq(name, b"CHECK") {
        return no_args(cur, Command::Check);
    }
    if eq(name, b"CLOSE") {
        return no_args(cur, Command::Close);
    }
    if eq(name, b"EXPUNGE") {
        return no_args(cur, Command::Expunge);
    }
    if eq(name, b"IDLE") {
        return no_args(cur, Command::Idle);
    }
    if eq(name, b"NAMESPACE") {
        return no_args(cur, Command::Namespace);
    }
    if eq(name, b"UNSELECT") {
        return no_args(cur, Command::Unselect);
    }
    if eq(name, b"AUTHENTICATE") {
        return authenticate_args(cur);
    }
    if eq(name, b"LOGIN") {
        return login_args(cur);
    }
    if eq(name, b"SELECT") {
        return select_args(cur, false);
    }
    if eq(name, b"EXAMINE") {
        return select_args(cur, true);
    }
    if eq(name, b"CREATE") {
        return Ok(Command::Create {
            mailbox: astring_arg(cur)?,
        });
    }
    if eq(name, b"DELETE") {
        return Ok(Command::Delete {
            mailbox: astring_arg(cur)?,
        });
    }
    if eq(name, b"RENAME") {
        return rename_args(cur);
    }
    if eq(name, b"SUBSCRIBE") {
        return Ok(Command::Subscribe {
            mailbox: astring_arg(cur)?,
        });
    }
    if eq(name, b"UNSUBSCRIBE") {
        return Ok(Command::Unsubscribe {
            mailbox: astring_arg(cur)?,
        });
    }
    if eq(name, b"LIST") {
        return list_args(cur, false);
    }
    if eq(name, b"LSUB") {
        return list_args(cur, true);
    }
    if eq(name, b"STATUS") {
        return status_args(cur);
    }
    if eq(name, b"APPEND") {
        return append_args(cur);
    }
    if eq(name, b"SEARCH") {
        return search::parse_search(cur, false).map(Command::Search);
    }
    if eq(name, b"SORT") {
        return sort_args(cur, false);
    }
    if eq(name, b"THREAD") {
        return thread_args(cur, false);
    }
    if eq(name, b"GETQUOTAROOT") {
        return Ok(Command::GetQuotaRoot {
            mailbox: astring_arg(cur)?,
        });
    }
    if eq(name, b"GETQUOTA") {
        return Ok(Command::GetQuota {
            root: astring_arg(cur)?,
        });
    }
    if eq(name, b"SETQUOTA") {
        return setquota_args(cur);
    }
    if eq(name, b"FETCH") {
        return fetch_args(cur, false);
    }
    if eq(name, b"STORE") {
        return store_args(cur, false);
    }
    if eq(name, b"COPY") {
        return copy_args(cur, false);
    }
    if eq(name, b"MOVE") {
        return move_args(cur, false);
    }
    if eq(name, b"UID") {
        return uid_args(cur);
    }
    if eq(name, b"ENABLE") {
        return enable_args(cur);
    }
    if eq(name, b"ID") {
        return id_args(cur);
    }
    if eq(name, b"COMPRESS") {
        return compress_args(cur);
    }
    Err(ParseError::UnknownCommand)
}

fn eq(actual: &[u8], expected: &[u8]) -> bool {
    actual.eq_ignore_ascii_case(expected)
}

fn no_args(cur: &mut Cursor<'_>, command: Command) -> Result<Command, ParseError> {
    if !cur.at_end() {
        return Err(ParseError::UnexpectedArguments);
    }
    Ok(command)
}

fn astring_arg(cur: &mut Cursor<'_>) -> Result<AString, ParseError> {
    cur.arg_start()?;
    cur.parse_astring(false)?.ok_or(ParseError::MissingArgument)
}

fn authenticate_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let mechanism = astring_arg(cur)?;
    let initial_response = if cur.at_end() {
        None
    } else {
        Some(astring_arg(cur)?)
    };
    Ok(Command::Authenticate {
        mechanism,
        initial_response,
    })
}

fn login_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let user = astring_arg(cur)?;
    let password = astring_arg(cur)?;
    Ok(Command::Login { user, password })
}

fn select_args(cur: &mut Cursor<'_>, read_only: bool) -> Result<Command, ParseError> {
    let mailbox = astring_arg(cur)?;
    let mut params = SelectParams::default();
    if !cur.at_end() {
        cur.arg_start()?;
        parse_select_params(cur, &mut params)?;
        if params.condstore && params.qresync.is_some() {
            // RFC 7162 §3.2.5.1：QRESYNC 隐含 CONDSTORE，二者不能同时出现。
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
    }
    Ok(Command::Select {
        mailbox,
        read_only,
        params,
    })
}

/// `SELECT ... ((CONDSTORE) | (QRESYNC (...)))`。
fn parse_select_params(cur: &mut Cursor<'_>, params: &mut SelectParams) -> Result<(), ParseError> {
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            return Ok(());
        }
        let name = cur.take_atom()?;
        if eq(name, b"CONDSTORE") {
            params.condstore = true;
        } else if eq(name, b"QRESYNC") {
            params.qresync = Some(parse_qresync_params(cur)?);
        } else {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
        if cur.peek() == Some(b' ') {
            cur.skip_spaces();
        } else if cur.peek() != Some(b')') {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
    }
}

fn parse_qresync_params(cur: &mut Cursor<'_>) -> Result<QResyncParams, ParseError> {
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    let uidvalidity = cur.parse_nz_number()?;
    cur.arg_start()?;
    let modseq = cur.parse_u64_number()?;
    let mut known_uids = None;
    if cur.peek() == Some(b' ') {
        cur.skip_spaces();
        if cur.peek() == Some(b'(') {
            skip_seq_match_data(cur)?;
        } else {
            known_uids = Some(seqset::parse(cur)?);
            if cur.peek() == Some(b' ') {
                cur.skip_spaces();
                skip_seq_match_data(cur)?;
            }
        }
    }
    cur.expect(b')')?;
    cur.leave_bracket();
    Ok(QResyncParams {
        uidvalidity,
        modseq,
        known_uids,
    })
}

/// `seq-match-data = "(" known-sequence-set SP known-uid-set ")"`（只做语法跳过）。
fn skip_seq_match_data(cur: &mut Cursor<'_>) -> Result<(), ParseError> {
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    cur.arg_start()?;
    let _ = seqset::parse(cur)?;
    cur.arg_start()?;
    let _ = seqset::parse(cur)?;
    cur.expect(b')')?;
    cur.leave_bracket();
    Ok(())
}

fn rename_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let from = astring_arg(cur)?;
    let to = astring_arg(cur)?;
    Ok(Command::Rename { from, to })
}

fn list_args(cur: &mut Cursor<'_>, lsub: bool) -> Result<Command, ParseError> {
    let reference = astring_arg(cur)?;
    cur.arg_start()?;
    let pattern = cur.parse_list_mailbox()?;
    let pattern_len = usize::try_from(pattern.len()).unwrap_or(usize::MAX);
    if pattern_len > cur.limits().max_pattern_len {
        return Err(ParseError::PatternTooLong {
            limit: cur.limits().max_pattern_len,
        });
    }
    Ok(if lsub {
        Command::Lsub { reference, pattern }
    } else {
        Command::List { reference, pattern }
    })
}

fn status_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let mailbox = astring_arg(cur)?;
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    let mut items = Vec::new();
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        if !items.is_empty() {
            if !cur.eat(b' ') {
                return Err(ParseError::UnexpectedToken { pos: cur.pos() });
            }
            cur.skip_spaces();
            if cur.eat(b')') {
                cur.leave_bracket();
                break;
            }
        }
        let name = cur.take_atom()?;
        let item = if eq(name, b"MESSAGES") {
            StatusItem::Messages
        } else if eq(name, b"RECENT") {
            StatusItem::Recent
        } else if eq(name, b"UIDNEXT") {
            StatusItem::UidNext
        } else if eq(name, b"UIDVALIDITY") {
            StatusItem::UidValidity
        } else if eq(name, b"UNSEEN") {
            StatusItem::Unseen
        } else if eq(name, b"HIGHESTMODSEQ") {
            StatusItem::HighestModSeq
        } else {
            return Err(ParseError::InvalidStatusItem);
        };
        items.push(item);
    }
    Ok(Command::Status { mailbox, items })
}

fn append_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let mailbox = astring_arg(cur)?;
    let mut flags = None;
    let mut date_time = None;
    if !cur.at_end() {
        cur.arg_start()?;
        if cur.peek() == Some(b'(') {
            flags = Some(cur.parse_flag_list()?);
            if !cur.at_end() {
                cur.arg_start()?;
            }
        }
        if cur.peek() == Some(b'"') {
            let quoted = cur.parse_quoted()?;
            date_time = Some(datetime::parse_datetime(cur.bytes_of(quoted.raw()))?);
            if !cur.at_end() {
                cur.arg_start()?;
            }
        }
    }
    if cur.peek() != Some(b'{') {
        return Err(ParseError::MissingArgument);
    }
    let message = cur.parse_literal()?;
    Ok(Command::Append {
        mailbox,
        flags,
        date_time,
        message,
    })
}

fn fetch_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let set = seqset::parse(cur)?;
    cur.arg_start()?;
    let items = fetch::parse_items(cur)?;
    let modifiers = fetch_modifiers(cur)?;
    Ok(Command::Fetch {
        uid,
        set,
        items,
        modifiers,
    })
}

/// CONDSTORE/QRESYNC 的 FETCH 修饰符：`(CHANGEDSINCE <modseq> [VANISHED])`。
fn fetch_modifiers(cur: &mut Cursor<'_>) -> Result<FetchModifiers, ParseError> {
    let mut modifiers = FetchModifiers::default();
    if cur.at_end() {
        return Ok(modifiers);
    }
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            return Ok(modifiers);
        }
        let name = cur.take_atom()?;
        if eq(name, b"CHANGEDSINCE") {
            cur.arg_start()?;
            modifiers.changed_since = Some(cur.parse_u64_number()?);
        } else if eq(name, b"VANISHED") {
            modifiers.vanished = true;
        } else {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
        if cur.peek() == Some(b' ') {
            cur.skip_spaces();
        } else if cur.peek() != Some(b')') {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
    }
}

/// `SORT (criterion*) charset search-criteria`（RFC 5256 §2）。
fn sort_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    let mut criteria = Vec::new();
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        let mut reverse = false;
        let mut name = cur.take_atom()?;
        if eq(name, b"REVERSE") {
            reverse = true;
            cur.arg_start()?;
            name = cur.take_atom()?;
        }
        let key = if eq(name, b"ARRIVAL") {
            SortKey::Arrival
        } else if eq(name, b"CC") {
            SortKey::Cc
        } else if eq(name, b"DATE") {
            SortKey::Date
        } else if eq(name, b"FROM") {
            SortKey::From
        } else if eq(name, b"SIZE") {
            SortKey::Size
        } else if eq(name, b"SUBJECT") {
            SortKey::Subject
        } else if eq(name, b"TO") {
            SortKey::To
        } else {
            return Err(ParseError::InvalidSortKey);
        };
        criteria.push(SortCriterion { key, reverse });
        if cur.peek() == Some(b' ') {
            cur.skip_spaces();
        } else if cur.peek() != Some(b')') {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
    }
    if criteria.is_empty() {
        return Err(ParseError::MissingArgument);
    }
    let charset = astring_arg(cur)?;
    let keys = search::parse_keys_after_charset(cur)?;
    Ok(Command::Sort {
        uid,
        criteria,
        charset,
        search: crate::ast::SearchCommand::new(uid, None, keys),
    })
}

/// `THREAD <algorithm> charset search-criteria`（RFC 5256 §3）。
fn thread_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let name = cur.take_atom()?;
    let algorithm = if eq(name, b"REFERENCES") {
        ThreadAlgorithm::References
    } else if eq(name, b"ORDEREDSUBJECT") {
        ThreadAlgorithm::OrderedSubject
    } else {
        return Err(ParseError::InvalidThreadAlgorithm);
    };
    let charset = astring_arg(cur)?;
    let keys = search::parse_keys_after_charset(cur)?;
    Ok(Command::Thread {
        uid,
        algorithm,
        charset,
        search: crate::ast::SearchCommand::new(uid, None, keys),
    })
}

/// `SETQUOTA <root> (<resource> <limit> ...)`。
fn setquota_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let root = astring_arg(cur)?;
    cur.arg_start()?;
    cur.expect(b'(')?;
    cur.enter_bracket()?;
    let mut resources = Vec::new();
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        let resource = cur
            .parse_astring(false)?
            .ok_or(ParseError::MissingArgument)?;
        cur.arg_start()?;
        let limit = cur.parse_u64_number()?;
        resources.push((resource, limit));
        if cur.peek() == Some(b' ') {
            cur.skip_spaces();
        } else if cur.peek() != Some(b')') {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
    }
    if resources.is_empty() {
        return Err(ParseError::MissingArgument);
    }
    Ok(Command::SetQuota { root, resources })
}

fn store_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let set = seqset::parse(cur)?;
    cur.arg_start()?;
    let flags = parse_store_flags(cur)?;
    // CONDSTORE 条件修改：`STORE <set> <flags> (UNCHANGEDSINCE <modseq>)`（RFC 7162 §3.1.3）。
    let unchangedsince = if cur.at_end() {
        None
    } else {
        cur.arg_start()?;
        cur.expect(b'(')?;
        cur.enter_bracket()?;
        let name = cur.take_atom()?;
        if !eq(name, b"UNCHANGEDSINCE") {
            return Err(ParseError::UnexpectedToken { pos: cur.pos() });
        }
        cur.arg_start()?;
        let modseq = cur.parse_u64_number()?;
        cur.expect(b')')?;
        cur.leave_bracket();
        Some(modseq)
    };
    Ok(Command::Store {
        uid,
        set,
        flags,
        unchangedsince,
    })
}

fn copy_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let set = seqset::parse(cur)?;
    let mailbox = astring_arg(cur)?;
    Ok(Command::Copy { uid, set, mailbox })
}

fn move_args(cur: &mut Cursor<'_>, uid: bool) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let set = seqset::parse(cur)?;
    let mailbox = astring_arg(cur)?;
    Ok(Command::Move { uid, set, mailbox })
}

/// `STORE <set> <[+-]FLAGS[.SILENT]> <flag-list>`（A5/A6：flag 可带可不带括号）。
fn parse_store_flags(cur: &mut Cursor<'_>) -> Result<StoreFlags, ParseError> {
    let mode = if cur.eat(b'+') {
        StoreMode::Add
    } else if cur.eat(b'-') {
        StoreMode::Remove
    } else {
        StoreMode::Replace
    };
    let start = cur.pos();
    while let Some(byte) = cur.peek() {
        if !byte.is_ascii_alphanumeric() && byte != b'.' {
            break;
        }
        cur.bump();
    }
    let name = cur.bytes(start, cur.pos() - start);
    let silent = if eq(name, b"FLAGS.SILENT") {
        true
    } else if eq(name, b"FLAGS") {
        false
    } else {
        return Err(ParseError::InvalidStoreMode);
    };
    cur.arg_start()?;
    let flags = if cur.peek() == Some(b'(') {
        cur.parse_flag_list()?
    } else {
        let mut flags: Vec<Flag> = Vec::new();
        loop {
            flags.push(cur.parse_flag()?);
            if cur.at_end() {
                break;
            }
            if !cur.eat(b' ') {
                return Err(ParseError::UnexpectedToken { pos: cur.pos() });
            }
            cur.skip_spaces();
            if cur.at_end() {
                break;
            }
        }
        flags
    };
    Ok(StoreFlags::new(mode, silent, flags))
}

fn uid_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    cur.arg_start()?;
    let sub = cur.take_command_name()?;
    if eq(sub, b"FETCH") {
        return fetch_args(cur, true);
    }
    if eq(sub, b"STORE") {
        return store_args(cur, true);
    }
    if eq(sub, b"SEARCH") {
        return search::parse_search(cur, true).map(Command::Search);
    }
    if eq(sub, b"COPY") {
        return copy_args(cur, true);
    }
    if eq(sub, b"MOVE") {
        return move_args(cur, true);
    }
    if eq(sub, b"SORT") {
        return sort_args(cur, true);
    }
    if eq(sub, b"THREAD") {
        return thread_args(cur, true);
    }
    if eq(sub, b"EXPUNGE") {
        cur.arg_start()?;
        let set = seqset::parse(cur)?;
        return Ok(Command::UidExpunge { set });
    }
    Err(ParseError::InvalidUidSubcommand)
}

fn enable_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let mut extensions = Vec::new();
    while !cur.at_end() {
        extensions.push(astring_arg(cur)?);
    }
    if extensions.is_empty() {
        return Err(ParseError::MissingArgument);
    }
    Ok(Command::Enable { extensions })
}

fn id_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    cur.arg_start()?;
    if cur.peek() != Some(b'(') {
        let atom = cur.take_atom()?;
        if eq(atom, b"NIL") {
            return Ok(Command::Id { fields: None });
        }
        return Err(ParseError::InvalidIdParams);
    }
    cur.bump();
    cur.enter_bracket()?;
    let mut fields: IdFields = Vec::new();
    loop {
        if cur.eat(b')') {
            cur.leave_bracket();
            break;
        }
        if !fields.is_empty() {
            if !cur.eat(b' ') {
                return Err(ParseError::UnexpectedToken { pos: cur.pos() });
            }
            cur.skip_spaces();
            if cur.eat(b')') {
                cur.leave_bracket();
                break;
            }
        }
        let name = cur
            .parse_astring(false)?
            .ok_or(ParseError::InvalidIdParams)?;
        cur.arg_start()?;
        let value = cur
            .parse_astring(false)?
            .ok_or(ParseError::InvalidIdParams)?;
        fields.push((name, value));
    }
    Ok(Command::Id {
        fields: Some(fields),
    })
}

fn compress_args(cur: &mut Cursor<'_>) -> Result<Command, ParseError> {
    let algorithm = astring_arg(cur)?;
    if !cur.at_end() {
        return Err(ParseError::UnexpectedArguments);
    }
    Ok(Command::Compress { algorithm })
}
