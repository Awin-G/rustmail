//! 语义层命令枚举：覆盖 RFC 3501 全命令 + MVP 扩展命令（`imap-core.md` §5 总表、
//! `imap-extensions.md` 的 P0 清单）。
//!
//! 解析器**不**做状态守卫（`imap-core.md` §14.4：状态守卫在会话层用类型完成），
//! 这里只保证语法与参数完整。`UID` 形式不单独建一套命令，而是 `uid: bool` 开关
//! （`imap-core.md` §7.20：单点开关，避免两套代码分叉）。

use crate::ast::{AString, DateTime, FetchItem, Flag, SearchCommand, SequenceSet};

/// `STORE` 的三种模式（RFC 3501 §6.4.6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreMode {
    /// `FLAGS`：整体替换。
    Replace,
    /// `+FLAGS`：并集。
    Add,
    /// `-FLAGS`：差集。
    Remove,
}

/// `STORE` 参数：模式 + `.SILENT` + flag 列表。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreFlags {
    mode: StoreMode,
    silent: bool,
    flags: Vec<Flag>,
}

impl StoreFlags {
    pub(crate) fn new(mode: StoreMode, silent: bool, flags: Vec<Flag>) -> Self {
        Self {
            mode,
            silent,
            flags,
        }
    }

    pub const fn mode(&self) -> StoreMode {
        self.mode
    }

    /// `.SILENT` 时抑制 `* n FETCH (FLAGS ...)`（RFC 3501 §6.4.6）。
    pub const fn silent(&self) -> bool {
        self.silent
    }

    pub fn flags(&self) -> &[Flag] {
        &self.flags
    }
}

/// `STATUS` 数据项（RFC 3501 §6.3.10、CONDSTORE 的 `HIGHESTMODSEQ` §3.1.7）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    HighestModSeq,
}

/// `SELECT`/`EXAMINE` 的扩展参数（`RFC 7162 §3.1.8`、§3.2.5.1）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectParams {
    /// `SELECT ... (CONDSTORE)`：显式要求 CONDSTORE 语义。
    pub condstore: bool,
    /// `SELECT ... (QRESYNC (...))`：快速重同步参数。
    pub qresync: Option<QResyncParams>,
}

impl SelectParams {
    pub fn is_empty(&self) -> bool {
        !self.condstore && self.qresync.is_none()
    }
}

/// `QRESYNC (uidvalidity modseq [known-uids])`（`RFC 7162 §3.2.5.1`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QResyncParams {
    pub uidvalidity: u32,
    /// 客户端已知的最高 modseq。
    pub modseq: u64,
    /// 客户端本地缓存的 UID 集合（用于精确回答 `VANISHED (EARLIER)`）。
    pub known_uids: Option<SequenceSet>,
}

/// `FETCH` 的 CONDSTORE/QRESYNC 修饰符（`RFC 7162 §3.1.4.1`、§3.2.5.3）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FetchModifiers {
    /// `(CHANGEDSINCE n)`：只返回 modseq > n 的邮件。
    pub changed_since: Option<u64>,
    /// `VANISHED`：返回 `VANISHED (EARLIER)`（只允许配 `UID FETCH`）。
    pub vanished: bool,
}

/// `SORT` 排序键（`RFC 5256 §4`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortKey {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
}

/// 单个排序条件（`REVERSE` 前缀取反）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortCriterion {
    pub key: SortKey,
    pub reverse: bool,
}

/// `THREAD` 算法（`RFC 5256 §3`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadAlgorithm {
    /// `THREAD REFERENCES`：按 Message-ID / References 建树。
    References,
    /// `THREAD ORDEREDSUBJECT`：按 base subject 聚合并按日期排序。
    OrderedSubject,
}

/// `ID` 参数对（RFC 2971 §3）：字段名 → 值。
pub type IdFields = Vec<(AString, AString)>;

/// IMAP 命令（客户端 → 服务器方向）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// RFC 3501 §6.1.1
    Capability,
    /// RFC 3501 §6.1.2
    Noop,
    /// RFC 3501 §6.1.3
    Logout,
    /// RFC 3501 §6.2.1（`RFC 2595 §3.1`）
    StartTls,
    /// RFC 3501 §6.2.2；`initial_response` 为 SASL-IR 初始应答（`RFC 4959`）。
    Authenticate {
        mechanism: AString,
        initial_response: Option<AString>,
    },
    /// RFC 3501 §6.2.3
    Login { user: AString, password: AString },
    /// RFC 3501 §6.3.1 / §6.3.2；`read_only == true` 表示 `EXAMINE`。
    Select {
        mailbox: AString,
        read_only: bool,
        /// CONDSTORE/QRESYNC 扩展参数（`RFC 7162 §3.1.8`）。
        params: SelectParams,
    },
    /// RFC 3501 §6.3.3
    Create { mailbox: AString },
    /// RFC 3501 §6.3.4
    Delete { mailbox: AString },
    /// RFC 3501 §6.3.5
    Rename { from: AString, to: AString },
    /// RFC 3501 §6.3.6
    Subscribe { mailbox: AString },
    /// RFC 3501 §6.3.7
    Unsubscribe { mailbox: AString },
    /// RFC 3501 §6.3.8
    List {
        reference: AString,
        pattern: AString,
    },
    /// RFC 3501 §6.3.9
    Lsub {
        reference: AString,
        pattern: AString,
    },
    /// RFC 3501 §6.3.10
    Status {
        mailbox: AString,
        items: Vec<StatusItem>,
    },
    /// RFC 3501 §6.3.11；`message` 通常是字面量（`AString::is_literal`）。
    Append {
        mailbox: AString,
        flags: Option<Vec<Flag>>,
        date_time: Option<DateTime>,
        message: AString,
    },
    /// RFC 3501 §6.4.1
    Check,
    /// RFC 3501 §6.4.2
    Close,
    /// RFC 3501 §6.4.3
    Expunge,
    /// RFC 3501 §6.4.4
    Search(SearchCommand),
    /// RFC 3501 §6.4.5（+ CONDSTORE/QRESYNC 修饰符）。
    Fetch {
        uid: bool,
        set: SequenceSet,
        items: Vec<FetchItem>,
        modifiers: FetchModifiers,
    },
    /// RFC 3501 §6.4.6；`unchangedsince` 为 CONDSTORE 的条件修改（`RFC 7162 §3.1.3`）。
    Store {
        uid: bool,
        set: SequenceSet,
        flags: StoreFlags,
        unchangedsince: Option<u64>,
    },
    /// RFC 3501 §6.4.7
    Copy {
        uid: bool,
        set: SequenceSet,
        mailbox: AString,
    },
    /// RFC 6851 §3（MOVE 扩展）。
    Move {
        uid: bool,
        set: SequenceSet,
        mailbox: AString,
    },
    /// RFC 4315 §2.1（UIDPLUS）：`UID EXPUNGE <set>`。
    UidExpunge { set: SequenceSet },
    /// RFC 2177 §3（IDLE 扩展）。
    Idle,
    /// RFC 2342 §2（NAMESPACE 扩展）。
    Namespace,
    /// RFC 5161 §3（ENABLE 扩展）。
    Enable { extensions: Vec<AString> },
    /// RFC 2971 §3（ID 扩展）；`None` 表示客户端发送 `ID NIL`。
    Id { fields: Option<IdFields> },
    /// RFC 4978 §3（COMPRESS 扩展）。
    Compress { algorithm: AString },
    /// RFC 3691 §2（UNSELECT 扩展）。
    Unselect,
    /// RFC 5256 §2（SORT 扩展）。
    Sort {
        uid: bool,
        criteria: Vec<SortCriterion>,
        charset: AString,
        search: SearchCommand,
    },
    /// RFC 5256 §3（THREAD 扩展）。
    Thread {
        uid: bool,
        algorithm: ThreadAlgorithm,
        charset: AString,
        search: SearchCommand,
    },
    /// RFC 9208 §4（QUOTA 扩展）：`GETQUOTAROOT <mailbox>`。
    GetQuotaRoot { mailbox: AString },
    /// RFC 9208 §4：`GETQUOTA <root>`。
    GetQuota { root: AString },
    /// RFC 9208 §4：`SETQUOTA <root> (<resource> <limit> ...)`。
    SetQuota {
        root: AString,
        resources: Vec<(AString, u64)>,
    },
}

impl Command {
    /// 命令名（日志/指标用；`UID` 形式带前缀）。
    pub fn name(&self) -> &'static str {
        match self {
            Self::Capability => "CAPABILITY",
            Self::Noop => "NOOP",
            Self::Logout => "LOGOUT",
            Self::StartTls => "STARTTLS",
            Self::Authenticate { .. } => "AUTHENTICATE",
            Self::Login { .. } => "LOGIN",
            Self::Select {
                read_only: false, ..
            } => "SELECT",
            Self::Select {
                read_only: true, ..
            } => "EXAMINE",
            Self::Create { .. } => "CREATE",
            Self::Delete { .. } => "DELETE",
            Self::Rename { .. } => "RENAME",
            Self::Subscribe { .. } => "SUBSCRIBE",
            Self::Unsubscribe { .. } => "UNSUBSCRIBE",
            Self::List { .. } => "LIST",
            Self::Lsub { .. } => "LSUB",
            Self::Status { .. } => "STATUS",
            Self::Append { .. } => "APPEND",
            Self::Check => "CHECK",
            Self::Close => "CLOSE",
            Self::Expunge => "EXPUNGE",
            Self::Search(search) if search.uid() => "UID SEARCH",
            Self::Search(_) => "SEARCH",
            Self::Fetch { uid: true, .. } => "UID FETCH",
            Self::Fetch { uid: false, .. } => "FETCH",
            Self::Store { uid: true, .. } => "UID STORE",
            Self::Store { uid: false, .. } => "STORE",
            Self::Copy { uid: true, .. } => "UID COPY",
            Self::Copy { uid: false, .. } => "COPY",
            Self::Move { uid: true, .. } => "UID MOVE",
            Self::Move { uid: false, .. } => "MOVE",
            Self::UidExpunge { .. } => "UID EXPUNGE",
            Self::Idle => "IDLE",
            Self::Namespace => "NAMESPACE",
            Self::Enable { .. } => "ENABLE",
            Self::Id { .. } => "ID",
            Self::Compress { .. } => "COMPRESS",
            Self::Unselect => "UNSELECT",
            Self::Sort { uid: true, .. } => "UID SORT",
            Self::Sort { uid: false, .. } => "SORT",
            Self::Thread { uid: true, .. } => "UID THREAD",
            Self::Thread { uid: false, .. } => "THREAD",
            Self::GetQuotaRoot { .. } => "GETQUOTAROOT",
            Self::GetQuota { .. } => "GETQUOTA",
            Self::SetQuota { .. } => "SETQUOTA",
        }
    }

    /// 是否 `UID` 形式（`RFC 3501 §6.4.8`：FETCH 响应必须隐式含 `UID`）。
    pub fn is_uid(&self) -> bool {
        match self {
            Self::Search(search) => search.uid(),
            Self::Fetch { uid, .. }
            | Self::Store { uid, .. }
            | Self::Copy { uid, .. }
            | Self::Move { uid, .. }
            | Self::Sort { uid, .. }
            | Self::Thread { uid, .. } => *uid,
            Self::UidExpunge { .. } => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_names_include_uid_prefix() {
        let set = SequenceSet::default();
        let fetch = Command::Fetch {
            uid: true,
            set,
            items: vec![FetchItem::Flags],
            modifiers: crate::ast::FetchModifiers::default(),
        };
        assert_eq!(fetch.name(), "UID FETCH");
        assert!(fetch.is_uid());
        assert_eq!(Command::Noop.name(), "NOOP");
        assert!(!Command::Noop.is_uid());
    }
}
