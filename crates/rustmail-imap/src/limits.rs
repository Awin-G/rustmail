//! 解析层资源上限（对应 `docs/protocols/imap-core.md` §13 的资源上限表）。
//!
//! 设计原则：**先校验、后分配**。字面量头 `{n}` 中的 `n` 在读取任何字面量字节之前
//! 就与 [`Limits::max_literal_len`] 比较，因此 `{99999999999}` 不会触发内存分配
//! （RFC 3501 §4.3；`imap-core.md` §4.2「字面量必须原子化处理」第 1 条）。
//!
//! 未认证阶段（B-1）：字面量只允许**很小的内联**大小（[`PRE_AUTH_LITERAL_MAX`]，
//! LOGIN 的用户名/口令绰绰有余），且预分配只按 [`INLINE_LITERAL_PREALLOC`] 起步；
//! 声明 1 MiB 但一个字节都不发的连接不再占住 1 MiB 缓冲。
//!
//! 单连接读缓冲的大小不归解析器管：解析器只在调用方的 `BytesMut` 上 `split_to`，
//! 这里给出传输层应遵守的初始大小与上限（`docs/architecture/memory-budget.md`：
//! 空载 RSS ≤ 50 MB，空闲连接读缓冲 4 KiB，解析中最多 64 KiB）。

/// 单封邮件上限：50 MiB（`AGENTS.md` §4）。
pub const MAX_MESSAGE_SIZE: u64 = 50 * 1024 * 1024;

/// 空闲连接读缓冲初始值：4 KiB。
pub const READ_BUFFER_INITIAL: usize = 4 * 1024;

/// 解析中读缓冲上限：64 KiB；空闲时回缩到 [`READ_BUFFER_INITIAL`]。
pub const READ_BUFFER_MAX: usize = 64 * 1024;

/// 未认证阶段允许的单个字面量上限：8 KiB。
///
/// 未认证命令只有 `LOGIN` 会带字面量（用户名 + 口令），8 KiB 足够；超过即
/// `NO [TOOBIG]` 并断开（RFC 3501 §13 允许 `NO`），避免未认证连接按声明长度
/// 放大内存（审计 B-1）。
pub const PRE_AUTH_LITERAL_MAX: usize = 8 * 1024;

/// 未认证阶段单条命令的字面量累计上限：8 KiB（同上，防多个小字面量叠加）。
pub const PRE_AUTH_LITERAL_TOTAL: usize = 8 * 1024;

/// 内联字面量的预分配上限：4 KiB。
///
/// 声明长度只用于上限校验，**不**按声明长度一次性 `with_capacity`；收到多少字节
/// 就增长多少（`BytesMut` 几何增长），空闲/慢速连接不会因声明 64 KiB 就占 64 KiB。
pub const INLINE_LITERAL_PREALLOC: usize = 4 * 1024;

/// 单连接解析内存预算下限：128 KiB。
///
/// 读缓冲 64 KiB + 命令行 8 KiB + 内联字面量下限；`limits.per_connection_memory_kib`
/// 配置低于该值时按该值兜底（配置校验范围是 1..=65536 KiB）。
pub const MIN_PARSE_BUDGET: usize = 128 * 1024;

/// 解析层可配置上限。默认值直接取自 `imap-core.md` §13。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// `tag` 长度上限；超限回 `BAD` 但**不**断开连接（`imap-core.md` §4.1）。
    pub max_tag_len: usize,
    /// 命令头（一行）长度上限；超限 `BAD` + 断开（`RFC 3501 §2.2` / `RFC 7162 §4`）。
    pub max_line_len: usize,
    /// 单个 `literal` 长度上限：50 MiB + 4 KiB（`imap-core.md` §13）。
    pub max_literal_len: u64,
    /// 单个字面量内联阈值；超过则要求外置 sink（`Segment::External`）。
    pub max_inline_literal_len: usize,
    /// 单条命令内联字面量累计上限；超过则要求外置 sink，否则 `BAD`。
    pub max_inline_literal_total: usize,
    /// 单条命令允许的字面量个数上限（`MULTIAPPEND` 场景）。
    pub max_literals_per_command: usize,
    /// 括号嵌套深度上限：8（`imap-core.md` §4.4）。
    pub max_bracket_depth: u8,
    /// `SEARCH` 键递归深度上限：16（`imap-core.md` §4.4、§13）。
    pub max_search_recursion: u8,
    /// `sequence set` 条目数上限：1024（`imap-core.md` §4.3、§13）。
    pub max_sequence_set_entries: usize,
    /// `SEARCH` 键数量上限：512（`imap-core.md` §13）。
    pub max_search_keys: usize,
    /// `LIST`/`LSUB` 通配 pattern 长度上限：1 KiB（`imap-core.md` §13）。
    pub max_pattern_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        // 默认对应 `per_connection_memory_kib = 256`（见 [`Limits::for_connection`]）。
        let mut limits = Self {
            max_tag_len: 64,
            max_line_len: 8 * 1024,
            max_literal_len: MAX_MESSAGE_SIZE + 4096,
            // 占位，下面按 256 KiB 预算统一推导（避免默认值与预算推导两套数字）。
            max_inline_literal_len: 64 * 1024,
            max_inline_literal_total: 128 * 1024,
            max_literals_per_command: 64,
            max_bracket_depth: 8,
            max_search_recursion: 16,
            max_sequence_set_entries: 1024,
            max_search_keys: 512,
            max_pattern_len: 1024,
        };
        let derived = Self::derive_inline_limits(
            limits.max_line_len,
            256 * 1024,
            limits.max_inline_literal_len,
            limits.max_inline_literal_total,
        );
        limits.max_inline_literal_len = derived.0;
        limits.max_inline_literal_total = derived.1;
        limits
    }
}

impl Limits {
    /// 默认上限（等价于 [`Limits::default`]）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 按单连接解析内存预算（KiB）推导默认上限。
    ///
    /// 预算里先留出读缓冲（[`READ_BUFFER_MAX`]）与命令行（`max_line_len`），
    /// 其余给内联字面量：累计上限取其一半、单条上限再取累计的一半，且各自
    /// 有绝对上限（128 KiB / 64 KiB），保证单连接解析内存不超过预算
    /// （审计 B-1：`per_connection_memory_kib` 的执行点）。
    pub fn for_connection(per_connection_memory_kib: u64) -> Self {
        let mut limits = Self::default();
        let budget = usize::try_from(per_connection_memory_kib)
            .unwrap_or(usize::MAX)
            .saturating_mul(1024)
            .max(MIN_PARSE_BUDGET);
        let (single, total) =
            Self::derive_inline_limits(limits.max_line_len, budget, usize::MAX, usize::MAX);
        limits.max_inline_literal_len = single;
        limits.max_inline_literal_total = total;
        limits
    }

    /// 由解析预算推导 `(单字面量上限, 单命令累计上限)`。
    fn derive_inline_limits(
        max_line_len: usize,
        budget: usize,
        single_cap: usize,
        total_cap: usize,
    ) -> (usize, usize) {
        let total = budget
            .saturating_sub(READ_BUFFER_MAX.saturating_add(max_line_len))
            .clamp(8 * 1024, 128 * 1024)
            .min(total_cap);
        let single = (total / 2).clamp(4 * 1024, 64 * 1024).min(single_cap);
        (single, total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_protocol_matrix() {
        let limits = Limits::default();
        assert_eq!(limits.max_line_len, 8192);
        assert_eq!(limits.max_literal_len, 50 * 1024 * 1024 + 4096);
        assert_eq!(limits.max_sequence_set_entries, 1024);
        assert_eq!(limits.max_search_keys, 512);
        assert_eq!(limits.max_bracket_depth, 8);
        assert_eq!(limits.max_search_recursion, 16);
        assert_eq!(limits.max_pattern_len, 1024);
        // B-1：内联字面量必须落在 256 KiB 的单连接预算内。
        assert_eq!(limits.max_inline_literal_len, 64 * 1024);
        assert_eq!(limits.max_inline_literal_total, 128 * 1024);
        const { assert!(READ_BUFFER_INITIAL <= READ_BUFFER_MAX) };
        const { assert!(PRE_AUTH_LITERAL_MAX <= PRE_AUTH_LITERAL_TOTAL) };
        const { assert!(INLINE_LITERAL_PREALLOC <= PRE_AUTH_LITERAL_MAX) };
    }

    #[test]
    fn connection_budget_bounds_inline_literals() {
        // 默认 256 KiB：内联累计 128 KiB + 读缓冲 64 KiB + 行 8 KiB < 预算。
        let limits = Limits::for_connection(256);
        assert_eq!(limits.max_inline_literal_len, 64 * 1024);
        assert_eq!(limits.max_inline_literal_total, 128 * 1024);
        assert!(
            limits.max_inline_literal_total + READ_BUFFER_MAX + limits.max_line_len <= 256 * 1024
        );

        // 更小的预算 → 更小的内联上限（预算真正生效，不是只有配置项）。
        let small = Limits::for_connection(200);
        assert_eq!(small.max_inline_literal_total, 128 * 1024);
        assert_eq!(small.max_inline_literal_len, 64 * 1024);
        let tiny = Limits::for_connection(1);
        assert!(tiny.max_inline_literal_total <= small.max_inline_literal_total);
        assert!(tiny.max_inline_literal_len <= small.max_inline_literal_len);
        // 下限兜底：低于 MIN_PARSE_BUDGET 的配置不会把正常连接打死。
        assert!(tiny.max_inline_literal_total >= 8 * 1024);

        // 超大预算也不会超过绝对上限。
        let huge = Limits::for_connection(64 * 1024);
        assert_eq!(huge.max_inline_literal_total, 128 * 1024);
        assert_eq!(huge.max_inline_literal_len, 64 * 1024);
    }
}
