//! 分帧状态机：字节流 → [`Frame`]（命令行文本 + 字面量片段）。
//!
//! 契约（供网络层驱动，`imap-core.md` §14.3）：
//! 1. 调用方把读到的字节追加进自己的 `BytesMut`，然后调用 [`Framing::advance`]；
//!    本模块只做 `split_to`，**不持有整包缓冲**，也不替调用方分配读缓冲；
//! 2. [`FramingEvent::NeedMore`] 的 `want` 表示"还需多少字节才能推进"：
//!    行阶段为 1，字面量阶段为**剩余字面量字节数**（网络层应按
//!    [`crate::limits::READ_BUFFER_MAX`] 分块读取，不要一次 reserve 50 MiB）；
//! 3. 同步字面量返回 [`FramingEvent::Continuation`]，调用方必须先发
//!    `+ Ready for literal data` 再继续 `advance`；`{n+}`（LITERAL+，RFC 2088 §3）
//!    不发 continuation；
//! 4. 一条命令可含多个字面量：字面量结束后继续在**同一条命令行**上解析（A10）。
//!
//! 内存纪律：命令行缓冲上限 [`Limits::max_line_len`]（8 KiB）；字面量按
//! 内联阈值与单命令累计上限决定内联还是外置（`Segment::External`），
//! 外置字面量边收边写 sink，不在内存里攒整封邮件。
//!
//! 认证阶段（审计 B-1/B-2）：未认证时只接受 [`PRE_AUTH_LITERAL_MAX`] 以内的小内联
//! 字面量；外置 sink 只在认证后由会话注册，且注册前先经 [`LiteralSink::check`] 预检
//! （命令语义 / APPEND 上限 / 全局磁盘预算），拒绝发生在创建文件之前。

use bytes::{Buf, Bytes, BytesMut};

use crate::ast::SinkId;
use crate::error::ParseError;
use crate::limits::{
    INLINE_LITERAL_PREALLOC, Limits, PRE_AUTH_LITERAL_MAX, PRE_AUTH_LITERAL_TOTAL,
};

/// 命令里的一个字面量片段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiteralFragment {
    /// 内联字面量（已完整收齐）。
    Inline(Bytes),
    /// 外置字面量：字节已流式写入 `sink`，`Frame` 只保留占位。
    External { sink: SinkId, len: u64 },
}

/// 一条完整命令的原始分帧结果（未做语法解析）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// 命令行文本（不含 CRLF；多个字面量头按原文保留在文本中）。
    pub line: Bytes,
    /// 按出现顺序排列的字面量片段。
    pub literals: Vec<LiteralFragment>,
}

impl Frame {
    pub fn literal_count(&self) -> usize {
        self.literals.len()
    }

    /// 本帧内联字节总量（内存记账用）。
    pub fn inline_bytes(&self) -> usize {
        self.literals
            .iter()
            .map(|literal| match literal {
                LiteralFragment::Inline(bytes) => bytes.len(),
                LiteralFragment::External { .. } => 0,
            })
            .sum()
    }
}

/// 大字面量外置写入器（M3 网络层实现：写入 Maildir `tmp/` 文件）。
pub trait LiteralSink: Send + Sync {
    fn sink_id(&self) -> SinkId;
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<()>;

    /// 外置落盘前的预检（**读字面量字节、创建临时文件之前**调用）。
    ///
    /// `line` 是已分帧的命令行前缀（含 `{n}` 头之前的命令名），实现方据此判断
    /// 命令语义（例如只允许 `APPEND`）并预留磁盘预算。返回 `Err(limit)` 表示
    /// 拒绝，`limit` 用于诊断（协议应答统一是 `NO [TOOBIG]` + 断开）。
    ///
    /// 默认实现不拒绝，便于解析器单测注入简单 sink。
    fn check(&mut self, line: &[u8], len: u64) -> Result<(), u64> {
        let _ = (line, len);
        Ok(())
    }
}

/// [`Framing::advance`] 的返回值。
#[derive(Debug)]
pub enum FramingEvent {
    /// 需要更多字节；`want` 为建议最小追加量（行阶段 1；字面量阶段为剩余字节数）。
    NeedMore { want: usize },
    /// 同步字面量：必须发 `+ Ready for literal data`（RFC 3501 §4.3），随后继续。
    Continuation { len: u64 },
    /// 一条命令分帧完成。
    Complete(Frame),
}

/// 分帧状态机的两个大状态（`imap-core.md` §14.3：Idle/InLine → InLiteral → InLine）。
enum State {
    Line,
    Literal(LiteralState),
}

struct LiteralState {
    len: u64,
    remaining: u64,
    inline: Option<BytesMut>,
    sink: Option<Box<dyn LiteralSink>>,
    sink_id: SinkId,
}

/// 分帧状态机。
pub struct Framing {
    limits: Limits,
    literal_plus: bool,
    line: BytesMut,
    scan_from: usize,
    literals: Vec<LiteralFragment>,
    inline_total: usize,
    spill: Option<Box<dyn LiteralSink>>,
    state: State,
    /// 最近一次识别到的字面量头在命令行中的结束位置。
    ///
    /// 字面量结束后会继续在同一条命令行上解析（A10），最终 CRLF 时行尾仍是
    /// 同一个 `{n}` 文本；用该位置区分"已消费的字面量头"与"新的字面量头"。
    literal_header_end: Option<usize>,
    /// 当前半行是否出现过 `{`（可能是 `{n}` 字面量头）。
    ///
    /// 超长行被拒绝后，会话层要判断"丢弃到 CRLF 再继续"是否安全：只有整行
    /// 不含 `{` 时才**不可能**跟着字面量数据，重同步才不会把字面量字节当成下一条命令。
    /// 该标志在字节真正进入行缓冲之前就置位（见 [`Framing::append_line_bytes`]），
    /// 所以即使某个批次因为超限被整块丢弃，`{` 仍会被记下。
    saw_brace: bool,
    /// 连接是否已认证（审计 B-1：未认证阶段只接受很小的内联字面量）。
    ///
    /// 由会话层在认证成功时置位；`STARTTLS` 重建 `Framing` 后回到未认证。
    authenticated: bool,
}

impl Framing {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            literal_plus: false,
            line: BytesMut::new(),
            scan_from: 0,
            literals: Vec::new(),
            inline_total: 0,
            spill: None,
            state: State::Line,
            literal_header_end: None,
            saw_brace: false,
            authenticated: false,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// 标记连接认证状态（审计 B-1：未认证阶段只允许小内联字面量）。
    pub fn set_authenticated(&mut self, authenticated: bool) {
        self.authenticated = authenticated;
    }

    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// `LITERAL+`（RFC 2088 §3）协商结果；未协商时 `{n+}` 一律 `BAD`。
    pub fn set_literal_plus(&mut self, enabled: bool) {
        self.literal_plus = enabled;
    }

    pub fn literal_plus(&self) -> bool {
        self.literal_plus
    }

    /// 注册下一个大字面量的外置写入器（每条命令至多一个；`APPEND` 用）。
    pub fn set_spill_sink(&mut self, sink: Box<dyn LiteralSink>) {
        self.spill = Some(sink);
    }

    /// 当前已缓冲字节（命令行 + 内联字面量），用于连接级内存记账。
    pub fn buffered_bytes(&self) -> usize {
        self.line.len().saturating_add(self.inline_total)
    }

    /// 当前已**分配容量**（命令行 + 内联字面量），用于断言"预分配有界"。
    ///
    /// 与 [`Framing::buffered_bytes`] 的区别：声明 64 KiB 字面量但还没收到字节时，
    /// `buffered_bytes` 已经计入声明长度（记账），而 `buffered_capacity` 只反映
    /// 真实分配（[`INLINE_LITERAL_PREALLOC`] 起步）。
    pub fn buffered_capacity(&self) -> usize {
        let literal_capacity = match &self.state {
            State::Literal(state) => state.inline.as_ref().map_or(0, BytesMut::capacity),
            State::Line => 0,
        };
        self.line.capacity().saturating_add(literal_capacity)
    }

    /// 当前尚未完成的那条命令行已缓冲的字节（不含 CRLF，不含字面量内容）。
    ///
    /// 分帧错误时网络层用它做两件事：回显客户端的 `tag`（`RFC 3501 §4.1`），
    /// 以及判断超长行里是否出现过 `{`（决定能否安全重同步，见
    /// [`Framing::abandon_line`]）。
    pub fn pending_line(&self) -> &[u8] {
        &self.line
    }

    /// 放弃当前未完成的行（分帧错误后调用），返回该半行是否出现过 `{`。
    ///
    /// 复位到干净的行阶段：半行文本、已收字面量片段与字面量/行尾状态全部丢弃。
    /// 调用方要么随后重同步到 CRLF 继续，要么发 `* BYE` 断开——两种情况下这份
    /// 半完成的命令都不再有用。
    pub fn abandon_line(&mut self) -> bool {
        let saw_brace = self.saw_brace;
        self.line.clear();
        self.literals.clear();
        self.scan_from = 0;
        self.literal_header_end = None;
        self.inline_total = 0;
        self.saw_brace = false;
        self.state = State::Line;
        saw_brace
    }

    /// 推进分帧。返回 [`FramingEvent::Complete`] 后状态机自动复位，可继续处理下一条命令。
    pub fn advance(&mut self, buf: &mut BytesMut) -> Result<FramingEvent, ParseError> {
        loop {
            if matches!(self.state, State::Literal(_)) {
                let State::Literal(state) = std::mem::replace(&mut self.state, State::Line) else {
                    unreachable!("状态已由 matches! 判定为 Literal");
                };
                match self.pump_literal(state, buf)? {
                    LiteralOutcome::Done(fragment) => {
                        self.literals.push(fragment);
                        continue;
                    }
                    LiteralOutcome::Pending(state) => {
                        let want = usize::try_from(state.remaining).unwrap_or(usize::MAX);
                        self.state = State::Literal(state);
                        return Ok(FramingEvent::NeedMore { want });
                    }
                }
            }
            match self.pump_line(buf)? {
                LineOutcome::NeedMore { want } => return Ok(FramingEvent::NeedMore { want }),
                LineOutcome::Continuation { len, state } => {
                    self.state = state;
                    return Ok(FramingEvent::Continuation { len });
                }
                LineOutcome::LiteralPending(state) => {
                    self.state = state;
                }
                LineOutcome::Complete(frame) => return Ok(FramingEvent::Complete(frame)),
            }
        }
    }

    fn pump_literal(
        &mut self,
        mut state: LiteralState,
        buf: &mut BytesMut,
    ) -> Result<LiteralOutcome, ParseError> {
        while state.remaining > 0 {
            if buf.is_empty() {
                return Ok(LiteralOutcome::Pending(state));
            }
            let take = state.remaining.min(buf.len() as u64) as usize;
            let chunk = buf.split_to(take);
            state.remaining -= take as u64;
            if let Some(inline) = state.inline.as_mut() {
                inline.extend_from_slice(&chunk);
            } else if let Some(sink) = state.sink.as_mut() {
                sink.write(&chunk).map_err(|error| ParseError::SinkWrite {
                    message: error.to_string(),
                })?;
            }
            // 既无 inline 也无 sink：外置 DISCARD，字节直接丢弃。
        }
        let fragment = match state.inline {
            Some(inline) => LiteralFragment::Inline(inline.freeze()),
            None => LiteralFragment::External {
                sink: state.sink_id,
                len: state.len,
            },
        };
        Ok(LiteralOutcome::Done(fragment))
    }

    fn pump_line(&mut self, buf: &mut BytesMut) -> Result<LineOutcome, ParseError> {
        // 1) 跨批次遗留的孤立 CR：只等一个字节判断是否 CRLF。
        if self.scan_from < self.line.len() {
            if buf.is_empty() {
                return Ok(LineOutcome::NeedMore { want: 1 });
            }
            if buf[0] != b'\n' {
                return Err(ParseError::BareCr);
            }
            buf.advance(1);
            let end = self.scan_from;
            return self.finish_line(end);
        }
        // 2) 在本批字节里找行结束符。
        let Some(index) = buf.iter().position(|byte| *byte == b'\r' || *byte == b'\n') else {
            self.append_line_bytes(buf.as_ref())?;
            buf.clear();
            // 已扫描到行尾（当前无 CR/LF），后续批次从新位置继续扫描。
            self.scan_from = self.line.len();
            return Ok(LineOutcome::NeedMore { want: 1 });
        };
        if index > 0 {
            let head = buf.split_to(index);
            self.append_line_bytes(&head)?;
        }
        match buf[0] {
            // 前面没有 CR 的 LF：协议错误（RFC 3501 §2.1）。
            b'\n' => Err(ParseError::BareLf),
            b'\r' => {
                if buf.len() >= 2 {
                    if buf[1] != b'\n' {
                        return Err(ParseError::BareCr);
                    }
                    buf.advance(2);
                    let end = self.line.len();
                    self.finish_line(end)
                } else {
                    buf.advance(1);
                    self.append_line_bytes(b"\r")?;
                    self.scan_from = self.line.len().saturating_sub(1);
                    Ok(LineOutcome::NeedMore { want: 1 })
                }
            }
            _ => unreachable!("position 只定位 CR/LF"),
        }
    }

    fn append_line_bytes(&mut self, bytes: &[u8]) -> Result<(), ParseError> {
        // 先记账 `{`：即使本批次因超限被整块丢弃，也仍然能判断"是否可能有字面量"。
        if !self.saw_brace && bytes.contains(&b'{') {
            self.saw_brace = true;
        }
        let total = self.line.len().saturating_add(bytes.len());
        if total > self.limits.max_line_len {
            return Err(ParseError::LineTooLong {
                len: total,
                limit: self.limits.max_line_len,
            });
        }
        self.line.extend_from_slice(bytes);
        Ok(())
    }

    fn finish_line(&mut self, end: usize) -> Result<LineOutcome, ParseError> {
        let end = end.min(self.line.len());
        // 截断掉可能残留的结尾 CR。
        self.line.truncate(end);
        // 行尾没有新增文本时，结尾的 `{n}` 是已被消费的字面量头（不是新字面量）。
        let header = if self.literal_header_end == Some(end) {
            None
        } else {
            detect_literal_header(&self.line, &self.limits)?
        };
        let Some(header) = header else {
            // 一条命令结束：交出命令行缓冲并复位状态，等待下一条命令。
            self.scan_from = 0;
            self.inline_total = 0;
            self.literal_header_end = None;
            self.saw_brace = false;
            let line = std::mem::take(&mut self.line).freeze();
            let literals = std::mem::take(&mut self.literals);
            return Ok(LineOutcome::Complete(Frame { line, literals }));
        };
        // 字面量头留在命令行文本里（解析器会按出现顺序取字面量片段）。
        self.literal_header_end = Some(self.line.len());
        // 行尾 `{n}` 已由字面量状态机接管，不再算"半行里未处理的 `{`"。
        self.saw_brace = false;
        self.scan_from = self.line.len();
        let state = self.begin_literal(header)?;
        if header.non_sync {
            Ok(LineOutcome::LiteralPending(state))
        } else {
            Ok(LineOutcome::Continuation {
                len: header.len,
                state,
            })
        }
    }

    fn begin_literal(&mut self, header: LiteralHeader) -> Result<State, ParseError> {
        if header.non_sync && !self.literal_plus {
            return Err(ParseError::LiteralPlusNotAllowed);
        }
        let inline_len = usize::try_from(header.len).unwrap_or(usize::MAX);
        // 未认证阶段（审计 B-1）：只接受很小的内联字面量。
        //
        // 未认证命令里唯一会用字面量的是 `LOGIN`（用户名/口令），8 KiB 足够；
        // 超限时在读取任何字节、分配任何缓冲之前拒绝（`NO [TOOBIG]` + 断开）。
        if !self.authenticated {
            let single_limit = PRE_AUTH_LITERAL_MAX.min(self.limits.max_inline_literal_len);
            let total_limit = PRE_AUTH_LITERAL_TOTAL.min(self.limits.max_inline_literal_total);
            let next_total = self.inline_total.saturating_add(inline_len);
            if inline_len > single_limit || next_total > total_limit {
                return Err(ParseError::LiteralRejected {
                    len: header.len,
                    limit: single_limit.min(total_limit) as u64,
                });
            }
        }
        let fits_total = self
            .inline_total
            .checked_add(inline_len)
            .is_some_and(|total| total <= self.limits.max_inline_literal_total);
        if inline_len <= self.limits.max_inline_literal_len && fits_total {
            self.inline_total += inline_len;
            Ok(State::Literal(LiteralState {
                len: header.len,
                remaining: header.len,
                // B-1：预分配有界——只按 4 KiB 起步，收到多少增长多少，
                // 绝不按 `{n}` 声明的长度一次性 `with_capacity(n)`。
                inline: Some(BytesMut::with_capacity(
                    inline_len.min(INLINE_LITERAL_PREALLOC),
                )),
                sink: None,
                sink_id: SinkId::DISCARD,
            }))
        } else {
            // 外置落盘（B-2）：先做命令语义 + APPEND 上限 + 全局磁盘预算预检；
            // 拒绝发生在创建临时文件、写入任何字节之前。
            let Some(sink) = self.spill.as_mut() else {
                return Err(ParseError::InlineLiteralBudgetExceeded {
                    limit: self.limits.max_inline_literal_total,
                });
            };
            if let Err(limit) = sink.check(self.line.as_ref(), header.len) {
                return Err(ParseError::LiteralRejected {
                    len: header.len,
                    limit,
                });
            }
            let Some(sink) = self.spill.take() else {
                unreachable!("外置 sink 刚通过预检");
            };
            let sink_id = sink.sink_id();
            Ok(State::Literal(LiteralState {
                len: header.len,
                remaining: header.len,
                inline: None,
                sink: Some(sink),
                sink_id,
            }))
        }
    }
}

enum LiteralOutcome {
    Done(LiteralFragment),
    Pending(LiteralState),
}

enum LineOutcome {
    NeedMore { want: usize },
    Continuation { len: u64, state: State },
    LiteralPending(State),
    Complete(Frame),
}

/// 检测行尾的字面量头 `{n}` / `{n+}`（`imap-core.md` §14.3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiteralHeader {
    len: u64,
    non_sync: bool,
}

fn detect_literal_header(
    line: &[u8],
    limits: &Limits,
) -> Result<Option<LiteralHeader>, ParseError> {
    let Some(brace) = line.iter().rposition(|byte| *byte == b'{') else {
        return Ok(None);
    };
    let tail = &line[brace + 1..];
    if tail.last() != Some(&b'}') {
        return Ok(None);
    }
    let inner = &tail[..tail.len() - 1];
    let (digits, non_sync) = if inner.last() == Some(&b'+') {
        (&inner[..inner.len() - 1], true)
    } else {
        (inner, false)
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }
    // `~{n}` 是 literal8（RFC 3516），MVP 未声明 BINARY → BAD（不按 atom 处理）。
    if brace > 0 && line[brace - 1] == b'~' {
        return Err(ParseError::Literal8NotAllowed);
    }
    let mut len: u64 = 0;
    for digit in digits {
        len = len
            .saturating_mul(10)
            .saturating_add(u64::from(digit - b'0'));
        // 先比较上限、后分配：防止 `{99999999999}` 触发内存分配。
        if len > limits.max_literal_len {
            return Err(ParseError::LiteralTooBig {
                len,
                limit: limits.max_literal_len,
            });
        }
    }
    Ok(Some(LiteralHeader { len, non_sync }))
}
