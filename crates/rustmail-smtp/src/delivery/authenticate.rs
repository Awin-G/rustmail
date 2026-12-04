//! end-of-data 认证与出站签名（`docs/protocol/mail-security.md` §0.1 / §0.5）。
//!
//! 时序（落盘之后、本地投递/入队之前）：
//!
//! ```text
//! 读 spool 文件 → DKIM 验签 → DMARC 评估
//!   ├─ dmarc_enforce && p=reject → Err(DmarcRejected)（550 5.7.1，文件由调用方删除）
//!   └─ 生成前缀：Authentication-Results → Received-SPF（两者整体插到已有 Received: 之前）
//! 外发目标存在时 → 按信封发件域匹配 mailauth.dkim_keys → DKIM 签名（签名头在文件最上方）
//! 原子重写 spool 文件（同目录 tmp + rename）→ 调用方继续投递/入队
//! ```
//!
//! 内存：验签 API 需要完整字节流（`DkimVerifier::verify(&[u8])`），因此这里把已限长
//! （≤ `limits.max_message_size`）的 spool 文件一次性读入；未启用认证时**完全不读**，
//! 既有路径的行为与内存占用不变。

use std::io::Write as _;
use std::path::Path;

use rustmail_mailauth::DmarcAction;

use crate::error::SmtpError;
use crate::mailauth::{MailAuth, SpfResult};

/// 认证/签名后的处理结论。
#[derive(Debug, Default)]
pub(super) struct EndOfData {
    /// `Some` = spool 文件需要替换成这份内容；`None` = 内容不变。
    pub content: Option<Vec<u8>>,
    /// 是否成功加上了出站 DKIM 签名。
    pub signed: bool,
}

/// end-of-data 的输入（全部来自会话/事务，不来自邮件内容）。
pub(super) struct EndOfDataInput<'a> {
    pub mailauth: Option<&'a MailAuth>,
    /// 本站 canonical 主机名，作为 `Authentication-Results` 的 authserv-id。
    pub authserv_id: &'a str,
    /// 是否 25 入站角色（只有入站才做 DKIM/DMARC 与头前插）。
    pub inbound: bool,
    /// 是否有外部收件人（决定要不要签名并入队）。
    pub has_external_targets: bool,
    /// 信封发件人（addr-spec），用于匹配 `mailauth.dkim_keys`。
    pub envelope_from: Option<&'a str>,
    pub spf: Option<&'a SpfResult>,
    pub raw: &'a [u8],
    pub now: i64,
}

/// 执行 end-of-data 认证与（可选）出站签名。
///
/// `inbound` 为 `true` 时（25 端口）才做 DKIM/DMARC 与头前插；587/465 提交会话只签名
/// （`docs/protocol/mail-security.md` §0.3 明确提交会话不跑 DMARC 策略）。
pub(super) async fn authenticate_and_sign(
    input: EndOfDataInput<'_>,
) -> Result<EndOfData, SmtpError> {
    let EndOfDataInput {
        mailauth,
        authserv_id,
        inbound,
        has_external_targets,
        envelope_from,
        spf,
        raw,
        now,
    } = input;
    let Some(mailauth) = mailauth.filter(|auth| auth.enabled()) else {
        return Ok(EndOfData::default());
    };

    let mut prefix = String::new();
    if inbound {
        let report = mailauth.authenticate(raw, spf, authserv_id, now).await;
        if matches!(report.dmarc_action(), Some(DmarcAction::Reject)) && mailauth.dmarc_enforce() {
            let from_domain = report
                .dmarc
                .as_ref()
                .and_then(|dmarc| dmarc.from_domain.clone())
                .unwrap_or_default();
            tracing::warn!(
                event = "dmarc_rejected",
                from_domain = %from_domain,
                "DMARC p=reject 命中，end-of-data 后拒绝（550 5.7.1）"
            );
            return Err(SmtpError::DmarcRejected(from_domain));
        }
        prefix = report.header_prefix;
    }

    // 先拼前缀再签名：`DKIM-Signature` 会落在头部块最上方，且签名时已包含本站新增的
    // trace 头之外的所有内容（`h=` 列表由 mailauth 的默认值决定）。
    let with_prefix: Option<Vec<u8>> = if prefix.is_empty() {
        None
    } else {
        let mut buffer = Vec::with_capacity(prefix.len() + raw.len());
        buffer.extend_from_slice(prefix.as_bytes());
        buffer.extend_from_slice(raw);
        Some(buffer)
    };
    let mut signed = false;
    let mut content = with_prefix;
    if has_external_targets {
        // 自有域名（BYOD）：签名前把该域的密钥读进缓存（`spawn_blocking`，非阻塞 worker）。
        // 未接线/静态密钥已覆盖时是 O(1) no-op。
        mailauth.warm_signer(envelope_from).await;
        let to_sign: &[u8] = content.as_deref().unwrap_or(raw);
        if let Some(signed_bytes) = mailauth.sign(to_sign, envelope_from) {
            content = Some(signed_bytes);
            signed = true;
        }
    }

    Ok(EndOfData { content, signed })
}

/// 读取 spool 文件（阻塞；调用方放进 `spawn_blocking`）。
pub(super) fn read_spool_file(path: &Path) -> std::io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// 原子替换 spool 文件：同目录写 `<id>.auth.tmp` → `fsync` → `rename`。
///
/// 阻塞；调用方放进 `spawn_blocking`。同目录 rename 保证读者要么看到旧内容、要么看到新内容。
pub(super) fn rewrite_spool_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("auth.tmp");
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
