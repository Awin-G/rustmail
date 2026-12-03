//! 自带域名（BYOD）的前后端契约类型（`docs/architecture/byod.md` §4）。
//!
//! 这些类型只承载**公开信息**：域名、状态、拒绝原因与待配置的 DNS 记录。
//! DKIM 私钥**永远不进这里**（`docs/architecture/byod.md` §5）；签名用的私钥只由
//! 二进制层的存储适配器在签名时读取。
//!
//! 状态机（`docs/architecture/byod.md` §3）：
//!
//! ```text
//! (新建) → pending_verify --TXT 校验--> pending_approval --管理员批准--> active
//!                                       └-----------管理员驳回----------> rejected
//! 任意未生效状态 --用户删除--> (删除，可重新提交)
//! ```
//!
//! `active` 之前该域**不收信、不允许发信**；`active` 是终态，用户不能自行删除
//! （需要下线时由管理员处理，避免"删了域名但出站队列还在用"）。

use serde::Serialize;

use crate::timefmt::Ts;

/// 自有域名状态（wire 值见 [`ByodStatus::as_str`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByodStatus {
    /// 新建后等待用户配置 DNS 并点"验证"。
    PendingVerify,
    /// TXT 校验通过，等待管理员审批。
    PendingApproval,
    /// 已生效：可收信、可用该域发信（独立 DKIM 密钥签名）。
    Active,
    /// 管理员驳回（附 `reject_reason`）。
    Rejected,
}

impl ByodStatus {
    /// wire 字符串（`docs/architecture/web-api.md` §3.10）。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingVerify => "pending_verify",
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Rejected => "rejected",
        }
    }

    /// 从存储/查询参数解析 wire 值（未知值返回 `None`）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending_verify" => Some(Self::PendingVerify),
            "pending_approval" => Some(Self::PendingApproval),
            "active" => Some(Self::Active),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// 是否已生效（收信 / 发信 / 签名都以 `active` 为唯一判据）。
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// 是否等待管理员审批。
    pub fn is_pending_approval(self) -> bool {
        matches!(self, Self::PendingApproval)
    }
}

impl Serialize for ByodStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// 一条待配置的 DNS 记录。
///
/// 与 `/api/me/dns-guide` 的 `DnsRecord` 保持同一形状（`type/name/value/priority/note`），
/// 前端可以复用同一套展示组件。`value = None` 表示当前取不到该值（例如服务器公网 IP
/// 未解析出来），前端应隐藏或提示"稍后刷新"。
#[derive(Debug, Clone, Serialize)]
pub struct ByodDnsRecord {
    /// `MX` / `TXT`。
    #[serde(rename = "type")]
    pub record_type: &'static str,
    /// 记录名（`@` 表示域顶点；其余为相对名，不含域后缀）。
    pub name: String,
    /// 记录值；`None` 表示当前取不到。
    pub value: Option<String>,
    /// MX 优先级。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// 给人看的用途说明。
    pub note: &'static str,
}

/// 自有域名（用户视图 + 管理员视图共用）。
#[derive(Debug, Clone, Serialize)]
pub struct ByodDomain {
    /// 不透明资源 ID（`d_<hex>`，≤64 字节）。
    pub id: String,
    /// 规范化后的域名（小写、无末尾点）。
    pub domain: String,
    /// 归属账号（用户视图里是自己的账号名；管理员视图里是被申请人）。
    pub username: String,
    /// 当前状态。
    pub status: ByodStatus,
    /// 管理员驳回原因（仅 `rejected` 时有值）。
    pub reject_reason: Option<String>,
    /// TXT 校验记录名（`<prefix>.<domain>`），前端展示"应配置的位置"。
    pub verify_name: String,
    /// TXT 校验值（随机 token；用户配置 DNS 用，非秘密）。
    pub verify_token: String,
    /// 是否已通过 TXT 校验（`pending_approval` / `active` 为 true）。
    pub verified: bool,
    /// 待配置/已配置的 DNS 记录（MX/SPF/DKIM/DMARC/verify TXT，见 [`byod_dns_records`]）。
    pub dns: Vec<ByodDnsRecord>,
    /// 创建时间。
    pub created_at: Ts,
    /// 最后状态变更时间。
    pub updated_at: Ts,
}

impl ByodDomain {
    /// 是否已通过 TXT 校验（由状态推导，存储层不额外存"校验时间"）。
    pub fn verified_for(status: ByodStatus) -> bool {
        matches!(status, ByodStatus::PendingApproval | ByodStatus::Active)
    }
}

/// 构造 DNS 记录所需的**服务端事实**（由二进制层从配置/启动期解析结果注入）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ByodDnsContext {
    /// 收信主机名（MX 目标，即 `server.hostname`）。
    pub mx_host: String,
    /// 服务器公网 IPv4（SPF `ip4:`）；取不到时 SPF 行 `value = None`。
    pub spf_ip: Option<String>,
    /// DKIM selector（`<selector>._domainkey.<domain>`）。
    pub selector: String,
    /// 验证 TXT 前缀（`<prefix>.<domain>`）。
    pub verify_prefix: String,
}

impl Default for ByodDnsContext {
    fn default() -> Self {
        Self {
            mx_host: String::new(),
            spf_ip: None,
            selector: "byod".to_string(),
            verify_prefix: "_rustmail-verify".to_string(),
        }
    }
}

/// 生成用户需要配置的 5 条 DNS 记录（MX / SPF / DKIM / DMARC / verify TXT）。
///
/// 是**纯函数**：同样的输入永远得到同样的输出，便于前端与测试对齐
/// （`docs/architecture/byod.md` §4.2）。
pub fn byod_dns_records(
    domain: &str,
    verify_token: &str,
    dkim_public_b64: &str,
    ctx: &ByodDnsContext,
) -> Vec<ByodDnsRecord> {
    let host = ctx.mx_host.trim().trim_end_matches('.');
    let selector = ctx.selector.trim().trim_end_matches('.');
    vec![
        ByodDnsRecord {
            record_type: "MX",
            name: "@".to_string(),
            // MX 目标必须是 FQDN（末尾点），否则部分解析器会补搜索域。
            value: (!host.is_empty()).then(|| format!("{host}.")),
            priority: Some(10),
            note: "收信：指向 rustmail 服务器（证书仍只覆盖 mail 主机名）",
        },
        ByodDnsRecord {
            record_type: "TXT",
            name: "@".to_string(),
            value: ctx
                .spf_ip
                .as_deref()
                .map(|ip| format!("v=spf1 ip4:{ip} -all")),
            priority: None,
            note: "SPF：只允许 rustmail 服务器代为发信",
        },
        ByodDnsRecord {
            record_type: "TXT",
            name: format!("{selector}._domainkey"),
            value: Some(format!("v=DKIM1; k=rsa; p={dkim_public_b64}")),
            priority: None,
            note: "DKIM：该域独立的 2048 位密钥（公钥，私钥只存服务端）",
        },
        ByodDnsRecord {
            record_type: "TXT",
            name: "_dmarc".to_string(),
            value: Some(format!("v=DMARC1; p=none; rua=mailto:postmaster@{domain}")),
            priority: None,
            note: "DMARC：先观察（p=none），域名生效后可按需收紧",
        },
        ByodDnsRecord {
            record_type: "TXT",
            name: ctx.verify_prefix.trim().to_string(),
            value: Some(verify_token.to_string()),
            priority: None,
            note: "所有权验证：点“验证”前必须已生效",
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ByodDnsContext {
        ByodDnsContext {
            mx_host: "mail.example.com".to_string(),
            spf_ip: Some("192.0.2.10".to_string()),
            selector: "byod".to_string(),
            verify_prefix: "_rustmail-verify".to_string(),
        }
    }

    #[test]
    fn dns_records_cover_mx_spf_dkim_dmarc_and_verify() {
        let records = byod_dns_records("example.org", "tok123", "AAA", &ctx());
        let types: Vec<&str> = records.iter().map(|r| r.record_type).collect();
        assert_eq!(types, vec!["MX", "TXT", "TXT", "TXT", "TXT"]);
        assert_eq!(records[0].value.as_deref(), Some("mail.example.com."));
        assert_eq!(records[0].priority, Some(10));
        assert_eq!(
            records[1].value.as_deref(),
            Some("v=spf1 ip4:192.0.2.10 -all")
        );
        assert_eq!(records[2].name, "byod._domainkey");
        assert_eq!(records[2].value.as_deref(), Some("v=DKIM1; k=rsa; p=AAA"));
        assert_eq!(records[3].name, "_dmarc");
        assert!(
            records[3]
                .value
                .as_deref()
                .is_some_and(|v| v.starts_with("v=DMARC1; p=none")),
            "DMARC 默认只观察"
        );
        assert_eq!(records[4].name, "_rustmail-verify");
        assert_eq!(records[4].value.as_deref(), Some("tok123"));
    }

    #[test]
    fn missing_public_ip_hides_spf_value() {
        let mut ctx = ctx();
        ctx.spf_ip = None;
        let records = byod_dns_records("example.org", "tok", "AAA", &ctx);
        assert_eq!(records[1].value, None);
        // 其他记录不受影响。
        assert!(records[0].value.is_some());
        assert!(records[4].value.is_some());
    }

    #[test]
    fn status_wire_values_round_trip() {
        for status in [
            ByodStatus::PendingVerify,
            ByodStatus::PendingApproval,
            ByodStatus::Active,
            ByodStatus::Rejected,
        ] {
            assert_eq!(ByodStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(ByodStatus::parse("bogus"), None);
        assert!(ByodStatus::Active.is_active());
        assert!(!ByodStatus::PendingApproval.is_active());
        assert!(ByodStatus::PendingApproval.is_pending_approval());
        assert!(ByodDomain::verified_for(ByodStatus::PendingApproval));
        assert!(!ByodDomain::verified_for(ByodStatus::PendingVerify));
    }

    #[test]
    fn domain_serializes_without_private_material() {
        let domain = ByodDomain {
            id: "d_1".into(),
            domain: "example.org".into(),
            username: "alice".into(),
            status: ByodStatus::Active,
            reject_reason: None,
            verify_name: "_rustmail-verify.example.org".into(),
            verify_token: "tok".into(),
            verified: true,
            dns: byod_dns_records("example.org", "tok", "AAA", &ctx()),
            created_at: Ts(1),
            updated_at: Ts(2),
        };
        let json = serde_json::to_string(&domain).unwrap();
        assert!(json.contains("\"status\":\"active\""));
        assert!(json.contains("\"type\":\"MX\""));
        assert!(
            !json.to_lowercase().contains("private"),
            "响应里不允许出现私钥字段: {json}"
        );
    }
}
