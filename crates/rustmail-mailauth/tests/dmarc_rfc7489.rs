//! RFC 7489 协议级测试：对齐矩阵、策略（none/quarantine/reject）、`pct`、`sp`、
//! 组织域回退、记录异常与 DNS 失败。

use rustmail_mailauth::dns::{DnsError, MockResolver};
use rustmail_mailauth::message::{FromError, ParsedMessage};
use rustmail_mailauth::{
    DkimAlgorithm, DkimResult, DkimVerdict, DmarcDisposition, DmarcEvaluator, DmarcProblem,
    DmarcVerdict, SpfIdentity, SpfResult, SpfVerdict,
};

const NOW: i64 = 1_800_000_000;

fn message(from: &str, message_id: &str) -> Vec<u8> {
    format!("From: {from}\r\nMessage-ID: <{message_id}>\r\nSubject: hi\r\n\r\nbody\r\n")
        .into_bytes()
}

fn spf(domain: &str, verdict: SpfVerdict) -> SpfResult {
    SpfResult {
        result: verdict,
        identity: SpfIdentity::MailFrom,
        domain: domain.to_string(),
        sender: format!("bounce@{domain}"),
        helo: "mx.example.net".to_string(),
        client_ip: "192.0.2.10".parse().unwrap(),
        receiver: "mail.example.org".to_string(),
        mechanism: None,
        qualifier: None,
        exp_text: None,
        dns_queries_used: 0,
        void_lookups_used: 0,
        elapsed_ms: 0,
        problem: None,
    }
}

fn dkim(domain: &str, verdict: DkimVerdict) -> DkimResult {
    DkimResult {
        verdict,
        domain: Some(domain.to_string()),
        selector: Some("default".to_string()),
        identity: Some(format!("@{domain}")),
        algorithm: Some(DkimAlgorithm::RsaSha256),
        c14n: None,
        signed_headers: vec!["from".to_string(), "subject".to_string()],
        body_length: None,
        key_bits: Some(2048),
        header_index: 1,
        failure: None,
    }
}

fn no_dkim() -> Vec<DkimResult> {
    Vec::new()
}

async fn evaluate(
    resolver: &MockResolver,
    raw: &[u8],
    spf_result: Option<&SpfResult>,
    dkim_results: &[DkimResult],
) -> rustmail_mailauth::DmarcResult {
    let parsed = ParsedMessage::parse(raw).expect("测试邮件必须可解析");
    DmarcEvaluator::new(resolver)
        .evaluate(&parsed, spf_result, dkim_results, NOW)
        .await
}

fn reject_resolver(from_domain: &str) -> MockResolver {
    let resolver = MockResolver::new();
    resolver.set_txt(
        &format!("_dmarc.{from_domain}"),
        "v=DMARC1; p=reject; rua=mailto:agg@example.org",
    );
    resolver
}

#[tokio::test]
async fn aligned_spf_pass_is_dmarc_pass() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m1@example.org");
    let spf_pass = spf("example.org", SpfVerdict::Pass);
    let result = evaluate(&resolver, &raw, Some(&spf_pass), &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Pass);
    assert_eq!(result.aligned_spf, Some(SpfIdentity::MailFrom));
    assert_eq!(result.disposition, DmarcDisposition::None);
    assert_eq!(result.from_domain.as_deref(), Some("example.org"));
}

#[tokio::test]
async fn spf_pass_on_unrelated_domain_is_alignment_failure() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m2@example.org");
    let spf_pass = spf("bounce.example.net", SpfVerdict::Pass);
    let result = evaluate(&resolver, &raw, Some(&spf_pass), &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.disposition, DmarcDisposition::Reject);
    assert!(result.aligned_spf.is_none());
}

#[tokio::test]
async fn aligned_dkim_pass_relaxed_covers_subdomain() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m3@example.org");
    let dkim_pass = dkim("mail.example.org", DkimVerdict::Pass);
    let result = evaluate(&resolver, &raw, None, std::slice::from_ref(&dkim_pass)).await;
    assert_eq!(result.verdict, DmarcVerdict::Pass, "{result:?}");
    assert_eq!(result.aligned_dkim, Some(0));
}

#[tokio::test]
async fn strict_adkim_requires_exact_domain() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=reject; adkim=s; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m4@example.org");
    let dkim_pass = dkim("mail.example.org", DkimVerdict::Pass);
    let result = evaluate(&resolver, &raw, None, std::slice::from_ref(&dkim_pass)).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.disposition, DmarcDisposition::Reject);
}

#[tokio::test]
async fn dkim_policy_verdict_does_not_count_as_alignment() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m5@example.org");
    let dkim_policy = dkim("example.org", DkimVerdict::Policy);
    let result = evaluate(&resolver, &raw, None, std::slice::from_ref(&dkim_policy)).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail, "l=/短钥不得参与对齐");
}

#[tokio::test]
async fn policy_none_keeps_message_but_marks_fail() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=none; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m6@example.org");
    let spf_fail = spf("bounce.example.net", SpfVerdict::Fail);
    let result = evaluate(&resolver, &raw, Some(&spf_fail), &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.disposition, DmarcDisposition::None);
}

#[tokio::test]
async fn policy_quarantine_maps_to_junk() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=quarantine; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m7@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.disposition, DmarcDisposition::Quarantine);
    assert_eq!(
        result.action(),
        rustmail_mailauth::dmarc::DmarcAction::Quarantine
    );
}

#[tokio::test]
async fn pct_zero_disables_enforcement_but_keeps_fail_verdict() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=reject; pct=0; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m8@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.pct_selected, Some(false));
    assert_eq!(result.disposition, DmarcDisposition::None);
}

#[tokio::test]
async fn pct_hundred_always_enforces() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m9@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.pct_selected, Some(true));
    assert_eq!(result.disposition, DmarcDisposition::Reject);
}

#[tokio::test]
async fn pct_sampling_is_deterministic_across_runs() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=quarantine; pct=50; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "same-id@example.org");
    let first = evaluate(&resolver, &raw, None, &no_dkim()).await;
    let second = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(first.pct_selected, second.pct_selected);
    assert_eq!(first.disposition, second.disposition);
}

#[tokio::test]
async fn org_domain_fallback_discovers_policy_at_parent() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.co.uk",
        "v=DMARC1; p=reject; rua=mailto:agg@example.co.uk",
    );
    let raw = message("alice@a.b.example.co.uk", "m10@example.co.uk");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.policy_domain.as_deref(), Some("example.co.uk"));
    assert_eq!(result.org_domain.as_deref(), Some("example.co.uk"));
    assert_eq!(result.disposition, DmarcDisposition::Reject);
}

#[tokio::test]
async fn from_domain_record_takes_precedence_over_org_record() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=reject; rua=mailto:agg@example.org",
    );
    resolver.set_txt(
        "_dmarc.sub.example.org",
        "v=DMARC1; p=none; rua=mailto:agg@example.org",
    );
    let raw = message("alice@sub.example.org", "m11@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.policy_domain.as_deref(), Some("sub.example.org"));
    assert_eq!(result.disposition, DmarcDisposition::None);
}

#[tokio::test]
async fn sp_applies_to_subdomains_of_policy_domain() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=reject; sp=none; rua=mailto:agg@example.org",
    );
    let raw = message("alice@sub.example.org", "m12@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(
        result.disposition,
        DmarcDisposition::None,
        "sp 覆盖子域策略"
    );
}

#[tokio::test]
async fn multiple_records_apply_no_policy() {
    let resolver = MockResolver::new();
    resolver.set_txt_records(
        "_dmarc.example.org",
        vec![
            "v=DMARC1; p=reject; rua=mailto:a@example.org".into(),
            "v=DMARC1; p=none; rua=mailto:b@example.org".into(),
        ],
    );
    let raw = message("alice@example.org", "m13@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::None);
    assert_eq!(result.problem, Some(DmarcProblem::MultipleRecords));
}

#[tokio::test]
async fn dns_timeout_is_temperror_fail_open() {
    let resolver = MockResolver::new();
    resolver.set_error(
        "_dmarc.example.org",
        rustmail_mailauth::dns::MockQueryKind::Txt,
        DnsError::Timeout,
    );
    let raw = message("alice@example.org", "m14@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::TempError);
    assert_eq!(result.problem, Some(DmarcProblem::DnsTemporary));
    assert_eq!(result.disposition, DmarcDisposition::None);
}

#[tokio::test]
async fn no_record_is_none() {
    let resolver = MockResolver::new();
    let raw = message("alice@example.org", "m15@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::None);
    assert_eq!(result.records_queried, 1, "from 域与 org 域相同时只查一次");
}

#[tokio::test]
async fn invalid_policy_with_rua_is_usable_but_no_disposition() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC1; p=weird; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m16@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::Fail);
    assert_eq!(result.disposition, DmarcDisposition::None);
    assert!(result.record.is_some());
}

#[tokio::test]
async fn invalid_policy_without_rua_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("_dmarc.example.org", "v=DMARC1; p=weird");
    let raw = message("alice@example.org", "m17@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::PermError);
    assert_eq!(result.problem, Some(DmarcProblem::MissingPolicy));
}

#[tokio::test]
async fn group_syntax_in_from_skips_dmarc() {
    let resolver = reject_resolver("example.org");
    let raw = b"From: undisclosed-recipients:;\r\n\r\nbody\r\n";
    let result = evaluate(&resolver, raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::None);
    assert_eq!(result.problem, Some(DmarcProblem::GroupSyntax));
    assert_eq!(result.from_error, Some(FromError::GroupSyntax));
}

#[tokio::test]
async fn two_from_headers_are_a_format_error() {
    let resolver = reject_resolver("example.org");
    let raw = b"From: a@example.org\r\nFrom: b@example.org\r\n\r\nbody\r\n";
    let result = evaluate(&resolver, raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::PermError);
    assert_eq!(result.problem, Some(DmarcProblem::MultipleFromHeaders));
    assert_eq!(
        result.from_error,
        Some(FromError::MultipleHeaders),
        "SMTP 层据此回 550 5.6.0"
    );
}

#[tokio::test]
async fn invalid_from_domain_is_skipped() {
    let resolver = reject_resolver("example.org");
    let raw = b"From: alice@localhost\r\n\r\nbody\r\n";
    let result = evaluate(&resolver, raw, None, &no_dkim()).await;
    assert_eq!(result.verdict, DmarcVerdict::None);
    assert_eq!(result.problem, Some(DmarcProblem::InvalidFromDomain));
}

#[tokio::test]
async fn aligned_dkim_pass_wins_even_if_spf_fails() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m18@example.org");
    let spf_fail = spf("bounce.example.net", SpfVerdict::Fail);
    let dkim_pass = dkim("example.org", DkimVerdict::Pass);
    let result = evaluate(
        &resolver,
        &raw,
        Some(&spf_fail),
        std::slice::from_ref(&dkim_pass),
    )
    .await;
    assert_eq!(result.verdict, DmarcVerdict::Pass);
    assert_eq!(result.disposition, DmarcDisposition::None);
}

#[tokio::test]
async fn bad_version_record_is_ignored() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "_dmarc.example.org",
        "v=DMARC2; p=reject; rua=mailto:agg@example.org",
    );
    let raw = message("alice@example.org", "m19@example.org");
    let result = evaluate(&resolver, &raw, None, &no_dkim()).await;
    // 非 v=DMARC1 的记录在发现阶段被过滤 → 不应用 DMARC。
    assert_eq!(result.verdict, DmarcVerdict::None);
}

#[tokio::test]
async fn authres_for_dmarc_pass_has_policy_comment() {
    let resolver = reject_resolver("example.org");
    let raw = message("alice@example.org", "m20@example.org");
    let spf_pass = spf("example.org", SpfVerdict::Pass);
    let result = evaluate(&resolver, &raw, Some(&spf_pass), &no_dkim()).await;
    let mut builder = rustmail_mailauth::AuthenticationResults::new("mail.example.org");
    builder.add_dmarc(&result);
    let header = builder.to_header();
    assert!(header.contains("dmarc=pass (p=reject sp=reject)"));
    assert!(header.contains("header.from=example.org"));
}
