//! RFC 7208 协议级测试：机制、宏、循环/预算、exp、Received-SPF。
//!
//! 全部用 [`MockResolver`] 构造 DNS 应答，不访问网络（可用 `cargo test -p
//! rustmail-mailauth` 在任何环境复现）。

use std::time::Duration;

use rustmail_mailauth::dns::{DnsError, MockQueryKind, MockResolver};
use rustmail_mailauth::spf::{
    SpfAction, SpfConfig, SpfEvaluator, SpfIdentity, SpfProblem, SpfQuery, SpfVerdict,
};

const RECEIVER: &str = "mail.example.com";
const HELO: &str = "mx.example.org";

fn ip(value: &str) -> std::net::IpAddr {
    value.parse().expect("测试 IP 必须合法")
}

fn query(sender: &str) -> SpfQuery {
    SpfQuery::mail_from(ip("192.0.2.10"), Some(sender), HELO, RECEIVER)
}

#[tokio::test]
async fn ip4_mechanism_pass_and_header() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ip4:192.0.2.10 -all");
    let evaluator = SpfEvaluator::new(&resolver);
    let result = evaluator.check_host(&query("alice@example.org")).await;

    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(result.identity, SpfIdentity::MailFrom);
    assert_eq!(result.mechanism.as_deref(), Some("ip4:192.0.2.10"));
    assert_eq!(result.action(), SpfAction::Continue);
    assert_eq!(result.dns_queries_used, 0, "ip4 不触发 DNS 预算");

    let header = result.received_spf_header();
    assert!(header.starts_with("Received-SPF: pass ("));
    assert!(header.contains("mechanism=ip4:192.0.2.10;"));
    assert!(header.contains("identity=mailfrom;"));
    assert!(header.contains("envelope-from=\"alice@example.org\";"));
}

#[tokio::test]
async fn ip4_cidr_does_not_match_other_address() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ip4:192.0.2.0/24 -all");
    let q = SpfQuery::mail_from(ip("192.0.3.200"), Some("alice@example.org"), HELO, RECEIVER);
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(result.mechanism.as_deref(), Some("all"));
    assert_eq!(result.action(), SpfAction::Reject);
}

#[tokio::test]
async fn qualifiers_map_to_verdicts() {
    for (record, expected) in [
        ("v=spf1 ~all", SpfVerdict::Softfail),
        ("v=spf1 ?all", SpfVerdict::Neutral),
        ("v=spf1 +all", SpfVerdict::Pass),
    ] {
        let resolver = MockResolver::new();
        resolver.set_txt("example.org", record);
        let result = SpfEvaluator::new(&resolver)
            .check_host(&query("alice@example.org"))
            .await;
        assert_eq!(result.result, expected, "record={record}");
    }
}

#[tokio::test]
async fn missing_record_is_none() {
    let resolver = MockResolver::new();
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::None);
    assert_eq!(result.dns_queries_used, 0);
}

#[tokio::test]
async fn invalid_domain_is_none_without_dns() {
    let resolver = MockResolver::new();
    let q = SpfQuery::mail_from(ip("192.0.2.10"), Some("alice@localhost"), HELO, RECEIVER);
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.result, SpfVerdict::None);
    assert_eq!(result.problem, Some(SpfProblem::InvalidDomain));
    assert_eq!(resolver.query_count(), 0);
}

#[tokio::test]
async fn multiple_records_are_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt_records(
        "example.org",
        vec![
            "v=spf1 ip4:192.0.2.10 -all".into(),
            "v=spf1 ip4:198.51.100.1 -all".into(),
        ],
    );
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert_eq!(result.problem, Some(SpfProblem::MultipleRecords));
    assert_eq!(
        result.action(),
        SpfAction::Continue,
        "本站 permerror 不拒信"
    );
}

#[tokio::test]
async fn syntax_error_anywhere_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ip4:192.0.2.10 -all bogus");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert!(matches!(result.problem, Some(SpfProblem::RecordSyntax(_))));
}

#[tokio::test]
async fn non_spf_record_is_none() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf10 ip4:192.0.2.10 -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::None);
}

#[tokio::test]
async fn a_mechanism_uses_a_records() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 a:mail.example.org -all");
    resolver.set_a("mail.example.org", &["192.0.2.10"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(result.mechanism.as_deref(), Some("a:mail.example.org"));
    assert_eq!(result.dns_queries_used, 1);
}

#[tokio::test]
async fn a_mechanism_defaults_to_current_domain() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 a -all");
    resolver.set_a("example.org", &["192.0.2.10"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
}

#[tokio::test]
async fn a_mechanism_for_ipv6_client_queries_aaaa() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 a:mail.example.org -all");
    resolver.set_aaaa("mail.example.org", &["2001:db8::10"]);
    let q = SpfQuery::mail_from(
        ip("2001:db8::10"),
        Some("alice@example.org"),
        HELO,
        RECEIVER,
    );
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert!(
        resolver
            .queries()
            .iter()
            .any(|record| record.kind == MockQueryKind::Aaaa)
    );
}

#[tokio::test]
async fn mx_mechanism_resolves_exchange_addresses() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 mx -all");
    resolver.set_mx(
        "example.org",
        &[(10, "mx1.example.org"), (20, "mx2.example.org")],
    );
    resolver.set_a("mx2.example.org", &["192.0.2.10"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(result.mechanism.as_deref(), Some("mx:example.org"));
}

#[tokio::test]
async fn mx_without_records_does_not_fall_back_to_a() {
    // RFC 7208 §5.4：无 MX 时不得套用隐式 MX 去查 A。
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 mx -all");
    resolver.set_a("example.org", &["192.0.2.10"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(result.void_lookups_used, 1);
}

#[tokio::test]
async fn more_than_ten_mx_records_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 mx -all");
    let exchanges: Vec<(u16, &str)> = (0..11)
        .map(|index| (index as u16, "mx.example.org"))
        .collect();
    let mut exchanges = exchanges;
    exchanges.sort();
    resolver.set_mx("example.org", &exchanges);
    resolver.set_a("mx.example.org", &["192.0.2.99"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert_eq!(result.problem, Some(SpfProblem::TooManyMxAddresses));
}

#[tokio::test]
async fn include_pass_matches() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 include:_spf.example.net -all");
    resolver.set_txt("_spf.example.net", "v=spf1 ip4:192.0.2.10 -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(
        result.mechanism.as_deref(),
        Some("include:_spf.example.net")
    );
}

#[tokio::test]
async fn include_fail_does_not_match_and_continues() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "example.org",
        "v=spf1 include:_spf.example.net ip4:192.0.2.10 -all",
    );
    resolver.set_txt("_spf.example.net", "v=spf1 ip4:198.51.100.1 -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(
        result.result,
        SpfVerdict::Pass,
        "include 未命中应继续下一条"
    );
    assert_eq!(result.mechanism.as_deref(), Some("ip4:192.0.2.10"));
}

#[tokio::test]
async fn include_target_without_record_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 include:_spf.example.net -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert!(matches!(
        result.problem,
        Some(SpfProblem::IncludePermError(_))
    ));
}

#[tokio::test]
async fn exists_matches_on_any_a_record() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 exists:verify.example.org -all");
    resolver.set_a("verify.example.org", &["203.0.113.1"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(
        result.mechanism.as_deref(),
        Some("exists:verify.example.org")
    );
}

#[tokio::test]
async fn third_void_lookup_aborts_with_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt(
        "example.org",
        "v=spf1 exists:a.example.org exists:b.example.org exists:c.example.org -all",
    );
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert_eq!(result.problem, Some(SpfProblem::VoidLookupLimit));
    assert_eq!(result.void_lookups_used, 2, "超限时只应记 2 次");
    assert_eq!(result.dns_queries_used, 3);
}

#[tokio::test]
async fn eleven_include_terms_hit_lookup_limit_at_ten() {
    let resolver = MockResolver::new();
    let mut record = String::from("v=spf1");
    for index in 0..11 {
        record.push_str(&format!(" include:_spf{index}.example.net"));
    }
    record.push_str(" -all");
    resolver.set_txt("example.org", &record);
    for index in 0..11 {
        resolver.set_txt(
            &format!("_spf{index}.example.net"),
            "v=spf1 ip4:198.51.100.1 -all",
        );
    }
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert_eq!(result.problem, Some(SpfProblem::TooManyLookups));
    assert_eq!(result.dns_queries_used, 10, "命中上限时应停在 10");
}

#[tokio::test]
async fn redirect_is_followed_when_no_all() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 redirect=_spf.example.net");
    resolver.set_txt("_spf.example.net", "v=spf1 ip4:192.0.2.10 -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(result.mechanism.as_deref(), Some("ip4:192.0.2.10"));
}

#[tokio::test]
async fn redirect_is_ignored_when_all_present() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 redirect=_spf.example.net -all");
    resolver.set_txt("_spf.example.net", "v=spf1 ip4:192.0.2.10 -all");
    let q = SpfQuery::mail_from(
        ip("198.51.100.7"),
        Some("alice@example.org"),
        HELO,
        RECEIVER,
    );
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(result.mechanism.as_deref(), Some("all"));
}

#[tokio::test]
async fn redirect_to_missing_record_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 redirect=_spf.example.net");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
    assert!(matches!(
        result.problem,
        Some(SpfProblem::RedirectPermError(_))
    ));
}

#[tokio::test]
async fn exp_text_is_expanded_for_fail() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 -all exp=explain.example.org");
    resolver.set_txt("explain.example.org", "%{i} is not one of %{d}'s servers");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(
        result.exp_text.as_deref(),
        Some("192.0.2.10 is not one of example.org's servers")
    );
}

#[tokio::test]
async fn exp_text_is_truncated_to_512_bytes() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 -all exp=explain.example.org");
    resolver.set_txt("explain.example.org", &"a".repeat(600));
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(result.exp_text.as_ref().unwrap().len(), 512);
}

#[tokio::test]
async fn exp_text_control_chars_are_sanitised() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 -all exp=explain.example.org");
    resolver.set_txt("explain.example.org", "bad\u{1}text\r\n");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    let exp = result.exp_text.unwrap();
    assert!(!exp.chars().any(char::is_control), "exp={exp:?}");
}

#[tokio::test]
async fn macro_expansion_builds_dnsbl_style_query() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 exists:%{ir}.%{l1r+-}._spf.%{d} -all");
    resolver.set_a("10.2.0.192.alice._spf.example.org", &["127.0.0.2"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    let queries = resolver.queries();
    assert!(
        queries.iter().any(|record| {
            record.kind == MockQueryKind::A && record.name == "10.2.0.192.alice._spf.example.org"
        }),
        "queries={queries:?}"
    );
}

#[tokio::test]
async fn invalid_percent_escape_is_permerror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 -exists:%(ir).sbl.example.org -all");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::PermError);
}

#[tokio::test]
async fn dns_servfail_is_temperror_and_maps_to_451() {
    let resolver = MockResolver::new();
    resolver.set_error("example.org", MockQueryKind::Txt, DnsError::Servfail);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::TempError);
    assert_eq!(result.action(), SpfAction::TemporaryFailure);
}

#[tokio::test]
async fn dns_timeout_inside_mechanism_is_temperror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 mx -all");
    resolver.set_error("example.org", MockQueryKind::Mx, DnsError::Timeout);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::TempError);
    assert_eq!(result.action(), SpfAction::TemporaryFailure);
}

#[tokio::test]
async fn null_reverse_path_uses_helo_identity() {
    let resolver = MockResolver::new();
    resolver.set_txt("mx.example.org", "v=spf1 -all");
    let q = SpfQuery::mail_from(ip("192.0.2.10"), None, HELO, RECEIVER);
    assert_eq!(q.identity(), SpfIdentity::Helo);
    assert_eq!(q.domain(), "mx.example.org");
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.identity, SpfIdentity::Helo);
    assert_eq!(result.sender, "postmaster@mx.example.org");
    assert_eq!(result.result, SpfVerdict::Fail);
}

#[tokio::test]
async fn helo_ip_literal_is_invalid_domain_and_none() {
    let resolver = MockResolver::new();
    let q = SpfQuery::helo(ip("192.0.2.10"), "[192.0.2.10]", RECEIVER);
    let result = SpfEvaluator::new(&resolver).check_host(&q).await;
    assert_eq!(result.result, SpfVerdict::None);
    assert_eq!(result.problem, Some(SpfProblem::InvalidDomain));
    assert_eq!(resolver.query_count(), 0);
}

#[tokio::test]
async fn ptr_mechanism_is_disabled_by_default_and_does_not_query() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ptr:example.org -all");
    resolver.set_ptr("192.0.2.10", &["mail.example.org"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Fail);
    assert_eq!(result.dns_queries_used, 0);
    assert!(result.mechanism.is_none() || result.mechanism.as_deref() == Some("all"));
}

#[tokio::test]
async fn ptr_mechanism_matches_when_enabled() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ptr:example.org -all");
    resolver.set_ptr("192.0.2.10", &["mail.example.org"]);
    resolver.set_a("mail.example.org", &["192.0.2.10"]);
    let config = SpfConfig {
        allow_ptr: true,
        ..SpfConfig::default()
    };
    let result = SpfEvaluator::with_config(&resolver, config)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
    assert_eq!(result.mechanism.as_deref(), Some("ptr:example.org"));
}

#[tokio::test]
async fn ptr_mechanism_rejects_forward_unconfirmed_name() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ptr:example.org -all");
    resolver.set_ptr("192.0.2.10", &["mail.example.org"]);
    resolver.set_a("mail.example.org", &["198.51.100.1"]);
    let config = SpfConfig {
        allow_ptr: true,
        ..SpfConfig::default()
    };
    let result = SpfEvaluator::with_config(&resolver, config)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Fail);
}

#[tokio::test]
async fn time_budget_exhaustion_is_temperror() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 -all");
    let config = SpfConfig {
        time_budget: Duration::ZERO,
        ..SpfConfig::default()
    };
    let result = SpfEvaluator::with_config(&resolver, config)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::TempError);
    assert_eq!(result.problem, Some(SpfProblem::Timeout));
}

#[tokio::test]
async fn a_slash_zero_matches_any_address() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 a:any.example.org/0 -all");
    resolver.set_a("any.example.org", &["203.0.113.5"]);
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Pass);
}

#[tokio::test]
async fn mechanism_defaults_to_neutral_without_match() {
    let resolver = MockResolver::new();
    resolver.set_txt("example.org", "v=spf1 ip4:198.51.100.1");
    let result = SpfEvaluator::new(&resolver)
        .check_host(&query("alice@example.org"))
        .await;
    assert_eq!(result.result, SpfVerdict::Neutral);
    assert!(result.mechanism.is_none());
    assert!(result.received_spf_header().contains("mechanism=default;"));
}
