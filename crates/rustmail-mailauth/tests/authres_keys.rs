//! `Authentication-Results`（RFC 8601）与 DKIM 密钥管理（PKCS#8 PEM / 0600）测试。

use std::os::unix::fs::PermissionsExt;

use rustmail_mailauth::dkim_keys::{
    KeyError, KeyKind, PrivateKey, describe_key, generate_key_file, load_private_key,
};
use rustmail_mailauth::{
    ArcChainStatus, ArcResult, AuthMethodResult, AuthenticationResults, DkimAlgorithm, DkimConfig,
    DkimResult, DkimSigner, DkimVerdict, DkimVerifier, DmarcDisposition, DmarcRecord, DmarcResult,
    DmarcVerdict, HeaderC14n, SigningConfig, SpfIdentity, SpfResult, SpfVerdict,
    authres::is_trusted_authserv_id, dmarc::parse_record,
};

fn spf_pass() -> SpfResult {
    SpfResult {
        result: SpfVerdict::Pass,
        identity: SpfIdentity::MailFrom,
        domain: "example.org".to_string(),
        sender: "alice@example.org".to_string(),
        helo: "mx.example.org".to_string(),
        client_ip: "192.0.2.10".parse().unwrap(),
        receiver: "mail.example.com".to_string(),
        mechanism: Some("ip4:192.0.2.10".to_string()),
        qualifier: None,
        exp_text: None,
        dns_queries_used: 0,
        void_lookups_used: 0,
        elapsed_ms: 0,
        problem: None,
    }
}

fn dkim_pass() -> DkimResult {
    DkimResult {
        verdict: DkimVerdict::Pass,
        domain: Some("example.org".to_string()),
        selector: Some("default".to_string()),
        identity: Some("@example.org".to_string()),
        algorithm: Some(DkimAlgorithm::RsaSha256),
        c14n: Some((HeaderC14n::Relaxed, rustmail_mailauth::BodyC14n::Relaxed)),
        signed_headers: vec!["from".to_string()],
        body_length: None,
        key_bits: Some(2048),
        header_index: 1,
        failure: None,
    }
}

fn dmarc_fail_reject() -> DmarcResult {
    let record: DmarcRecord =
        parse_record("v=DMARC1; p=reject; sp=quarantine; rua=mailto:agg@example.org").unwrap();
    DmarcResult {
        verdict: DmarcVerdict::Fail,
        from_domain: Some("example.org".to_string()),
        org_domain: Some("example.org".to_string()),
        policy_domain: Some("example.org".to_string()),
        record: Some(record),
        aligned_dkim: None,
        aligned_spf: None,
        disposition: DmarcDisposition::Reject,
        pct_selected: Some(true),
        problem: None,
        from_error: None,
        records_queried: 1,
    }
}

#[test]
fn full_authentication_results_header_is_well_formed() {
    let mut builder = AuthenticationResults::new("mail.example.com").with_version(1);
    builder.add_spf(&spf_pass());
    builder.add_dkim_results(&[dkim_pass()]);
    builder.add_dmarc(&dmarc_fail_reject());
    builder.add_arc(&ArcResult::none(), Some("203.0.113.7"));
    let header = builder.to_header();

    assert!(header.starts_with("Authentication-Results: mail.example.com 1;\r\n\t"));
    assert!(header.contains("spf=pass smtp.mailfrom=alice@example.org;"));
    assert!(header.contains("dkim=pass header.d=example.org"));
    assert!(header.contains("header.s=default"));
    assert!(header.contains("header.a=rsa-sha256"));
    assert!(header.contains("dmarc=fail (p=reject sp=quarantine) reason=\"p=reject\""));
    assert!(header.contains("header.from=example.org;"));
    assert!(header.contains("arc=none"));
    assert!(header.ends_with("\r\n"));
    for line in header.trim_end_matches("\r\n").split("\r\n").skip(1) {
        assert!(
            line.starts_with('\t') || line.starts_with(' '),
            "续行必须以 WSP 开头: {line:?}"
        );
    }
    // 裸 CR/LF 注入检查：CR 与 LF 只能成对出现。
    assert_eq!(header.matches('\r').count(), header.matches("\r\n").count());
    assert_eq!(header.matches('\n').count(), header.matches("\r\n").count());
}

#[test]
fn each_result_is_separated_by_semicolon() {
    let mut builder = AuthenticationResults::new("mail.example.net");
    builder.add_spf(&spf_pass());
    builder.add_dkim_results(&[]);
    let value = builder.to_value();
    assert!(value.contains("smtp.mailfrom=alice@example.org;\r\n\t"));
    assert!(value.contains("dkim=none"));
}

#[test]
fn reason_and_properties_are_injection_safe() {
    let mut builder = AuthenticationResults::new("mail.example.net");
    builder.push(
        AuthMethodResult::new("spf", "temperror")
            .with_reason("dns timeout\r\nX-Evil: 1")
            .with_property("smtp.mailfrom", "a@example.org"),
    );
    let header = builder.to_header();
    assert!(header.contains("reason=\"dns timeout  X-Evil: 1\""));
    assert!(!header.contains("\r\nX-Evil"));
}

#[test]
fn authserv_id_is_sanitised() {
    let builder = AuthenticationResults::new("bad host\r\n");
    let header = builder.to_header();
    assert!(header.starts_with("Authentication-Results: badhost;"));
}

#[test]
fn trust_boundary_compares_only_first_token() {
    assert!(is_trusted_authserv_id(
        "mail.example.com 1; spf=pass",
        "mail.example.com"
    ));
    assert!(!is_trusted_authserv_id(
        "evil.example; spf=pass",
        "mail.example.com"
    ));
}

fn temp_key_path(dir: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
    dir.path().join(format!("{name}.key"))
}

#[test]
fn ed25519_key_file_is_0600_and_publishable() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "ed25519");
    let stored = generate_key_file(&path, KeyKind::Ed25519, "default", "Example.ORG.").unwrap();

    assert_eq!(stored.algorithm, DkimAlgorithm::Ed25519Sha256);
    assert_eq!(stored.domain, "example.org");
    assert_eq!(stored.dns_name, "default._domainkey.example.org");
    assert!(stored.dns_txt.starts_with("v=DKIM1; k=ed25519; p="));
    assert!(path.exists());

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "私钥必须是 0600");

    let key = load_private_key(&path).unwrap();
    assert_eq!(key.algorithm(), DkimAlgorithm::Ed25519Sha256);
    assert_eq!(key.dns_txt_record().unwrap(), stored.dns_txt);
}

#[test]
fn rsa_key_file_publishes_spki_and_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "rsa");
    let stored =
        generate_key_file(&path, KeyKind::Rsa { bits: 2048 }, "s1", "example.org").unwrap();
    assert_eq!(stored.algorithm, DkimAlgorithm::RsaSha256);
    assert!(stored.dns_txt.starts_with("v=DKIM1; k=rsa; p="));
    let key = load_private_key(&path).unwrap();
    assert_eq!(key.rsa_bits(), Some(2048));
    let chunks = key.dns_txt_chunks().unwrap();
    assert!(chunks.len() > 1);
    assert!(chunks.iter().all(|chunk| chunk.len() <= 255));
    assert_eq!(chunks.concat(), stored.dns_txt);
}

#[test]
fn insecure_permissions_are_rejected_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "loose");
    generate_key_file(&path, KeyKind::Ed25519, "default", "example.org").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    match load_private_key(&path) {
        Err(KeyError::InsecurePermissions { mode, .. }) => assert_eq!(mode, 0o644),
        other => panic!("期望 InsecurePermissions，实际 {other:?}"),
    }
}

#[test]
fn key_generation_refuses_to_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "existing");
    generate_key_file(&path, KeyKind::Ed25519, "default", "example.org").unwrap();
    let error = generate_key_file(&path, KeyKind::Ed25519, "default", "example.org")
        .expect_err("不得覆盖已有私钥");
    assert!(matches!(error, KeyError::Io { .. }), "{error:?}");
}

#[test]
fn zone_file_suggestion_contains_owner_and_algorithm() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "zone");
    generate_key_file(&path, KeyKind::Ed25519, "default", "example.org").unwrap();
    let key = load_private_key(&path).unwrap();
    let suggestion =
        rustmail_mailauth::dkim_keys::zone_file_suggestion("default", "example.org", &key).unwrap();
    assert!(suggestion.contains("default._domainkey.example.org. IN TXT ("));
    assert!(suggestion.contains("ed25519-sha256"));
}

#[test]
fn invalid_pem_and_invalid_selector_are_rejected() {
    assert!(matches!(
        PrivateKey::from_pkcs8_pem("not a pem"),
        Err(KeyError::InvalidPem(_))
    ));
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "badselector");
    assert!(generate_key_file(&path, KeyKind::Ed25519, "bad selector", "example.org").is_err());
    assert!(generate_key_file(&path, KeyKind::Ed25519, "default", "localhost").is_err());
}

#[test]
fn stored_key_can_sign_and_verify_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "roundtrip");
    let stored = generate_key_file(&path, KeyKind::Ed25519, "default", "example.org").unwrap();
    let key = load_private_key(&path).unwrap();
    let mut config = SigningConfig::new("example.org", "default");
    config.timestamp = Some(1_800_000_000);
    let signer = DkimSigner::new(config, key).unwrap();
    let message = b"From: alice@example.org\r\nSubject: hi\r\n\r\nbody\r\n";
    let signed = signer.sign(message).unwrap();

    let resolver = rustmail_mailauth::MockResolver::new();
    resolver.set_txt("default._domainkey.example.org", &stored.dns_txt);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let results = runtime.block_on(async {
        DkimVerifier::with_config(
            &resolver,
            DkimConfig {
                now: Some(1_800_000_000),
                ..DkimConfig::default()
            },
        )
        .verify(&signed)
        .await
    });
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].verdict, DkimVerdict::Pass);
}

#[test]
fn describe_key_matches_generated_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = temp_key_path(&dir, "describe");
    let stored = generate_key_file(&path, KeyKind::Ed25519, "s2", "example.org").unwrap();
    let described = describe_key(&path, "s2", "example.org").unwrap();
    assert_eq!(described, stored);
}

#[test]
fn arc_result_interface_marks_pass_chain_as_attestable() {
    let pass = ArcResult {
        cv: ArcChainStatus::Pass,
        sets_seen: 2,
        highest_instance: Some(2),
        oldest_pass: Some(0),
        failed_step: None,
    };
    assert!(pass.can_attest_upstream());
    let fail = ArcResult::fail(rustmail_mailauth::ArcFailure::SealFail);
    assert!(!fail.can_attest_upstream());
    let mut builder = AuthenticationResults::new("mail.example.net");
    builder.add_arc(&pass, Some("203.0.113.7"));
    let header = builder.to_header();
    assert!(header.contains("arc=pass (i=2)"));
    assert!(header.contains("header.oldest-pass=0"));
}
