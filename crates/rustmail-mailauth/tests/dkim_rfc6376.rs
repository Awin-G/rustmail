//! RFC 6376 / RFC 8463 协议级测试：签名→自验、四种 canonicalization、篡改矩阵、
//! `l=`、过期、密钥缺失、Ed25519、多签名与头选择。

use rustmail_mailauth::dns::{DnsError, MockQueryKind, MockResolver};
use rustmail_mailauth::{
    BodyC14n, DkimConfig, DkimFailure, DkimResult, DkimSigner, DkimVerdict, DkimVerifier,
    HeaderC14n, PrivateKey, SigningConfig,
};

const NOW: i64 = 1_800_000_000;

fn sample_message() -> Vec<u8> {
    b"From: Alice <alice@example.org>\r\n\
      To: bob@example.net\r\n\
      Subject: hello\r\n\
      Date: Wed, 02 Dec 2026 00:00:00 +0000\r\n\
      Message-ID: <m1@example.org>\r\n\
      \r\n\
      Hello world\r\n"
        .to_vec()
}

fn ed_key() -> PrivateKey {
    PrivateKey::generate_ed25519().expect("生成 Ed25519 密钥")
}

fn rsa_key() -> PrivateKey {
    PrivateKey::generate_rsa(1024).expect("生成 RSA 密钥")
}

fn config() -> SigningConfig {
    let mut config = SigningConfig::new("example.org", "default");
    config.timestamp = Some(NOW);
    config
}

fn sign(key: PrivateKey, config: SigningConfig, message: &[u8]) -> (Vec<u8>, String) {
    let dns_txt = key.dns_txt_record().expect("公钥编码");
    let signer = DkimSigner::new(config, key).expect("构造签名器");
    (signer.sign(message).expect("签名"), dns_txt)
}

fn replace_once(message: &[u8], from: &str, to: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(message);
    assert!(text.contains(from), "测试输入里找不到 {from:?}");
    text.replacen(from, to, 1).into_bytes()
}

async fn verify(resolver: &MockResolver, message: &[u8]) -> Vec<DkimResult> {
    DkimVerifier::with_config(
        resolver,
        DkimConfig {
            now: Some(NOW),
            ..DkimConfig::default()
        },
    )
    .verify(message)
    .await
}

fn expect_single(results: Vec<DkimResult>) -> DkimResult {
    assert_eq!(results.len(), 1, "应当只有一个签名结果: {results:?}");
    results.into_iter().next().unwrap()
}

fn key_resolver(txt: &str) -> MockResolver {
    let resolver = MockResolver::new();
    resolver.set_txt("default._domainkey.example.org", txt);
    resolver
}

#[tokio::test]
async fn ed25519_relaxed_relaxed_signs_and_verifies() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass, "{result:?}");
    assert_eq!(result.domain.as_deref(), Some("example.org"));
    assert_eq!(result.selector.as_deref(), Some("default"));
    assert_eq!(
        result.algorithm,
        Some(rustmail_mailauth::DkimAlgorithm::Ed25519Sha256)
    );
    assert_eq!(result.c14n, Some((HeaderC14n::Relaxed, BodyC14n::Relaxed)));
    assert_eq!(result.header_index, 1);
    assert!(result.failure.is_none());
}

#[tokio::test]
async fn ed25519_simple_simple_signs_and_verifies() {
    let mut config = config();
    config.header_c14n = HeaderC14n::Simple;
    config.body_c14n = BodyC14n::Simple;
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass);
}

#[tokio::test]
async fn ed25519_relaxed_simple_signs_and_verifies() {
    let mut config = config();
    config.header_c14n = HeaderC14n::Relaxed;
    config.body_c14n = BodyC14n::Simple;
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass);
}

#[tokio::test]
async fn ed25519_simple_relaxed_signs_and_verifies() {
    let mut config = config();
    config.header_c14n = HeaderC14n::Simple;
    config.body_c14n = BodyC14n::Relaxed;
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass);
}

#[tokio::test]
async fn rsa_sha256_signs_and_verifies() {
    let (message, dns_txt) = sign(rsa_key(), config(), &sample_message());
    let resolver = key_resolver(&dns_txt);
    let result = expect_single(verify(&resolver, &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass, "{result:?}");
    assert_eq!(
        result.algorithm,
        Some(rustmail_mailauth::DkimAlgorithm::RsaSha256)
    );
    assert!(result.key_bits.unwrap() >= 1024);
}

#[tokio::test]
async fn body_tampering_fails_with_body_hash_reason() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let tampered = replace_once(&message, "Hello world", "Hello w0rld");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::BodyHashMismatch));
    assert_eq!(result.reason().as_deref(), Some("body hash did not verify"));
}

#[tokio::test]
async fn signed_header_tampering_fails() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let tampered = replace_once(&message, "Subject: hello", "Subject: HELLO");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::SignatureMismatch));
}

#[tokio::test]
async fn appending_an_unsigned_header_keeps_pass() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let mut tampered = b"X-Evil: 1\r\n".to_vec();
    tampered.extend_from_slice(&message);
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Pass, "不能过度校验未签名头");
}

#[tokio::test]
async fn truncated_b_never_passes() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let text = String::from_utf8(message).unwrap();
    let b_position = text.rfind("b=").expect("签名头里应有 b=") + 2;
    let signature_end = b_position + text[b_position..].find("\r\n").expect("b= 值后应有 CRLF");
    let mut tampered = String::with_capacity(text.len());
    tampered.push_str(&text[..signature_end - 10]);
    tampered.push_str(&text[signature_end..]);
    let result = expect_single(verify(&key_resolver(&dns_txt), tampered.as_bytes()).await);
    assert_ne!(result.verdict, DkimVerdict::Pass);
}

#[tokio::test]
async fn h_without_from_is_neutral() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let tampered = replace_once(&message, "h=from:to:", "h=to:");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Neutral);
    assert_eq!(result.failure, Some(DkimFailure::FromNotSigned));
}

#[tokio::test]
async fn l_tag_is_policy_not_pass() {
    let mut config = config();
    config.body_length = Some(11); // "Hello world"
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Policy);
    assert_eq!(result.failure, Some(DkimFailure::LTagNotAccepted));
    assert_eq!(result.body_length, Some(11));
    assert_eq!(result.reason().as_deref(), Some("l= tag not accepted"));
}

#[tokio::test]
async fn expired_signature_is_permanent_failure() {
    let mut config = config();
    config.expiration = Some(NOW - 3600);
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::SignatureExpired));
}

#[tokio::test]
async fn missing_key_is_permanent_failure() {
    let (message, _) = sign(ed_key(), config(), &sample_message());
    let resolver = MockResolver::new();
    let result = expect_single(verify(&resolver, &message).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::KeyNotFound));
}

#[tokio::test]
async fn dns_timeout_is_temperror() {
    let (message, _) = sign(ed_key(), config(), &sample_message());
    let resolver = MockResolver::new();
    resolver.set_error(
        "default._domainkey.example.org",
        MockQueryKind::Txt,
        DnsError::Timeout,
    );
    let result = expect_single(verify(&resolver, &message).await);
    assert_eq!(result.verdict, DkimVerdict::TempError);
    assert_eq!(result.failure, Some(DkimFailure::KeyLookupTemporary));
}

#[tokio::test]
async fn multiple_key_records_are_rejected() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let resolver = MockResolver::new();
    resolver.set_txt_records(
        "default._domainkey.example.org",
        vec![dns_txt.into(), "v=DKIM1; k=ed25519; p=AAAA".into()],
    );
    let result = expect_single(verify(&resolver, &message).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::MultipleKeyRecords));
}

#[tokio::test]
async fn revoked_key_is_rejected() {
    let (message, _) = sign(ed_key(), config(), &sample_message());
    let resolver = key_resolver("v=DKIM1; k=ed25519; p=");
    let result = expect_single(verify(&resolver, &message).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(result.failure, Some(DkimFailure::KeyRevoked));
}

#[tokio::test]
async fn missing_required_tag_is_rejected() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let tampered = replace_once(&message, "s=default; ", "");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
    assert_eq!(
        result.failure,
        Some(DkimFailure::MissingTag("s".to_string()))
    );
}

#[tokio::test]
async fn identity_domain_mismatch_is_neutral() {
    let mut config = config();
    config.identity = Some("@example.org".to_string());
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let tampered = replace_once(&message, "i=@example.org", "i=@evil.example.net");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    assert_eq!(result.verdict, DkimVerdict::Neutral);
    assert_eq!(result.failure, Some(DkimFailure::DomainMismatch));
}

#[tokio::test]
async fn key_type_mismatch_is_neutral() {
    let (message, _) = sign(ed_key(), config(), &sample_message());
    let rsa_txt = rsa_key().dns_txt_record().unwrap();
    let result = expect_single(verify(&key_resolver(&rsa_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Neutral);
    assert_eq!(result.failure, Some(DkimFailure::KeyTypeMismatch));
}

#[tokio::test]
async fn unsigned_message_returns_empty_result_set() {
    let resolver = MockResolver::new();
    let results = verify(&resolver, &sample_message()).await;
    assert!(results.is_empty());
}

#[tokio::test]
async fn ninth_signature_hits_signature_limit() {
    let (signed, dns_txt) = sign(ed_key(), config(), &sample_message());
    // 取第一个逻辑头字段（DKIM-Signature 自身，可能带 CRLF+WSP 折叠）。
    let mut header_end = 0usize;
    loop {
        let line_end = header_end
            + signed[header_end..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .expect("签名头必须有 CRLF");
        header_end = line_end + 2;
        let continuation = matches!(signed.get(header_end).copied(), Some(b' ') | Some(b'\t'));
        if !continuation {
            break;
        }
    }
    let signature_header = signed[..header_end].to_vec();
    let mut message = Vec::new();
    for _ in 0..9 {
        message.extend_from_slice(&signature_header);
    }
    message.extend_from_slice(&sample_message());
    let results = verify(&key_resolver(&dns_txt), &message).await;
    assert_eq!(results.len(), 9);
    for result in &results[..8] {
        assert_eq!(result.verdict, DkimVerdict::Pass, "{result:?}");
    }
    assert_eq!(results[8].verdict, DkimVerdict::Neutral);
    assert_eq!(results[8].failure, Some(DkimFailure::SignatureLimit));
}

#[tokio::test]
async fn oversized_header_block_is_neutral() {
    let mut raw = Vec::new();
    while raw.len() <= 512 * 1024 {
        raw.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    raw.extend_from_slice(b"\r\nbody\r\n");
    let resolver = MockResolver::new();
    let results = verify(&resolver, &raw).await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].verdict, DkimVerdict::Neutral);
    assert_eq!(results[0].failure, Some(DkimFailure::HeaderBlockTooLarge));
}

#[tokio::test]
async fn absent_signed_header_is_hashed_as_null_field() {
    let mut config = config();
    config.signed_headers = vec![
        "From".to_string(),
        "Subject".to_string(),
        "X-Missing".to_string(),
    ];
    let (message, dns_txt) = sign(ed_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(
        result.verdict,
        DkimVerdict::Pass,
        "h= 中不存在的头按空字段处理（RFC 6376 §5.4.2）"
    );
}

#[tokio::test]
async fn header_instances_are_selected_bottom_up() {
    let message = b"Received: from a\r\nReceived: from b\r\nReceived: from c\r\n\
                    From: alice@example.org\r\nSubject: hi\r\n\r\nbody\r\n";
    let mut config = config();
    config.signed_headers = vec![
        "From".to_string(),
        "Subject".to_string(),
        "Received".to_string(),
        "Received".to_string(),
    ];
    let (signed, dns_txt) = sign(ed_key(), config, message);
    let resolver = key_resolver(&dns_txt);

    // 顶部 Received 未被签名：改动它仍应 pass（证明“自下而上”的实例选择）。
    let tampered_top = replace_once(&signed, "Received: from a", "Received: from z");
    let result = expect_single(verify(&resolver, &tampered_top).await);
    assert_eq!(result.verdict, DkimVerdict::Pass);

    // 中间 Received 被签名：改动它必须 fail。
    let tampered_signed = replace_once(&signed, "Received: from b", "Received: from y");
    let result = expect_single(verify(&resolver, &tampered_signed).await);
    assert_eq!(result.verdict, DkimVerdict::Fail);
}

#[tokio::test]
async fn rsa_signature_with_simple_body_canonicalization_verifies() {
    let mut config = config();
    config.body_c14n = BodyC14n::Simple;
    config.header_c14n = HeaderC14n::Simple;
    let (message, dns_txt) = sign(rsa_key(), config, &sample_message());
    let result = expect_single(verify(&key_resolver(&dns_txt), &message).await);
    assert_eq!(result.verdict, DkimVerdict::Pass, "{result:?}");
}

#[tokio::test]
async fn unsupported_rsa_sha1_is_neutral() {
    let (message, dns_txt) = sign(ed_key(), config(), &sample_message());
    let tampered = replace_once(&message, "a=ed25519-sha256", "a=rsa-sha1  ");
    let result = expect_single(verify(&key_resolver(&dns_txt), &tampered).await);
    // 算法不支持 → 按签名忽略处理（neutral），绝不能 pass。
    assert_eq!(result.verdict, DkimVerdict::Neutral);
    assert!(matches!(
        result.failure,
        Some(DkimFailure::UnsupportedAlgorithm(_))
    ));
}
