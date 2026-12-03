//! 出站 SMTP 客户端集成测试（进程内假 MX 服务器 + 假 TLS 证书，不依赖外网）。
//!
//! 覆盖：明文投递、STARTTLS 成功、证书校验失败回退明文、MTA-STS enforce 的
//! 三种结局（成功/证书失败/未通告 STARTTLS）、部分收件人成功、4xx 临时失败、
//! BDAT 流式、8BITMIME 缺失的永久失败、问候超时、对端 SIZE 限制、地址回退。

mod outbound_common;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use outbound_common::*;
use rustmail_smtp::{ClientError, DeliveryPolicy, DeliveryRequest, SmtpClient, TlsOutcome};
use tempfile::TempDir;

fn write_message(dir: &TempDir, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join("message.eml");
    std::fs::write(&path, bytes).unwrap();
    path
}

fn client(port: u16, trust: Option<&TestTls>) -> SmtpClient {
    let mut config = client_config(port, trust);
    config.timeouts = fast_timeouts();
    SmtpClient::new(Arc::new(config))
}

#[tokio::test]
async fn client_delivers_message_plaintext_and_records_envelope() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("hello", "plain text body");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), None).deliver(&request).await.unwrap();
    assert_eq!(report.delivered, recipients);
    assert!(report.temporary.is_empty() && report.permanent.is_empty());
    assert_eq!(report.tls, TlsOutcome::Plaintext);
    let captured = server.messages();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].mail_from, "<alice@example.com>");
    assert_eq!(captured[0].rcpt_to, recipients);
    assert_eq!(captured[0].data, body);
    assert!(!captured[0].used_starttls);
    assert!(captured[0].mail_params.contains("SIZE="));
}

#[tokio::test]
async fn client_uses_starttls_and_verifies_certificate() {
    let tls = issued_tls();
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&tls)).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("tls", "encrypted body");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), Some(&tls))
        .deliver(&request)
        .await
        .unwrap();
    assert_eq!(report.tls, TlsOutcome::TlsOk);
    assert_eq!(report.delivered, recipients);
    assert!(server.messages()[0].used_starttls);
}

#[tokio::test]
async fn client_falls_back_to_plaintext_when_opportunistic_tls_cert_invalid() {
    let trusted = issued_tls();
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&TestTls {
        server: untrusted_tls(),
        trust_root: trusted.trust_root.clone(),
    }))
    .await;
    // 客户端只信任另一张 CA，因此服务端证书校验失败。
    let dir = TempDir::new().unwrap();
    let body = message_bytes("fallback", "opportunistic fallback body");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), Some(&trusted))
        .deliver(&request)
        .await
        .unwrap();
    assert_eq!(report.tls, TlsOutcome::TlsVerifyFailed);
    assert!(
        report
            .tls_failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("TLS"),
        "必须记录 TLS 失败原因"
    );
    assert_eq!(report.delivered, recipients);
    assert!(!server.messages()[0].used_starttls, "回退后必须是明文");
}

#[tokio::test]
async fn client_mtasts_enforce_rejects_untrusted_certificate() {
    let trusted = issued_tls();
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&TestTls {
        server: untrusted_tls(),
        trust_root: trusted.trust_root.clone(),
    }))
    .await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("enforce", "must not be sent");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::MtastsEnforce,
    };
    let error = client(server.port(), Some(&trusted))
        .deliver(&request)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ClientError::TlsHandshake { enforced: true, .. }
    ));
    assert!(error.is_temporary(), "MTA-STS 失败必须按临时失败重试");
    assert!(server.messages().is_empty(), "enforce 下不得降级发送明文");
}

#[tokio::test]
async fn client_mtasts_enforce_rejects_peer_without_starttls() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("enforce-no-tls", "must not be sent");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::MtastsEnforce,
    };
    let error = client(server.port(), None)
        .deliver(&request)
        .await
        .unwrap_err();
    match error {
        ClientError::Tls {
            enforced: true,
            failure_reason,
            ..
        } => assert_eq!(failure_reason, "starttls-not-offered"),
        other => panic!("期望 TLS 强制失败，得到 {other:?}"),
    }
    assert!(server.messages().is_empty());
}

#[tokio::test]
async fn client_mtasts_enforce_succeeds_with_trusted_tls() {
    let tls = issued_tls();
    let server = FakeMx::start(FakeMxConfig::default().with_tls(&tls)).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("enforce-ok", "strict tls body");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::MtastsEnforce,
    };
    let report = client(server.port(), Some(&tls))
        .deliver(&request)
        .await
        .unwrap();
    assert_eq!(report.tls, TlsOutcome::TlsOk);
    assert_eq!(report.delivered, recipients);
    assert!(server.messages()[0].used_starttls);
}

#[tokio::test]
async fn client_reports_partial_recipient_success_and_failure() {
    let server =
        FakeMx::start(FakeMxConfig::default().rcpt("bob@example.com", 550, "5.1.1 no such user"))
            .await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("partial", "partial body");
    let path = write_message(&dir, &body);
    let recipients = vec![
        "bob@example.com".to_string(),
        "carol@example.com".to_string(),
    ];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), None).deliver(&request).await.unwrap();
    assert_eq!(report.delivered, vec!["carol@example.com".to_string()]);
    assert_eq!(report.permanent.len(), 1);
    assert_eq!(report.permanent[0].recipient, "bob@example.com");
    assert_eq!(report.permanent[0].code, 550);
    assert_eq!(report.permanent[0].status.as_deref(), Some("5.1.1"));
    assert!(report.temporary.is_empty());
    let captured = server.messages();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].rcpt_to, vec!["carol@example.com".to_string()]);
}

#[tokio::test]
async fn client_maps_4xx_recipient_reply_to_temporary() {
    let server =
        FakeMx::start(FakeMxConfig::default().rcpt("bob@example.com", 451, "4.7.1 greylisted"))
            .await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("temp", "temp body");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), None).deliver(&request).await.unwrap();
    assert!(report.delivered.is_empty());
    assert_eq!(report.temporary.len(), 1);
    assert_eq!(report.temporary[0].code, 451);
    assert_eq!(report.temporary[0].status.as_deref(), Some("4.7.1"));
}

#[tokio::test]
async fn client_streams_large_message_with_bdat_chunking() {
    let server = FakeMx::start(FakeMxConfig::default().with_bdat()).await;
    let dir = TempDir::new().unwrap();
    // 2.5 MiB：远超单块缓冲，验证多块 BDAT 的字节完整性。
    let mut body = Vec::with_capacity(3_000_000);
    body.extend_from_slice(b"Subject: big\r\nFrom: alice@example.com\r\n\r\n");
    for index in 0..40_000u32 {
        body.extend_from_slice(format!("line {index:06} padding padding padding\r\n").as_bytes());
    }
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let mut configured = client_config(server.port(), None);
    configured.timeouts = fast_timeouts();
    configured.bdat_chunk_size = 256 * 1024;
    let report = SmtpClient::new(Arc::new(configured))
        .deliver(&request)
        .await
        .unwrap();
    assert_eq!(report.delivered, recipients);
    let captured = server.messages();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].used_bdat, "CHUNKING 通告时必须走 BDAT");
    assert_eq!(captured[0].data.len(), body.len());
    assert_eq!(captured[0].data, body);
}

#[tokio::test]
async fn client_rejects_eight_bit_body_when_peer_lacks_8bitmime() {
    let server = FakeMx::start(FakeMxConfig::default().with_caps(&["SIZE 52428800"])).await;
    let dir = TempDir::new().unwrap();
    let mut body = message_bytes("utf8", "body with 8bit: ");
    body.push(0xE4);
    body.push(0xB8);
    body.push(0xAD);
    body.extend_from_slice(b"\r\n");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let error = client(server.port(), None)
        .deliver(&request)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::EightBitNotSupported));
    assert!(!error.is_temporary());
    assert_eq!(error.status(), "5.6.3");
    assert!(server.messages().is_empty(), "8bit 降级时不得完成 DATA");
}

#[tokio::test]
async fn client_times_out_waiting_for_greeting() {
    let server = FakeMx::start(FakeMxConfig {
        greeting_delay: std::time::Duration::from_secs(2),
        ..FakeMxConfig::default()
    })
    .await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("slow", "slow greeting");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let mut configured = client_config(server.port(), None);
    configured.timeouts = fast_timeouts();
    configured.timeouts.greeting = std::time::Duration::from_millis(100);
    let error = SmtpClient::new(Arc::new(configured))
        .deliver(&request)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Timeout { phase: "greeting" }));
    assert!(error.is_temporary());
    assert_eq!(error.status(), "4.4.1");
}

#[tokio::test]
async fn client_rejects_message_over_peer_size_limit() {
    let server = FakeMx::start(FakeMxConfig::default().with_caps(&["SIZE 1000"])).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("big", &"x".repeat(4000));
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), None).deliver(&request).await.unwrap();
    assert!(report.delivered.is_empty());
    assert_eq!(report.permanent.len(), 1);
    assert_eq!(report.permanent[0].status.as_deref(), Some("5.3.4"));
    assert!(server.messages().is_empty(), "超 SIZE 时不应进入 DATA");
}

#[tokio::test]
async fn client_tries_next_address_after_connection_failure() {
    let server = FakeMx::start(FakeMxConfig::default()).await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("addr", "address fallback");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    // 192.0.2.1 是 TEST-NET-1，建连会失败/超时；第二个地址才可达。
    let addrs = [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &addrs,
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let mut configured = client_config(server.port(), None);
    configured.timeouts = fast_timeouts();
    configured.timeouts.connect = std::time::Duration::from_millis(500);
    let report = SmtpClient::new(Arc::new(configured))
        .deliver(&request)
        .await
        .unwrap();
    assert_eq!(report.delivered, recipients);
    assert_eq!(server.messages().len(), 1);
}

#[tokio::test]
async fn client_reports_connection_refused_as_temporary() {
    let port = closed_port();
    let dir = TempDir::new().unwrap();
    let body = message_bytes("refused", "connection refused");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let error = client(port, None).deliver(&request).await.unwrap_err();
    assert!(matches!(error, ClientError::Connect { .. }));
    assert!(error.is_temporary());
    assert_eq!(error.status(), "4.4.2");
}

#[tokio::test]
async fn client_continues_plaintext_when_starttls_rejected_opportunistically() {
    let server = FakeMx::start(FakeMxConfig {
        caps: vec!["SIZE 52428800".into(), "8BITMIME".into(), "STARTTLS".into()],
        starttls_reply: Some((454, "4.7.0 TLS temporarily unavailable".into())),
        ..FakeMxConfig::default()
    })
    .await;
    let dir = TempDir::new().unwrap();
    let body = message_bytes("starttls-454", "plaintext after 454");
    let path = write_message(&dir, &body);
    let recipients = vec!["bob@example.com".to_string()];
    let request = DeliveryRequest {
        mx_host: "localhost",
        addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        mail_from: "<alice@example.com>",
        recipients: &recipients,
        message_path: &path,
        message_size: body.len() as u64,
        policy: DeliveryPolicy::Opportunistic,
    };
    let report = client(server.port(), None).deliver(&request).await.unwrap();
    assert_eq!(report.tls, TlsOutcome::PlaintextAfterTlsFailure);
    assert!(
        report
            .tls_failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("starttls-rejected")
    );
    assert_eq!(report.delivered, recipients);
    assert!(!server.messages()[0].used_starttls);
}
