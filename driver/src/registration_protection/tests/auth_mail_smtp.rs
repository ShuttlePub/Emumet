//! 認証メール (E4) の実送信経路の試験。ローカル SMTP 模擬に実際の TCP 接続で送る。
//! 本文の前後の応答・開始期限・分類・readiness に渡す証拠を確かめる。

use super::smtp_mock::{MockSmtp, SmtpScript};
use super::{smtp_env, EnvSource, SmtpEmailTransport, SmtpSettings};
use base64::Engine;
use kernel::interfaces::repository::{
    AuthMailClass, AuthMailDelivery, AuthMailTransport, NotAttempted, RenderedMail,
};
use kernel::prelude::entity::ProviderOutcome;
use std::time::{Duration, Instant};

const SITE_HOST: &str = "emumet.example";

fn env(port: u16) -> EnvSource {
    smtp_env(port).with("AUTH_MAIL_SITE_HOST", SITE_HOST)
}

fn transport(port: u16, timeout: Duration) -> SmtpEmailTransport {
    SmtpEmailTransport::new(SmtpSettings::from_source_allowing_plaintext_with_timeout(
        &env(port),
        timeout,
    ))
}

fn script() -> SmtpScript {
    SmtpScript {
        credentials: Some(("mailer".to_string(), "smtp-password-0123456789".to_string())),
        ..SmtpScript::default()
    }
}

fn mail() -> RenderedMail {
    RenderedMail {
        subject: "ログインコード".to_string(),
        text: "246810\n\nEmumet (emumet.example) 以外の画面には入力しないでください".to_string(),
        html: "<p>246810</p>".to_string(),
    }
}

async fn send(script: SmtpScript, timeout: Duration) -> (AuthMailDelivery, MockSmtp) {
    let server = MockSmtp::start(script).await;
    let delivery = transport(server.port(), timeout)
        .send_auth_mail(
            "alice@example.com",
            &mail(),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
    (delivery, server)
}

/// application が readiness に書く条件 (SMTP の対話の後の失敗で、設定不正か一時障害) と同じ判定。
fn recordable(delivery: &AuthMailDelivery) -> bool {
    delivery.readiness.is_some_and(|result| {
        matches!(
            result.outcome,
            ProviderOutcome::ConfigurationInvalid | ProviderOutcome::TemporarilyUnavailable
        )
    })
}

fn decoded_subject(data: &str) -> String {
    let mut out = String::new();
    let mut in_subject = false;
    for line in data.lines() {
        let rest = if let Some(rest) = line.strip_prefix("Subject: ") {
            in_subject = true;
            rest
        } else if in_subject && line.starts_with(' ') {
            line.trim_start()
        } else {
            in_subject = false;
            continue;
        };
        for word in rest.split_whitespace() {
            let inner = word
                .strip_prefix("=?utf-8?b?")
                .or_else(|| word.strip_prefix("=?UTF-8?B?"))
                .and_then(|w| w.strip_suffix("?="))
                .expect("a base64 encoded word");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(inner)
                .unwrap();
            out.push_str(&String::from_utf8(bytes).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn auth_mail_smtp_delivers_a_multipart_mail_to_one_recipient() {
    let (delivery, server) = send(script(), Duration::from_secs(5)).await;
    assert_eq!(delivery.class, AuthMailClass::Accepted);
    assert!(delivery.readiness.is_none());
    let mails = server.mails();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].rcpt.len(), 1);
    assert!(mails[0].rcpt[0].contains("alice@example.com"));
    assert!(mails[0].from.contains("no-reply@example.com"));
    assert!(mails[0].data.contains("multipart/alternative"));
    assert!(mails[0].data.contains("Emumet <no-reply@example.com>"));
    assert_eq!(decoded_subject(&mails[0].data), "ログインコード");
    assert_eq!(
        server
            .commands()
            .iter()
            .filter(|c| c.to_ascii_uppercase().starts_with("DATA"))
            .count(),
        1
    );
}

#[tokio::test]
async fn auth_mail_smtp_final_reply_must_be_2xx_to_be_accepted() {
    // DATA の終わりへの応答が 250 なら受理、354 (3xx) は受理も拒否も確定しない。
    let (accepted, _) = send(
        SmtpScript {
            data_reply: "250 queued".to_string(),
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(accepted.class, AuthMailClass::Accepted);

    let (undecided, server) = send(
        SmtpScript {
            data_reply: "354 more please".to_string(),
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(undecided.class, AuthMailClass::Unknown);
    assert!(!recordable(&undecided));
    assert!(undecided.readiness.is_none());
    assert!(server.mails().is_empty());
}

#[tokio::test]
async fn auth_mail_smtp_does_not_send_the_body_unless_data_is_answered_with_354() {
    let (delivery, server) = send(
        SmtpScript {
            data_command_reply: Some("250 not a go-ahead".to_string()),
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert_ne!(delivery.class, AuthMailClass::Accepted);
    assert_eq!(delivery.class, AuthMailClass::Temporary);
    assert!(!recordable(&delivery));
    assert!(server.mails().is_empty());
}

#[tokio::test]
async fn auth_mail_smtp_classifies_failures_by_whether_the_body_was_sent() {
    // 本文の前の時間切れ (DATA に応答しない) は Temporary。
    let (before_body, _) = send(
        SmtpScript {
            silent_on: Some("DATA".to_string()),
            ..script()
        },
        Duration::from_millis(800),
    )
    .await;
    assert_eq!(before_body.class, AuthMailClass::Temporary);
    assert!(!recordable(&before_body));

    // 本文の後に応答しない (全体の timeout の分岐)・本文の後に切断は Unknown。
    let (silent, _) = send(
        SmtpScript {
            silent_data_end: true,
            ..script()
        },
        Duration::from_millis(800),
    )
    .await;
    assert_eq!(silent.class, AuthMailClass::Unknown);
    assert!(!recordable(&silent));
    let (closed, _) = send(
        SmtpScript {
            close_after_body: true,
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(closed.class, AuthMailClass::Unknown);
    assert!(!recordable(&closed));

    // 4xx は Temporary、5xx は段を問わず Permanent。
    for (script, class) in [
        (
            SmtpScript {
                data_reply: "451 try later".to_string(),
                ..script()
            },
            AuthMailClass::Temporary,
        ),
        (
            SmtpScript {
                data_reply: "554 rejected".to_string(),
                ..script()
            },
            AuthMailClass::Permanent,
        ),
        (
            SmtpScript {
                rcpt_reply: "550 no such user".to_string(),
                ..script()
            },
            AuthMailClass::Permanent,
        ),
        (
            SmtpScript {
                mail_reply: "553 bad sender".to_string(),
                ..script()
            },
            AuthMailClass::Permanent,
        ),
    ] {
        let (delivery, _) = send(script, Duration::from_secs(5)).await;
        assert_eq!(delivery.class, class);
    }
}

#[tokio::test]
async fn auth_mail_smtp_only_records_failures_before_the_recipient_is_presented() {
    // RCPT への 550、DATA への 4xx は provider の障害として記録しない。
    for script in [
        SmtpScript {
            rcpt_reply: "550 no such user".to_string(),
            ..script()
        },
        SmtpScript {
            data_reply: "451 try later".to_string(),
            ..script()
        },
    ] {
        let (delivery, _) = send(script, Duration::from_secs(5)).await;
        assert!(!recordable(&delivery), "{:?}", delivery.class);
    }
    // MAIL FROM への 421・AUTH への 535 は記録する候補で、観測時刻は試行の開始以上、いまの時刻以下。
    let started = time::OffsetDateTime::now_utc();
    let (mail_from, _) = send(
        SmtpScript {
            mail_reply: "421 service not available".to_string(),
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert!(recordable(&mail_from));
    let observed = mail_from
        .readiness
        .unwrap()
        .observed_at
        .expect("an observation time");
    assert!(observed >= started - time::Duration::milliseconds(1));
    assert!(observed <= time::OffsetDateTime::now_utc() + time::Duration::milliseconds(1));
    let (auth, _) = send(
        SmtpScript {
            credentials: Some((
                "mailer".to_string(),
                "another-password-01234567".to_string(),
            )),
            ..script()
        },
        Duration::from_secs(5),
    )
    .await;
    assert!(recordable(&auth));
    assert!(auth.diagnostic.is_some());
}

#[tokio::test]
async fn auth_mail_smtp_connection_refused_is_temporary_and_recordable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let delivery = transport(port, Duration::from_secs(5))
        .send_auth_mail(
            "alice@example.com",
            &mail(),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
    assert_eq!(delivery.class, AuthMailClass::Temporary);
    assert!(recordable(&delivery));
}

#[tokio::test]
async fn auth_mail_smtp_does_not_connect_after_the_start_deadline() {
    let server = MockSmtp::start(script()).await;
    let delivery = transport(server.port(), Duration::from_secs(5))
        .send_auth_mail(
            "alice@example.com",
            &mail(),
            Instant::now() - Duration::from_millis(1),
        )
        .await;
    assert_eq!(
        delivery.class,
        AuthMailClass::NotAttempted(NotAttempted::Expired)
    );
    assert!(delivery.readiness.is_none());
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn auth_mail_smtp_local_failures_are_permanent_without_readiness() {
    let server = MockSmtp::start(script()).await;
    let delivery = transport(server.port(), Duration::from_secs(5))
        .send_auth_mail(
            "not an address",
            &mail(),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
    assert_eq!(delivery.class, AuthMailClass::Permanent);
    assert!(delivery.readiness.is_none());
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

#[tokio::test]
async fn auth_mail_site_host_is_required_and_validated() {
    let build = |host: Option<&str>| {
        let mut source = smtp_env(2525);
        if let Some(host) = host {
            source = source.with("AUTH_MAIL_SITE_HOST", host);
        }
        SmtpEmailTransport::new(SmtpSettings::from_source_allowing_plaintext(&source))
    };
    assert!(!build(None).usable());
    for bad in [
        "https://x.example",
        "x.example/y",
        "emumet.例",
        "x y.example",
        " emumet.example",
        "emumet.example ",
        "",
    ] {
        assert!(!build(Some(bad)).usable(), "{bad}");
    }
    let good = build(Some("Emumet.Example:3000"));
    assert!(good.usable());
    assert_eq!(good.site_host().as_deref(), Some("emumet.example:3000"));
    assert!(build(Some("localhost:3000")).usable());

    // 使えない設定では接続せず NotAttempted(Unusable)。
    let server = MockSmtp::start(script()).await;
    let unusable = SmtpEmailTransport::new(SmtpSettings::from_source_allowing_plaintext(
        &smtp_env(server.port()),
    ));
    let delivery = unusable
        .send_auth_mail(
            "alice@example.com",
            &mail(),
            Instant::now() + Duration::from_secs(30),
        )
        .await;
    assert_eq!(
        delivery.class,
        AuthMailClass::NotAttempted(NotAttempted::Unusable)
    );
    assert_eq!(
        server.connections.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}
