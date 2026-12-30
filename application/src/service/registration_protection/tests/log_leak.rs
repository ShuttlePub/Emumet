//! 保護の経路 (最終送信・bot token の検証・canary の配送・provider 障害・maintenance) は、
//! 登録者のメールアドレス・確認コード・bot token・送信元アドレスを tracing に出さない。
//! 実 PostgreSQL + fake provider。失敗・拒否・障害の経路を含めて全レベルのログを検査する。

use super::*;
use crate::service::registration_enforcement::{
    EnforceRegistrationUseCase, RegistrationAttempt, RegistrationVerdict,
};
use kernel::test_utils::LogCapture;

const APPLICANT: &str = "leak.applicant+case@example.com";
const OTHER_APPLICANT: &str = "second.leak.applicant@example.com";
const SOURCE: &str = "203.0.113.77";
const BOT_TOKEN: &str = "BotTokenLeakCheck-OOOO5555";
const BAD_BOT_TOKEN: &str = "RejectedBotTokenLeakCheck-PPPP6666";
const FLOW: &str = "89c3e9c6-9a10-4e1c-ae02-a04b53cc4166";

fn timeout_fault(at: OffsetDateTime) -> ProviderResult {
    ProviderResult::new(
        ProviderOutcome::TemporarilyUnavailable,
        ReasonCode::Timeout,
        TransportClass::Timeout,
    )
    .at_stage(CheckStage::Connect)
    .observed(at)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn protection_flows_never_log_emails_codes_tokens_or_source_addresses() {
    let capture = LogCapture::start();
    let f = Fixture::new().await;
    f.ready_and_open().await;

    // 最終送信: 受理・bot token の不足・未確認のメール・不正な token。
    for (email_verified, token) in [
        (true, Some(BOT_TOKEN)),
        (true, None),
        (false, Some(BOT_TOKEN)),
        (false, Some(BAD_BOT_TOKEN)),
    ] {
        let verdict = f
            .module
            .enforce_registration(RegistrationAttempt {
                flow_id: FLOW,
                email: APPLICANT,
                email_verified,
                bot_token: token,
            })
            .await
            .unwrap();
        assert!(matches!(
            verdict,
            RegistrationVerdict::Accept | RegistrationVerdict::Reject
        ));
    }
    let _ = f
        .module
        .verify_registration_bot_token(BAD_BOT_TOKEN, Some(SOURCE))
        .await;
    // 固定 canary への実送信 (確認コードを含むメール)。
    f.module
        .verify_registration_protection(&f.admin(), Protection::Email)
        .await
        .unwrap();
    let (_, code) = f.last_sent();

    // provider 障害 (メール送信・Siteverify の timeout) と、障害下の検証・maintenance。
    let at = OffsetDateTime::now_utc();
    *f.module.email.canary_send.lock().unwrap() = timeout_fault(at);
    *f.module.turnstile.verify.lock().unwrap() = timeout_fault(at);
    *f.module.email.probe.lock().unwrap() = timeout_fault(at);
    *f.module.turnstile.probe.lock().unwrap() = timeout_fault(at);
    let _ = f
        .module
        .verify_registration_bot_token(BOT_TOKEN, Some(SOURCE))
        .await;
    let _ = f
        .module
        .enforce_registration(RegistrationAttempt {
            flow_id: FLOW,
            email: OTHER_APPLICANT,
            email_verified: true,
            bot_token: Some(BOT_TOKEN),
        })
        .await;
    let _ = f
        .module
        .run_registration_protection_maintenance(Duration::seconds(30))
        .await;

    capture.assert_sees("sqlx::query");
    capture.assert_absent(&[
        ("applicant email", APPLICANT),
        ("applicant local part", "leak.applicant"),
        ("second applicant email", OTHER_APPLICANT),
        ("confirmation code", code.as_str()),
        ("bot token", BOT_TOKEN),
        ("rejected bot token", BAD_BOT_TOKEN),
        ("source address", SOURCE),
    ]);
}
