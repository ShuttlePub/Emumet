//! Real Kratos + production Axum routers + PostgreSQL + the E4 auth mail listener and worker. Only
//! the external providers, the BFF and the authenticator are fake.
//! Run via e2e/registration-enforcement/run.sh, never against a shared database.
//!
//! D15 rows (provider states) used by T1: 1 both protections work, 2 Bot only, 3 Email only,
//! 4 both temporarily down, 5 both configurations lost, 6 closed by an administrator, 7 override
//! without protection, 8 override with protection restored, 9 automatic resume after 4,
//! 10 restored after 5 but still latched, 11 manual reopen.
use super::*;

mod fixtures;
mod harness;
#[path = "../../tests/support/mail_code.rs"]
mod mail_code;
mod passkey;

use application::service::registration_gate_webhook::DeliverRegistrationGateWebhooksUseCase;
use application::service::registration_protection::RegistrationProtectionReadinessUseCase;
use driver::kratos_admin::KratosAdminClient;
use driver::registration_enforcement_probe::{HttpKratosEnforcementProbe, ProbeTargetSettings};
use fixtures::{Rule, Step};
use harness::*;
use kernel::interfaces::auth_assurance::{
    DependOnRegisteredIdentifierLookup, ReauthWindow, RegisteredIdentifierLookup,
};
use kernel::interfaces::auth_settings::{PasskeyCredentialId, PasskeyCredentialReader};
use passkey::Passkey;
use reqwest::StatusCode as Http;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const PUBLIC: &str = "http://127.0.0.1:19433";
const ADMIN: &str = "http://127.0.0.1:19434";
/// The WebAuthn origin of the rendered configuration.
const ORIGIN: &str = "http://localhost:3000";
const CLOSED: Expect = Expect {
    decision: Decision::AdminClosed,
    closed: true,
    ..Expect::ACCEPT
};

fn bot() -> Value {
    json!({"bot_token": format!("valid-{}", uuid::Uuid::new_v4())})
}

async fn healthy(app: &Harness) {
    app.email_outage(None);
    app.bot_mode.store(BOT_HEALTHY, Ordering::SeqCst);
    app.maintenance().await;
}

/// Both protections verified and the gate opened.
async fn open_gate(app: &Harness) -> Window {
    app.probe().await;
    app.bootstrap(true, true).await;
    // Opening clears latches: there must be none.
    app.fresh(CLOSED).await;
    app.command("open", false, Http::OK).await;
    app.fresh(Expect::ACCEPT).await
}

/// E3-2a (9): only the two known templates were mailed and E4 never refused a delivery.
async fn finish_checks(app: &Harness) {
    let unknown: i64 = app
        .kratos_scalar(
            "SELECT count(*) FROM courier_messages WHERE template_type <> $1 \
             AND template_type <> 'registration_code_valid'",
            "login_code_valid",
        )
        .await;
    assert_eq!(unknown, 0);
    assert_eq!(app.proxy.rejected(), 0);
}

/// q08 (a): login and authenticated Account additions never touch the registration guard.
async fn login_and_two_accounts(app: &mut Harness, phase: &str, expect: Expect) {
    let email = address("login");
    app.create_identity(&email).await;
    let window = app.fresh(expect).await;
    within(window);
    assert_eq!(
        app.permit("registration", &address("denied")).await["allowed"],
        false
    );
    app.intact(expect).await;
    app.wait_for_hook_quiescence().await;
    let before = app.hook_total();
    let delivered = app.smtp.data_count(&email);
    let session = app.login(&email).await;
    assert_eq!(app.smtp.data_count(&email), delivered + 1);
    let admin = app.token.clone();
    app.sign_in_as(
        session["session"]["identity"]["id"]
            .as_str()
            .expect("real login identity"),
    );
    for name in ["First", "Second"] {
        app.post(
            "/api/v1/accounts",
            json!({
                "name": format!("e3-{name}-{}", uuid::Uuid::new_v4()),
                "is_bot": false,
                "profile_username": format!("u{}", uuid::Uuid::new_v4().simple()),
            }),
            Http::CREATED,
        )
        .await;
    }
    app.token = admin;
    app.wait_for_hook_quiescence().await;
    assert_eq!(app.hook_total(), before, "{phase}");
    app.intact(expect).await;
    println!("D15 q08_{phase}_login_accounts_hook_delta_zero ok");
}

/// The passkey step of a browser registration flow; returns what Kratos answered.
async fn register_passkey(app: &Harness, email: &str) -> (Http, Value) {
    let flow = app.flow("registration", true).await;
    let (status, step) = app
        .submit(
            &flow,
            json!({"method": "profile", "traits": {"email": email}}),
        )
        .await;
    assert_eq!(status, Http::BAD_REQUEST, "{step}");
    let create = node(&step, "passkey_create_data").expect("passkey is offered");
    let (_, credential) = Passkey::create(&create);
    app.submit(
        &flow,
        json!({
            "method": "passkey",
            "passkey_register": credential,
            "traits": {"email": email},
        }),
    )
    .await
}

/// A TCP forwarder, so that one Kratos can be probed as another target.
async fn forwarder(to: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        while let Ok((mut inbound, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut outbound) = tokio::net::TcpStream::connect(to).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                }
            });
        }
    });
    (url, task)
}

async fn reserved_identities(app: &Harness) -> i64 {
    app.kratos_scalar(
        "SELECT count(*) FROM identities WHERE traits::jsonb ->> 'email' LIKE $1",
        "%@registration-canary.invalid",
    )
    .await
}

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_d15_q01_through_q11() {
    let mut app = Harness::start().await;
    kratos_recreation_keeps_the_database(&app).await;
    removed_flows_and_methods(&app).await;

    // ---- q05: configuration alone, or the periodic worker, never makes a protection ready. ----
    app.probe().await;
    app.module().sync_registration_observation().await.unwrap();
    app.command("open", false, Http::UNPROCESSABLE_ENTITY).await;
    app.maintenance().await;
    app.command("open", false, Http::UNPROCESSABLE_ENTITY).await;
    let unverified = address("q05-unverified");
    let window = app.fresh(CLOSED).await;
    within(window);
    assert_eq!(
        app.permit("registration", &unverified).await["allowed"],
        false
    );
    app.intact(CLOSED).await;
    for body in [
        json!({"token": "valid-bootstrap"}),
        json!({"challenge_id": "x", "code": "12345678"}),
    ] {
        app.post(
            &format!("{GATE}/protections/bot/verify"),
            body,
            Http::BAD_REQUEST,
        )
        .await;
    }
    println!("D15 q05_api_verified_readiness ok");

    // ---- row 1: both protections (E3-2a (1)(2)(3), q01). ----
    let window = open_gate(&app).await;
    let email = format!("Upper-{}@Example.test", uuid::Uuid::new_v4().simple());
    for email in [address("q01-both"), email] {
        within(window);
        let sent = app.send("registration", false, &email).await;
        app.accepted(&sent, bot(), window).await;
        assert_eq!(
            app.outbox(&sent.permit_id).await,
            [("sent".into(), None, 1)]
        );
        assert_eq!(app.smtp.data_count(&email), 1);
    }
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", true, &address("q01-bot-missing"))
        .await;
    app.rejected(&sent, json!({}), window, RegistrationVerdict::Reject)
        .await;
    // A traditional browser form without the Bot token fails closed as well.
    within(window);
    let sent = app
        .send("registration", true, &address("q01-browser-form"))
        .await;
    within(window);
    let total = app.hook_total();
    let denied = app.hook_count("code", RegistrationVerdict::Reject);
    let response = sent
        .flow
        .client
        .post(sent.flow.action())
        .header("Accept", "application/json")
        .form(&[
            ("method", "code"),
            ("code", sent.code.as_str()),
            ("traits.email", sent.email.as_str()),
            ("csrf_token", &node(&sent.flow.json, "csrf_token").unwrap()),
        ])
        .send()
        .await
        .unwrap();
    app.intact(Expect::ACCEPT).await;
    assert!(!response.status().is_success(), "{}", response.status());
    app.deny(&sent.email).await;
    assert_eq!(app.hook_total(), total + 1);
    assert_eq!(
        app.hook_count("code", RegistrationVerdict::Reject),
        denied + 1
    );

    // Gate closed for a moment: a public send without a permit is suppressed (E3-2a (3)).
    app.command("close", false, Http::OK).await;
    let suppressed = address("no-permit");
    let window = app.fresh(CLOSED).await;
    within(window);
    assert_eq!(
        app.permit("registration", &suppressed).await["allowed"],
        false
    );
    app.intact(CLOSED).await;
    let flow = app.flow("registration", false).await;
    app.request_code(&flow, &suppressed, None).await;
    wait_suppressed(&app, &suppressed).await;
    assert_eq!(app.smtp.data_count(&suppressed), 0);
    app.deny(&suppressed).await;
    app.fresh(CLOSED).await;
    app.command("open", false, Http::OK).await;

    // ---- rows 2 and 3: only the working side is enforced (q07). ----
    app.email_outage(Some(Rule::Rcpt451));
    app.maintenance().await;
    let window = app.fresh(Expect::ACCEPT).await;
    // Email is not operational, yet the code is delivered and the registration works.
    let sent = app
        .send("registration", false, &address("q07-bot-working"))
        .await;
    app.accepted(&sent, bot(), window).await;
    within(window);
    let sent = app
        .send("registration", false, &address("q07-bot-required"))
        .await;
    app.rejected(&sent, json!({}), window, RegistrationVerdict::Reject)
        .await;
    app.email_outage(None);
    app.bot_mode.store(BOT_DOWN, Ordering::SeqCst);
    app.maintenance().await;
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", false, &address("q07-email-working"))
        .await;
    app.accepted(&sent, json!({}), window).await;
    println!("D15 q01_either_email_or_bot_and_both_effective ok");
    println!("D15 q07_single_provider_outage_continues ok");

    // ---- row 4 and 9: temporary rejection and automatic resume (q06). ----
    healthy(&app).await;
    let window = app.fresh(Expect::ACCEPT).await;
    let pending = app
        .send("registration", false, &address("q06-both-down"))
        .await;
    within(window);
    let down = Expect {
        decision: Decision::TemporaryReject,
        ..Expect::ACCEPT
    };
    app.email_outage(Some(Rule::Rcpt451));
    app.bot_mode.store(BOT_DOWN, Ordering::SeqCst);
    app.maintenance().await;
    let window = app.fresh(down).await;
    app.rejected(
        &pending,
        bot(),
        window,
        RegistrationVerdict::TemporarilyUnavailable,
    )
    .await;
    login_and_two_accounts(&mut app, "temporary_reject", down).await;
    healthy(&app).await;
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", true, &address("q06-auto-resume"))
        .await;
    app.accepted(&sent, bot(), window).await;
    println!("D15 q06_temporary_outage_auto_resume ok");

    // ---- row 5, 10 and 11: configuration loss stays latched until reopened (q02, q03). ----
    let window = app.fresh(Expect::ACCEPT).await;
    let during_loss = app
        .send("registration", false, &address("q02-config-loss"))
        .await;
    within(window);
    let after_restore = app
        .send("registration", true, &address("q03-restored-latched"))
        .await;
    within(window);
    let lost = Expect {
        decision: Decision::Stopped,
        config_lost: true,
        ..Expect::ACCEPT
    };
    app.email_outage(Some(Rule::Rcpt550));
    app.bot_mode.store(BOT_BAD_SECRET, Ordering::SeqCst);
    app.maintenance().await;
    let window = app.fresh(lost).await;
    app.rejected(&during_loss, bot(), window, RegistrationVerdict::Reject)
        .await;
    app.command("open", false, Http::UNPROCESSABLE_ENTITY).await;
    login_and_two_accounts(&mut app, "config_lost", lost).await;
    println!("D15 q02_config_loss_stops ok");
    healthy(&app).await;
    let window = app.fresh(lost).await;
    app.rejected(&after_restore, bot(), window, RegistrationVerdict::Reject)
        .await;
    login_and_two_accounts(&mut app, "restored_latched", lost).await;
    app.command("open", false, Http::OK).await;
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", false, &address("q03-manual-reopen"))
        .await;
    app.accepted(&sent, bot(), window).await;

    // ---- row 6: a flow opened before a manual closure is denied (q03, q04, (5)(ii)). ----
    let window = app.fresh(Expect::ACCEPT).await;
    let old = app
        .send("registration", false, &address("old-flow-closed"))
        .await;
    within(window);
    let invitation = app
        .send("registration", false, &address("q04-fake-invitation"))
        .await;
    within(window);
    app.command("close", false, Http::OK).await;
    let window = app.fresh(CLOSED).await;
    app.rejected(
        &old,
        json!({"bot_token": "valid-old", "override": true}),
        window,
        RegistrationVerdict::Reject,
    )
    .await;
    app.rejected(
        &invitation,
        json!({"bot_token": "valid-invitation", "invitation": "self-asserted", "override": true}),
        window,
        RegistrationVerdict::Reject,
    )
    .await;
    app.maintenance().await;
    app.intact(CLOSED).await;
    login_and_two_accounts(&mut app, "admin_closed", CLOSED).await;
    println!("D15 q03_manual_reopen_and_old_flow_closure ok");
    println!("D15 q04_no_public_invitation_bypass_no_invitation_feature ok");
    println!("D15 q08_login_and_authenticated_account_additions ok");
    app.command("open", false, Http::OK).await;

    // ---- row 7 and 8: override (q09, q10). ----
    let window = app.fresh(Expect::ACCEPT).await;
    let unprotected = app
        .send("registration", false, &address("q09-override"))
        .await;
    within(window);
    app.email_outage(Some(Rule::Rcpt451));
    app.bot_mode.store(BOT_DOWN, Ordering::SeqCst);
    app.maintenance().await;
    app.fresh(down).await;
    app.command("override", false, Http::BAD_REQUEST).await;
    app.command("override", true, Http::OK).await;
    let overridden = Expect {
        overridden: true,
        ..Expect::ACCEPT
    };
    let window = app.fresh(overridden).await;
    app.accepted(&unprotected, json!({}), window).await;
    println!("D15 q09_warning_ack_required ok");
    let override_before = app.get(GATE).await["override"].clone();
    let source_now = source(&app.smtp, true, true);
    within(window);
    app.restart(source_now).await;
    app.intact(overridden).await;
    healthy(&app).await;
    assert_eq!(app.get(GATE).await["override"], override_before);
    let window = app.fresh(overridden).await;
    let missing = app
        .send("registration", true, &address("q10-effective-missing"))
        .await;
    within(window);
    let effective = app
        .send("registration", false, &address("q10-effective"))
        .await;
    app.rejected(&missing, json!({}), window, RegistrationVerdict::Reject)
        .await;
    app.accepted(&effective, bot(), window).await;
    app.command("override/revoke", false, Http::OK).await;
    assert_eq!(app.get(GATE).await["override"]["active"], false);
    println!("D15 q10_override_persists_until_revoked_and_enforces_ready_protection ok");

    // A provider that does not answer is bounded and fails closed. Only Bot is effective here.
    app.email_outage(Some(Rule::Rcpt451));
    app.maintenance().await;
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", false, &address("provider-timeout"))
        .await;
    let began = Instant::now();
    // The unanswered call itself takes the only effective protection away.
    app.rejected(
        &sent,
        json!({"bot_token": "timeout"}),
        window.then(down),
        RegistrationVerdict::TemporarilyUnavailable,
    )
    .await;
    assert!(began.elapsed() < Duration::from_secs(10));
    app.observe_denied_after_processing("timeout_drained").await;
    healthy(&app).await;

    guard_boundaries(&mut app).await;
    settings_change_after_sending(&mut app).await;
    hook_removed(&mut app).await;
    four_targets_in_one_cycle(&mut app).await;
    notifications(&app).await;
    app.observe_denied_after_processing("suite_finished").await;
    finish_checks(&app).await;
}

/// E3-10 (4): replacing Kratos or starting the courier keeps the database and its contents.
async fn kratos_recreation_keeps_the_database(app: &Harness) {
    let email = address("survivor");
    app.create_identity(&email).await;
    let database = app.kratos.postgres_instance().await;
    app.kratos.start("guarded.json").await;
    let kratos = app.kratos.container_id("kratos").await;
    app.kratos.start_courier().await;
    assert_eq!(app.kratos.container_id("kratos").await, kratos);
    assert_eq!(app.kratos.postgres_instance().await, database);
    assert_eq!(app.identity_count(&email).await, 1);
}

/// E3-4: recovery and verification cannot be started; password is not a method.
async fn removed_flows_and_methods(app: &Harness) {
    for kind in ["recovery", "verification"] {
        for mode in ["api", "browser"] {
            let response = app
                .http
                .get(format!("{PUBLIC}/self-service/{kind}/{mode}"))
                .header("Accept", "application/json")
                .send()
                .await
                .unwrap();
            let status = response.status();
            assert!(
                status == Http::BAD_REQUEST || status == Http::NOT_FOUND,
                "{kind} {mode}: {status}"
            );
            println!("e3-observed {kind}_{mode}_status={}", status.as_u16());
        }
    }
    let email = address("password");
    for kind in ["login", "registration"] {
        let flow = app.flow(kind, false).await;
        let mut body = json!({"method": "password", "password": "Fixture-only-Password-4281!"});
        if kind == "login" {
            body["identifier"] = json!(email);
        } else {
            body["traits"] = json!({"email": email});
        }
        let (status, response) = app.submit(&flow, body).await;
        assert_eq!(status, Http::NOT_FOUND, "{kind}: {response}");
        assert!(response["session"].is_null());
    }
    assert_eq!(app.identity_count(&email).await, 0);
}

async fn wait_suppressed(app: &Harness, email: &str) {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        let rows: i64 = app
            .scalar(
                "SELECT count(*) FROM auth_mail_outbox WHERE recipient_hash = $1 \
                 AND status = 'suppressed' AND reason = 'no_permit_missing' AND permit_id IS NULL",
                &recipient_hash(email),
            )
            .await;
        if rows == 1 {
            return;
        }
        assert!(Instant::now() < until, "no suppressed row");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// E3-2a (4): the guard's failure and boundary cases.
async fn guard_boundaries(app: &mut Harness) {
    let window = app.fresh(Expect::ACCEPT).await;
    let slow = app.send("registration", false, &address("hook-slow")).await;
    within(window);
    app.set_hook_fault(HookFault::Slow);
    let (status, body) = app.finish(&slow, bot()).await;
    app.set_hook_fault(HookFault::None);
    app.intact(window.expect).await;
    assert!(!status.is_success(), "{body}");
    app.wait_for_hook_quiescence().await;
    app.deny(&slow.email).await;

    let window = app.fresh(Expect::ACCEPT).await;
    let unavailable = app.send("registration", false, &address("hook-503")).await;
    within(window);
    let faulted = app.hook_faulted();
    app.set_hook_fault(HookFault::Unavailable);
    let (status, body) = app.finish(&unavailable, bot()).await;
    app.set_hook_fault(HookFault::None);
    app.intact(window.expect).await;
    assert!(!status.is_success(), "{body}");
    assert!(app.hook_faulted() > faulted);
    app.deny(&unavailable.email).await;

    let window = app.fresh(Expect::ACCEPT).await;
    let refused = app.send("registration", false, &address("hook-down")).await;
    within(window);
    app.remove_hook_listener().await;
    // A new process has no pooled connection to the removed listener.
    app.kratos.start("guarded.json").await;
    within(window);
    let (status, body) = app.finish(&refused, bot()).await;
    app.intact(window.expect).await;
    assert!(!status.is_success(), "{body}");
    // The code itself is still good: what refused the registration is the unreachable hook.
    assert!(!message_ids(&body).contains(&4_040_003), "{body}");
    app.restore_hook().await;
    app.deny(&refused.email).await;

    let window = app.fresh(Expect::ACCEPT).await;
    let extra = app
        .send("registration", false, &address("extra-item"))
        .await;
    let mut payload = bot();
    payload["unknown_item"] = json!("ignored");
    app.accepted(&extra, payload, window).await;

    // Changing the address after the code was sent stops before the guard.
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app.send("registration", false, &address("traits-a")).await;
    within(window);
    let other = address("traits-b");
    let total = app.hook_total();
    let (status, body) = app
        .submit(
            &sent.flow,
            code_body(&sent.flow, &other, Some(&sent.code), bot()),
        )
        .await;
    app.intact(window.expect).await;
    assert_eq!(status, Http::BAD_REQUEST, "{body}");
    assert!(message_ids(&body).contains(&4_000_036), "{body}");
    assert_eq!(app.hook_total(), total);
    app.deny(&sent.email).await;
    app.deny(&other).await;

    // A passkey registration reaches the guard and is denied there.
    let window = app.fresh(Expect::ACCEPT).await;
    within(window);
    let email = address("passkey-direct");
    let denied = app.hook_count("passkey", RegistrationVerdict::Reject);
    let (status, body) = register_passkey(app, &email).await;
    app.intact(window.expect).await;
    assert!(!status.is_success(), "{body}");
    assert_eq!(
        app.hook_count("passkey", RegistrationVerdict::Reject),
        denied + 1,
        "{body}"
    );
    app.deny(&email).await;

    // Without the verification extension the address is never confirmed, override or not.
    app.kratos.start("kratos-unverified.json").await;
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", false, &address("unverified"))
        .await;
    app.rejected(&sent, bot(), window, RegistrationVerdict::Reject)
        .await;
    app.command("override", true, Http::OK).await;
    let overridden = Expect {
        overridden: true,
        ..Expect::ACCEPT
    };
    let window = app.fresh(overridden).await;
    let sent = app
        .send("registration", false, &address("unverified-override"))
        .await;
    app.rejected(&sent, bot(), window, RegistrationVerdict::Reject)
        .await;
    app.command("override/revoke", false, Http::OK).await;
    app.kratos.start("guarded.json").await;
    println!("E3 rc_d_guard_boundaries ok");
}

/// E3-2c (5)(i) and (7)(iii): the SMTP configuration changes between sending and submitting.
async fn settings_change_after_sending(app: &mut Harness) {
    let window = app.fresh(Expect::ACCEPT).await;
    let sent = app
        .send("registration", false, &address("smtp-changed"))
        .await;
    within(window);
    let changed =
        source(&app.smtp, true, true).with("REGISTRATION_EMAIL_FROM", "next@example.test");
    app.restart(changed).await;
    // The Email generation is new and unverified; the Bot protection keeps the gate accepting.
    let window = app.fresh(Expect::ACCEPT).await;
    let email_readiness = "SELECT row_to_json(r)::text FROM registration_protection_readiness r \
                           WHERE r.protection = $1";
    let before: String = app.scalar(email_readiness, "email").await;
    app.accepted(&sent, bot(), window).await;
    let after: String = app.scalar(email_readiness, "email").await;
    assert_eq!(after, before, "the guard does not record Email evidence");
    let restored = source(&app.smtp, true, true);
    within(window);
    app.restart(restored).await;
    app.intact(window.expect).await;
    app.bootstrap(true, false).await;
    app.intact(window.expect).await;
    println!("E3 smtp_change_after_sending ok");
}

/// E3-3 (2) on real Kratos: without the guard the canary creates identities; the monitor latches
/// before cleaning them up.
async fn hook_removed(app: &mut Harness) {
    app.fresh(Expect::ACCEPT).await;
    app.command("override", true, Http::OK).await;
    let overridden = Expect {
        overridden: true,
        ..Expect::ACCEPT
    };
    let window = app.fresh(overridden).await;
    let pending = app
        .send("registration", false, &address("enforcement-latched"))
        .await;
    within(window);
    let notified = app.lost_notifications().await;
    app.kratos.start("kratos-nohook.json").await;
    app.probe().await;
    let stopped = Expect {
        decision: Decision::Stopped,
        overridden: true,
        enforcement_lost: true,
        ..Expect::ACCEPT
    };
    app.expect_lost(stopped, notified).await;
    assert_eq!(reserved_identities(app).await, 0);
    let restarted = source(&app.smtp, true, true);
    // No window here: the evidence is gone on purpose.
    app.restart(restarted).await;
    app.expect_lost(stopped, notified).await;
    assert_eq!(app.get(GATE).await["decision"], "stopped");
    app.kratos.start("guarded.json").await;
    let window = app.fresh(stopped).await;
    app.rejected(&pending, bot(), window, RegistrationVerdict::Reject)
        .await;
    // Resuming with no working protection needs the warning again.
    app.email_outage(Some(Rule::Rcpt451));
    app.bot_mode.store(BOT_DOWN, Ordering::SeqCst);
    app.maintenance().await;
    app.fresh(stopped).await;
    app.command("open", false, Http::UNPROCESSABLE_ENTITY).await;
    app.command("override", false, Http::BAD_REQUEST).await;
    app.command("override", true, Http::OK).await;
    let window = app.fresh(overridden).await;
    let sent = app
        .send("registration", false, &address("enforcement-resume"))
        .await;
    app.accepted(&sent, json!({}), window).await;
    healthy(app).await;
    app.command("override/revoke", false, Http::OK).await;
    println!("D15 enforcement_hook_removed_negative_canary_restart_manual_reack ok");
}

/// E3-3 (1): four targets, each through both flow types, within one cycle.
async fn four_targets_in_one_cycle(app: &mut Harness) {
    let mut targets = vec![ProbeTargetSettings {
        public_url: format!("{PUBLIC}/"),
        admin_url: format!("{ADMIN}/"),
    }];
    let mut forwarders = Vec::new();
    for _ in 0..3 {
        let (public_url, public) = forwarder("127.0.0.1:19433").await;
        let (admin_url, admin) = forwarder("127.0.0.1:19434").await;
        forwarders.extend([public, admin]);
        targets.push(ProbeTargetSettings {
            public_url,
            admin_url,
        });
    }
    let module = (*app.module())
        .clone()
        .with_enforcement_probe(HttpKratosEnforcementProbe::new(targets));
    app.use_module(module);
    app.execute("DELETE FROM auth_mail_outbox WHERE status IN ('captured', 'consumed')")
        .await;
    // Count only the canaries of this cycle.
    app.execute("DELETE FROM registration_enforcement_canaries")
        .await;
    let permits: i64 = app
        .scalar(
            "SELECT count(*) FROM auth_mail_permits WHERE permit_id <> $1",
            "",
        )
        .await;
    let began = Instant::now();
    tokio::time::timeout(Duration::from_secs(20), app.probe())
        .await
        .expect("one cycle stays within its limit");
    println!("e3-metric v6_cycle_millis={}", began.elapsed().as_millis());
    assert!(app.current_evidence().await.is_some(), "all eight paths");
    let received: i64 = app
        .scalar(
            "SELECT count(*) FROM registration_enforcement_canaries \
             WHERE received_at IS NOT NULL AND settled AND probe_id <> $1",
            "",
        )
        .await;
    assert_eq!(received, 8);
    let consumed: i64 = app
        .scalar(
            "SELECT count(*) FROM auth_mail_outbox WHERE status = $1 AND code IS NULL",
            "consumed",
        )
        .await;
    assert_eq!(consumed, 8);
    assert_eq!(
        app.scalar::<i64>(
            "SELECT count(*) FROM auth_mail_permits WHERE permit_id <> $1",
            ""
        )
        .await,
        permits
    );
    assert!(app
        .smtp
        .rcpt_recipients()
        .iter()
        .all(|r| !r.ends_with("@registration-canary.invalid")));
    assert_eq!(reserved_identities(app).await, 0);
    for task in forwarders {
        task.abort();
    }
    println!("E3 four_targets_api_and_browser ok");
}

/// q11: the events are kept for the administrators and delivered to the Webhook.
async fn notifications(app: &Harness) {
    let notifications = app.get(&format!("{GATE}/notifications?limit=100")).await;
    assert!(notifications["unread_count"].as_u64().unwrap() > 0);
    let text = notifications.to_string();
    for kind in [
        "protection_degraded",
        "outage_started",
        "outage_recovered",
        "protection_lost_stopped",
        "enforcement_lost_stopped",
        "enforcement_restored",
        "override_started",
        "override_revoked",
    ] {
        assert!(text.contains(kind), "missing notification {kind}");
    }
    app.module()
        .deliver_registration_gate_webhooks(
            "e3-test",
            &kernel::prelude::entity::WebhookDeliveryPolicy {
                batch_size: 100,
                ..Default::default()
            },
            &|| 0.5,
            &|| false,
        )
        .await
        .unwrap();
    let requests = app.provider.received_requests().await.unwrap();
    let hooks: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/webhook")
        .collect();
    assert!(!hooks.is_empty());
    for kind in [
        "enforcement_lost_stopped",
        "enforcement_restored",
        "protection_degraded",
        "outage_started",
        "outage_recovered",
    ] {
        assert!(
            hooks
                .iter()
                .any(|r| String::from_utf8_lossy(&r.body).contains(kind)),
            "missing external webhook {kind}"
        );
    }
    println!("D15 q11_persistent_notifications_unread_and_e15w_webhook ok");
}

// ---- T2: code limits and flow expiry (V4, V5, E3-2a (5)-(8)). ----

/// A six-digit value that is not the code.
fn wrong(code: &str) -> &'static str {
    if code == "000000" {
        "111111"
    } else {
        "000000"
    }
}

const TOO_MANY: i64 = 4_000_001;

async fn submit_wrong(app: &Harness, sent: &Sent, times: usize) {
    for _ in 0..times {
        let (status, body) = app
            .submit(
                &sent.flow,
                code_body(&sent.flow, &sent.email, Some(wrong(&sent.code)), bot()),
            )
            .await;
        assert_eq!(status, Http::BAD_REQUEST, "{body}");
        assert!(!message_ids(&body).contains(&TOO_MANY), "{body}");
    }
}

async fn submit_count(app: &Harness, flow: &Flow) -> i32 {
    let table = if flow.kind == "registration" {
        "selfservice_registration_flows"
    } else {
        "selfservice_login_flows"
    };
    app.kratos_scalar(
        &format!("SELECT submit_count::int4 FROM {table} WHERE id::text = $1"),
        flow.id(),
    )
    .await
}

/// The submission of the right code is refused as one attempt too many.
async fn refused_as_too_many(app: &Harness, sent: &Sent) {
    let (status, body) = app.finish(sent, bot()).await;
    assert!(!status.is_success(), "{body}");
    assert!(message_ids(&body).contains(&TOO_MANY), "{body}");
    assert!(body["session"].is_null());
    println!(
        "e3-observed too_many kind={} status={} ids={:?}",
        sent.flow.kind,
        status.as_u16(),
        message_ids(&body)
    );
}

async fn login_subject(app: &Harness, label: &str) -> String {
    let email = address(label);
    app.create_identity(&email).await;
    email
}

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_code_flow_limits() {
    let app = Harness::start().await;
    open_gate(&app).await;
    for kind in ["login", "registration"] {
        for wrong_attempts in [4, 5, 6] {
            if kind == "registration" && wrong_attempts == 6 {
                continue;
            }
            let email = if kind == "login" {
                login_subject(&app, "limit").await
            } else {
                address("limit-registration")
            };
            let window = app.fresh(Expect::ACCEPT).await;
            let sent = app.send(kind, false, &email).await;
            within(window);
            if wrong_attempts == 6 {
                submit_wrong(&app, &sent, 5).await;
                let (status, body) = app
                    .submit(
                        &sent.flow,
                        code_body(&sent.flow, &sent.email, Some(wrong(&sent.code)), bot()),
                    )
                    .await;
                assert!(!status.is_success(), "{body}");
                assert!(message_ids(&body).contains(&TOO_MANY), "{body}");
                assert_eq!(submit_count(&app, &sent.flow).await, 5);
                continue;
            }
            submit_wrong(&app, &sent, wrong_attempts).await;
            if wrong_attempts == 4 {
                within(window);
                let (status, body) = app.finish(&sent, bot()).await;
                app.intact(window.expect).await;
                assert_eq!(status, Http::OK, "{body}");
                assert!(
                    !body["session"].is_null() || kind == "registration",
                    "{body}"
                );
                assert_eq!(submit_count(&app, &sent.flow).await, 5);
                assert_eq!(app.identity_count(&email).await, 1);
            } else {
                within(window);
                refused_as_too_many(&app, &sent).await;
                app.intact(window.expect).await;
                assert_eq!(submit_count(&app, &sent.flow).await, 5);
                if kind == "registration" {
                    assert_eq!(app.identity_count(&email).await, 0);
                }
            }
        }
    }

    // (6) a resend keeps the count of the flow; (7) a new flow starts at zero.
    let resent_email = login_subject(&app, "resend").await;
    let resent = app.send("login", false, &resent_email).await;
    submit_wrong(&app, &resent, 3).await;
    let new_flow_email = login_subject(&app, "new-flow").await;
    let abandoned = app.send("login", false, &new_flow_email).await;
    submit_wrong(&app, &abandoned, 3).await;
    tokio::time::sleep(Duration::from_secs(61)).await;

    let permit = app.permit_id("login", &resent_email).await;
    let known = app.known_mails();
    let delivered = app.smtp.data_count(&resent_email);
    assert_eq!(submit_count(&app, &resent.flow).await, 3);
    let (status, body) = app
        .submit(
            &resent.flow,
            json!({
                "method": "code",
                "resend": "code",
                "identifier": resent_email,
                "transient_payload": {"permit_id": permit},
            }),
        )
        .await;
    assert_eq!(status, Http::BAD_REQUEST, "{body}");
    let code = app.receive_code(&resent_email, &known).await;
    assert_eq!(app.smtp.data_count(&resent_email), delivered + 1);
    assert_eq!(submit_count(&app, &resent.flow).await, 3);
    let renewed = Sent {
        code,
        permit_id: permit,
        ..resent
    };
    submit_wrong(&app, &renewed, 2).await;
    refused_as_too_many(&app, &renewed).await;

    let fresh_flow = app.flow("login", false).await;
    assert_eq!(submit_count(&app, &fresh_flow).await, 0);
    let sent = app.send_on(fresh_flow, &new_flow_email).await;
    submit_wrong(&app, &sent, 4).await;
    let (status, body) = app.finish(&sent, json!({})).await;
    assert_eq!(status, Http::OK, "{body}");
    assert!(!body["session"].is_null());

    // (8) flows of one minute: sending does not extend them.
    app.kratos.start("kratos-flow1m.json").await;
    let window = app.fresh(Expect::ACCEPT).await;
    let began = Instant::now();
    let login_expired = login_subject(&app, "expired-login").await;
    let login_control = login_subject(&app, "control-login").await;
    let registration_expired = address("expired-registration");
    let registration_control = address("control-registration");
    let late_login = app.flow("login", false).await;
    let late_registration = app.flow("registration", false).await;
    let control_login = app.send("login", false, &login_control).await;
    within(window);
    let control_registration = app.send("registration", false, &registration_control).await;
    tokio::time::sleep_until((began + Duration::from_secs(30)).into()).await;
    let late_login = app.send_on(late_login, &login_expired).await;
    within(window);
    let late_registration = app.send_on(late_registration, &registration_expired).await;
    tokio::time::sleep_until((began + Duration::from_secs(40)).into()).await;
    let window = app.fresh(Expect::ACCEPT).await;
    for sent in [&control_login, &control_registration] {
        within(window);
        let (status, body) = app.finish(sent, bot()).await;
        app.intact(window.expect).await;
        assert_eq!(status, Http::OK, "{body}");
    }
    tokio::time::sleep_until((began + Duration::from_secs(70)).into()).await;
    let window = app.fresh(Expect::ACCEPT).await;
    for sent in [&late_login, &late_registration] {
        within(window);
        let (status, body) = app.finish(sent, bot()).await;
        app.intact(window.expect).await;
        assert_eq!(status, Http::GONE, "{body}");
        assert_eq!(body["error"]["id"], "self_service_flow_expired", "{body}");
        assert!(body["session"].is_null());
        println!(
            "e3-observed flow_expired kind={} status={}",
            sent.flow.kind,
            status.as_u16()
        );
    }
    assert_eq!(app.identity_count(&registration_expired).await, 0);
    app.kratos.start("guarded.json").await;
    app.fresh(Expect::ACCEPT).await;
    finish_checks(&app).await;
}

// ---- T3: courier redelivery (E3-2b). ----

async fn permit_row(app: &Harness, permit_id: &str) -> (bool, bool) {
    let consumed: bool = app
        .scalar(
            "SELECT consumed_at IS NOT NULL FROM auth_mail_permits WHERE permit_id = $1",
            permit_id,
        )
        .await;
    let row = !app.outbox(permit_id).await.is_empty();
    (consumed, row)
}

/// Kratos courier status: 1 queued, 2 sent, 3 processing, 4 abandoned.
async fn wait_courier_status(app: &Harness, email: &str, expected: i32) {
    let until = Instant::now() + Duration::from_secs(90);
    loop {
        let statuses: String = app
            .kratos_scalar(
                "SELECT coalesce(string_agg(status::text, ','), '') FROM courier_messages \
                 WHERE recipient = $1",
                email,
            )
            .await;
        if statuses == expected.to_string() {
            return;
        }
        assert!(Instant::now() < until, "courier status {statuses}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// A login code request whose courier deliveries follow `once` / `always`.
async fn planned_send(
    app: &Harness,
    label: &str,
    once: &[Step],
    always: Option<Step>,
) -> (String, String) {
    let email = login_subject(app, label).await;
    let permit = app.permit_id("login", &email).await;
    app.proxy.plan(&permit, once, always);
    let flow = app.flow("login", false).await;
    app.request_code(&flow, &email, Some(&permit)).await;
    (email, permit)
}

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_courier_redelivery() {
    let app = Harness::start().await;
    open_gate(&app).await;

    // (1) one cut connection, (2) two 503 after the forward: one row, one mail.
    for (label, once, arrivals) in [
        ("cut", &[Step::CutAfterForward][..], 2),
        (
            "unavailable",
            &[Step::UnavailableAfterForward, Step::UnavailableAfterForward][..],
            3,
        ),
    ] {
        let (email, permit) = planned_send(&app, label, once, None).await;
        wait_courier_status(&app, &email, 2).await;
        assert!(app.proxy.arrivals_of(&permit) >= arrivals, "{label}");
        app.wait_outbox(&permit, "sent", Duration::from_secs(30))
            .await;
        assert_eq!(permit_row(&app, &permit).await, (true, true));
        assert_eq!(app.smtp.data_count(&email), 1);
    }

    // (3a) never forwarded: Kratos gives up, nothing is stored and the permit stays unused.
    let (email, permit) = planned_send(&app, "refused", &[], Some(Step::Refuse)).await;
    wait_courier_status(&app, &email, 4).await;
    println!(
        "e3-metric v2_arrivals_until_abandoned={}",
        app.proxy.arrivals_of(&permit)
    );
    assert_eq!(permit_row(&app, &permit).await, (false, false));
    assert_eq!(app.smtp.data_count(&email), 0);
    let abandoned: Value = app
        .http
        .get(format!(
            "{ADMIN}/admin/courier/messages?status=abandoned&page_size=50"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(abandoned
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["recipient"] == email.as_str()));

    // (3b) forwarded but always answered 503: abandoned in Kratos, sent once by Emumet.
    let (email, permit) = planned_send(
        &app,
        "forwarded-unavailable",
        &[],
        Some(Step::UnavailableAfterForward),
    )
    .await;
    wait_courier_status(&app, &email, 4).await;
    app.wait_outbox(&permit, "sent", Duration::from_secs(30))
        .await;
    assert_eq!(app.smtp.data_count(&email), 1);

    // (4) the older permit's code arrives after the newer one.
    app.kratos.stop_courier().await;
    let email = login_subject(&app, "reordered").await;
    let permit_a = app.permit_id("login", &email).await;
    app.proxy.plan(&permit_a, &[Step::Refuse], None);
    let flow = app.flow("login", false).await;
    app.request_code(&flow, &email, Some(&permit_a)).await;
    tokio::time::sleep(Duration::from_secs(61)).await;
    let permit_b = app.permit_id("login", &email).await;
    let flow = app.flow("login", false).await;
    app.request_code(&flow, &email, Some(&permit_b)).await;
    let before = app.proxy.arrivals().len();
    app.kratos.start_courier().await;
    for permit in [&permit_a, &permit_b] {
        app.wait_outbox(permit, "sent", Duration::from_secs(60))
            .await;
        let exact: i64 = app
            .scalar(
                "SELECT count(*) FROM auth_mail_outbox o JOIN auth_mail_permits p USING (permit_id) \
                 WHERE o.permit_id = $1 AND o.code_expires_at = p.created_at + interval '600 seconds'",
                permit,
            )
            .await;
        assert_eq!(exact, 1);
    }
    let order: Vec<(String, bool)> = app.proxy.arrivals()[before..]
        .iter()
        .filter_map(|a| Some((a.permit_id.clone()?, a.forwarded)))
        .collect();
    let p3 = [
        (permit_a.clone(), false),
        (permit_b.clone(), true),
        (permit_a.clone(), true),
    ];
    let verdict = if order == p3 {
        "confirmed"
    } else {
        "unconfirmed"
    };
    println!("e3-metric p3={verdict}");
    app.fresh(Expect::ACCEPT).await;
    finish_checks(&app).await;
}

// ---- T4: SMTP failures (q08 (b)) and login while SMTP is off (q08 (c)). ----

const LOGIN_SUBJECT: &str = "ログインコード";

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_q08_smtp_failure() {
    let mut app = Harness::start().await;
    open_gate(&app).await;
    let email_readiness = "SELECT row_to_json(r)::text FROM registration_protection_readiness r \
                           WHERE r.protection = $1";
    let readiness: String = app.scalar(email_readiness, "email").await;

    // (b) four recipients at once.
    let mut cases = Vec::new();
    let known = app.known_mails();
    for (label, rule) in [
        ("once", Rule::Rcpt451Once),
        ("permanent", Rule::Rcpt550),
        ("attempts", Rule::Rcpt451),
        ("silent", Rule::DataSilentOnce),
    ] {
        let email = login_subject(&app, label).await;
        app.smtp.set_rule(&email, Some(rule));
        let permit = app.permit_id("login", &email).await;
        let flow = app.flow("login", false).await;
        app.request_code(&flow, &email, Some(&permit)).await;
        cases.push((flow, email, permit));
    }
    let [once, permanent, attempts, silent] = <[_; 4]>::try_from(cases).ok().unwrap();

    app.wait_outbox(&permanent.2, "abandoned", Duration::from_secs(30))
        .await;
    assert_eq!(
        app.outbox(&permanent.2).await,
        [("abandoned".into(), Some("permanent".into()), 1)]
    );
    assert_eq!(app.smtp.data_count(&permanent.1), 0);

    app.wait_outbox(&once.2, "sent", Duration::from_secs(60))
        .await;
    assert_eq!(app.outbox(&once.2).await, [("sent".into(), None, 2)]);
    assert_eq!(app.smtp.data_count(&once.1), 1);
    let code = app.receive_code(&once.1, &known).await;
    let (status, body) = app
        .submit(&once.0, code_body(&once.0, &once.1, Some(&code), json!({})))
        .await;
    assert_eq!(status, Http::OK, "{body}");

    // The outcome of the first attempt is unknown: the same issue may arrive twice.
    app.wait_outbox(&silent.2, "sent", Duration::from_secs(90))
        .await;
    assert!(app.smtp.data_count(&silent.1) >= 1);
    let rows: i64 = app
        .scalar(
            "SELECT count(*) FROM auth_mail_outbox WHERE recipient_hash = $1",
            &recipient_hash(&silent.1),
        )
        .await;
    assert_eq!(rows, 1, "a single issue");
    let mails = app.smtp.mails();
    let code = mail_code::duplicated_code(&mail_code::new_mails(
        &mails,
        &silent.1,
        &[LOGIN_SUBJECT],
        &known,
    ))
    .unwrap()
    .expect("at least one delivery");
    let (status, body) = app
        .submit(
            &silent.0,
            code_body(&silent.0, &silent.1, Some(&code), json!({})),
        )
        .await;
    assert_eq!(status, Http::OK, "{body}");

    app.wait_outbox(&attempts.2, "abandoned", Duration::from_secs(300))
        .await;
    assert_eq!(
        app.outbox(&attempts.2).await,
        [("abandoned".into(), Some("attempts".into()), 5)]
    );
    assert_eq!(app.smtp.data_count(&attempts.1), 0);

    // Expiry before the sender starts: no connection and no attempt.
    app.stop_worker().await;
    let email = login_subject(&app, "expired").await;
    let permit = app.permit_id("login", &email).await;
    let flow = app.flow("login", false).await;
    app.request_code(&flow, &email, Some(&permit)).await;
    app.wait_outbox(&permit, "pending", Duration::from_secs(30))
        .await;
    let unfinished: i64 = app
        .scalar(
            "SELECT count(*) FROM auth_mail_outbox \
             WHERE status IN ('pending', 'sending', 'retry_wait') AND permit_id <> $1",
            &permit,
        )
        .await;
    assert_eq!(unfinished, 0);
    app.execute(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '5 seconds' \
         WHERE status = 'pending'",
    )
    .await;
    app.smtp.reset_connections();
    app.start_worker();
    app.wait_outbox(&permit, "abandoned", Duration::from_secs(90))
        .await;
    assert_eq!(
        app.outbox(&permit).await,
        [("abandoned".into(), Some("expired".into()), 0)]
    );
    assert_eq!(app.smtp.connections(), 0);
    assert_eq!(
        app.scalar::<String>(email_readiness, "email").await,
        readiness,
        "public sending failures leave the Email readiness"
    );
    assert!(matches!(
        app.gate().await,
        state if matches!(
            kernel::prelude::entity::evaluate(&state),
            kernel::prelude::entity::RegistrationDecision::Accept { .. }
        )
    ));
    println!("D15 q08_smtp_failure_outcomes ok");

    // (c) a passkey keeps working while SMTP is off; the queued code follows later.
    let email = login_subject(&app, "passkey").await;
    let sent = app.send("login", true, &email).await;
    let (status, body) = app.finish(&sent, json!({})).await;
    assert_eq!(status, Http::OK, "{body}");
    let settings = app
        .flow_with(sent.flow.client.clone(), "settings", true)
        .await;
    let create = node(&settings.json, "passkey_create_data").expect("passkey settings");
    let (mut authenticator, credential) = Passkey::create(&create);
    let (status, body) = app
        .submit(
            &settings,
            json!({"method": "passkey", "passkey_settings_register": credential}),
        )
        .await;
    assert_eq!(status, Http::OK, "{body}");

    // The permit interval of the address.
    tokio::time::sleep(Duration::from_secs(61)).await;
    let off = source(&app.smtp, false, true);
    let window = app.fresh(Expect::ACCEPT).await;
    within(window);
    app.restart(off).await;
    app.intact(window.expect).await;
    app.smtp.reset_connections();
    let permit = app.permit_id("login", &email).await;
    let code_flow = app.flow("login", true).await;
    let known = app.known_mails();
    app.request_code(&code_flow, &email, Some(&permit)).await;
    app.wait_outbox(&permit, "pending", Duration::from_secs(30))
        .await;
    let passkey_flow = app.flow("login", true).await;
    let challenge = node(&passkey_flow.json, "passkey_challenge").expect("passkey login");
    let (status, body) = app
        .submit(
            &passkey_flow,
            json!({"method": "passkey", "passkey_login": authenticator.assert(&challenge)}),
        )
        .await;
    assert_eq!(status, Http::OK, "{body}");
    assert!(!body["session"].is_null());
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(app.outbox(&permit).await, [("pending".into(), None, 0)]);
    assert_eq!(app.smtp.connections(), 0);
    let on = source(&app.smtp, true, true);
    // Nothing probes while SMTP is off, so this is still the window taken before.
    within(window);
    app.restart(on).await;
    app.intact(window.expect).await;
    app.wait_outbox(&permit, "sent", Duration::from_secs(30))
        .await;
    assert_eq!(app.outbox(&permit).await, [("sent".into(), None, 1)]);
    let code = app.receive_code(&email, &known).await;
    let (status, body) = app
        .submit(
            &code_flow,
            code_body(&code_flow, &email, Some(&code), json!({})),
        )
        .await;
    assert_eq!(status, Http::OK, "{body}");
    println!("D15 q08_smtp_off_passkey_login_and_later_delivery ok");
    app.fresh(Expect::ACCEPT).await;
    finish_checks(&app).await;
}

// ---- T5: the assurance evaluation on real Kratos sessions (E5). ----

/// What the two assurance routes say about the identity session kept by `client`.
async fn assurance(app: &Harness, client: &reqwest::Client) -> (Value, Value) {
    let mut answers = Vec::new();
    for path in ["/auth/login-assurance", "/api/v1/auth/assurance"] {
        let response = client
            .get(format!("{APP}{path}"))
            .bearer_auth(&app.token)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap();
        assert_eq!(status, Http::OK, "{path}: {body}");
        answers.push(body);
    }
    let holder = answers.pop().unwrap();
    (answers.pop().unwrap(), holder)
}

/// A browser code login; the returned client keeps the identity session cookie.
async fn browser_code_login(app: &Harness, email: &str) -> reqwest::Client {
    // Past the permit interval of the address.
    app.execute("UPDATE auth_mail_permits SET created_at = created_at - interval '61 seconds'")
        .await;
    let sent = app.send("login", true, email).await;
    let (status, body) = app.finish(&sent, json!({})).await;
    assert_eq!(status, Http::OK, "{body}");
    sent.flow.client
}

async fn submitted(app: &Harness, flow: &Flow, body: Value) -> Value {
    let (status, body) = app.submit(flow, body).await;
    assert_eq!(status, Http::OK, "{body}");
    body
}

/// Stands in for the OAuth2 provider, which this stack does not run: a pending login request.
async fn mock_login_request(app: &Harness) {
    let done = json!({"redirect_to": "http://client.invalid/"});
    for (verb, route, answer) in [
        (
            "GET",
            "/admin/oauth2/auth/requests/login",
            json!({
                "challenge": "t5", "skip": false, "subject": "", "client": null,
                "requested_scope": ["openid"],
                "requested_access_token_audience": ["account"],
                "request_url": "http://client.invalid/"
            }),
        ),
        (
            "PUT",
            "/admin/oauth2/auth/requests/login/accept",
            done.clone(),
        ),
        ("PUT", "/admin/oauth2/auth/requests/login/reject", done),
    ] {
        wiremock::Mock::given(wiremock::matchers::method(verb))
            .and(wiremock::matchers::path(route))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(answer))
            .mount(&app.provider)
            .await;
    }
}

/// What `GET /oauth2/login` tells the OAuth2 provider about the identity session of `client`:
/// `accept`, or the error of the rejection.
async fn login_judgement(app: &Harness, client: &reqwest::Client) -> String {
    let response = client
        .get(format!("{APP}/oauth2/login?login_challenge=t5"))
        .send()
        .await
        .unwrap();
    assert!(response.status().is_redirection(), "{}", response.status());
    let requests = app.provider.received_requests().await.unwrap();
    let answer = requests
        .iter()
        .rev()
        .find(|request| {
            request
                .url
                .path()
                .starts_with("/admin/oauth2/auth/requests/login/")
        })
        .expect("an answer to the login request");
    if answer.url.path().ends_with("/accept") {
        return "accept".to_string();
    }
    let body: Value = serde_json::from_slice(&answer.body).unwrap();
    body["error"]
        .as_str()
        .expect("a rejection error")
        .to_string()
}

async fn authenticated_at(client: &reqwest::Client) -> time::OffsetDateTime {
    let body: Value = client
        .get(format!("{PUBLIC}/sessions/whoami"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let at = body["authenticated_at"].as_str().expect("authenticated_at");
    time::OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).unwrap()
}

/// A re-authentication by mailed code on the session `client` already holds (`refresh=true`).
async fn refresh_by_code(app: &Harness, client: &reqwest::Client, email: &str) {
    app.execute("UPDATE auth_mail_permits SET created_at = created_at - interval '61 seconds'")
        .await;
    let response = client
        .get(format!("{PUBLIC}/self-service/login/browser?refresh=true"))
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Http::OK);
    let flow = Flow {
        client: client.clone(),
        json: response.json().await.unwrap(),
        kind: "login",
        browser: true,
    };
    let permit_id = app.permit_id("reauth", email).await;
    let known = app.known_mails();
    app.request_code(&flow, email, Some(&permit_id)).await;
    let code = app.receive_code(email, &known).await;
    let sent = Sent {
        flow,
        email: email.to_string(),
        code,
        permit_id,
    };
    let (status, body) = app.finish(&sent, json!({})).await;
    assert_eq!(status, Http::OK, "{body}");
}

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_assurance() {
    // The permission fake of this stack answers every subject as an admin.
    let mut app = Harness::start().await;
    // This judges sessions whose passkey was added after a code alone, which the settings hook
    // refuses; the hook is covered by `real_kratos_settings_passkey`.
    app.kratos.start("kratos-nosettingshook.json").await;
    let email = address("assurance");
    let identity = app.create_identity(&email).await;
    app.sign_in_as(&identity);
    mock_login_request(&app).await;

    // A code alone completes a login while no second step is configured.
    let client = browser_code_login(&app, &email).await;
    assert_eq!(login_judgement(&app, &client).await, "accept");
    let (login, holder) = assurance(&app, &client).await;
    assert_eq!(
        login,
        json!({"next": "authorize", "second_step_methods": [], "recovery_codes_left": null})
    );
    assert_eq!(holder["second_step_configured"], false);
    assert_eq!(holder["has_passkey"], false);
    assert_eq!(holder["admin_entry"], "setup");
    assert!(holder["verified_until"].is_null(), "{holder}");

    let settings = app.flow_with(client.clone(), "settings", true).await;
    let generated = submitted(
        &app,
        &settings,
        json!({"method": "lookup_secret", "lookup_secret_regenerate": true}),
    )
    .await;
    let codes: Vec<String> = generated["ui"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["attributes"]["id"] == "lookup_secret_codes")
        .and_then(|node| node["attributes"]["text"]["context"]["secrets"].as_array())
        .expect("recovery codes")
        .iter()
        .map(|secret| secret["text"].as_str().unwrap().to_string())
        .collect();
    submitted(
        &app,
        &settings,
        json!({"method": "lookup_secret", "lookup_secret_confirm": true}),
    )
    .await;

    // With recovery codes, a new code login asks for the second step.
    let client = browser_code_login(&app, &email).await;
    let (login, holder) = assurance(&app, &client).await;
    assert_eq!(
        login,
        json!({
            "next": "second_step",
            "second_step_methods": ["lookup_secret"],
            "recovery_codes_left": codes.len()
        })
    );
    assert_eq!(holder["second_step_pending"], true);
    assert_eq!(holder["admin_entry"], "reauth");
    assert!(holder["verified_until"].is_null(), "{holder}");
    assert_eq!(login_judgement(&app, &client).await, "second_step_required");

    let response = client
        .get(format!("{PUBLIC}/self-service/login/browser?aal=aal2"))
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Http::OK);
    let second = Flow {
        client: client.clone(),
        json: response.json().await.unwrap(),
        kind: "login",
        browser: true,
    };
    submitted(
        &app,
        &second,
        json!({"method": "lookup_secret", "lookup_secret": codes[0]}),
    )
    .await;
    let (login, holder) = assurance(&app, &client).await;
    assert_eq!(login["next"], "authorize");
    assert_eq!(login["recovery_codes_left"], codes.len() - 1);
    assert!(holder.get("strong_satisfied").is_none(), "{holder}");
    assert_eq!(holder["second_step_pending"], false);
    assert_eq!(holder["admin_entry"], "enter");
    assert!(!holder["verified_until"].is_null(), "{holder}");
    assert_eq!(login_judgement(&app, &client).await, "accept");

    // A new code on the same session moves `authenticated_at` and asks for the second step again,
    // although Kratos keeps the session at aal2.
    let before = authenticated_at(&client).await;
    refresh_by_code(&app, &client, &email).await;
    assert!(authenticated_at(&client).await > before);
    let (login, holder) = assurance(&app, &client).await;
    assert_eq!(login["next"], "second_step");
    assert_eq!(holder["second_step_pending"], true);
    assert!(holder.get("strong_satisfied").is_none(), "{holder}");
    assert_eq!(login_judgement(&app, &client).await, "second_step_required");

    // A passkey needs no second step.
    let settings = app.flow_with(client.clone(), "settings", true).await;
    let create = node(&settings.json, "passkey_create_data").expect("passkey settings");
    let (mut authenticator, credential) = Passkey::create(&create);
    submitted(
        &app,
        &settings,
        json!({"method": "passkey", "passkey_settings_register": credential}),
    )
    .await;
    let passkey = app.flow("login", true).await;
    let challenge = node(&passkey.json, "passkey_challenge").expect("passkey login");
    submitted(
        &app,
        &passkey,
        json!({"method": "passkey", "passkey_login": authenticator.assert(&challenge)}),
    )
    .await;
    let (login, holder) = assurance(&app, &passkey.client).await;
    assert_eq!(login["next"], "authorize");
    assert_eq!(holder["has_passkey"], true);
    assert!(holder.get("strong_satisfied").is_none(), "{holder}");
    assert_eq!(login_judgement(&app, &passkey.client).await, "accept");

    // The lookup behind the notice for a registered address.
    let module = app.module();
    let lookup = module.registered_identifier_lookup();
    assert!(lookup.is_registered(&email).await.unwrap());
    assert!(!lookup.is_registered(&address("nobody")).await.unwrap());
}

// ---- SP-5: the settings hook of the production configuration (E6a). ----

/// The credential ids of the identity, as the production reader reads them.
async fn passkey_ids(identity: &str) -> Vec<PasskeyCredentialId> {
    KratosAdminClient::new(ADMIN.to_string())
        .read_passkeys(identity)
        .await
        .unwrap()
        .into_iter()
        .map(|passkey| passkey.id)
        .collect()
}

/// A new passkey submitted to a fresh settings flow of `client`; returns the authenticator, its
/// `rawId` and what Kratos answered.
async fn add_passkey(app: &Harness, client: &reqwest::Client) -> (Passkey, String, Http, Value) {
    let settings = app.flow_with(client.clone(), "settings", true).await;
    let create = node(&settings.json, "passkey_create_data").expect("passkey settings");
    let (authenticator, credential) = Passkey::create(&create);
    let raw_id = serde_json::from_str::<Value>(&credential).unwrap()["rawId"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, body) = app
        .submit(
            &settings,
            json!({"method": "passkey", "passkey_settings_register": credential}),
        )
        .await;
    (authenticator, raw_id, status, body)
}

fn assert_verify_again(status: Http, body: &Value) {
    assert!(status.is_client_error(), "{status}: {body}");
    assert!(message_ids(body).contains(&4_000_101), "{body}");
}

#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_settings_passkey() {
    let app = Harness::start().await;
    let email = address("settings-passkey");
    let identity = app.create_identity(&email).await;

    // (a) A verified general identity adds a passkey; the ids of both sides have one form.
    app.set_admins(false);
    let client = browser_code_login(&app, &email).await;
    let (mut authenticator, raw_id, status, body) = add_passkey(&app, &client).await;
    assert_eq!(status, Http::OK, "{body}");
    let first = vec![PasskeyCredentialId::parse(&raw_id).expect("rawId")];
    assert_eq!(passkey_ids(&identity).await, first);
    println!("D15 sp5a_passkey_added ok");

    // (b) The window is over for Emumet (Kratos still counts the session as privileged): neither
    // an addition nor a removal is persisted.
    let short = ReauthWindow::from_secs(5).unwrap();
    app.use_module((*app.module()).clone().with_reauth_window(short));
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (_, _, status, body) = add_passkey(&app, &client).await;
    assert_verify_again(status, &body);
    let settings = app.flow_with(client.clone(), "settings", true).await;
    let remove = node(&settings.json, "passkey_remove").expect("the passkey can be removed");
    let (status, body) = app
        .submit(
            &settings,
            json!({"method": "passkey", "passkey_remove": remove}),
        )
        .await;
    assert_verify_again(status, &body);
    assert_eq!(passkey_ids(&identity).await, first);
    println!("D15 sp5b_outside_the_window_refused ok");

    // (c) As an admin a code alone is not enough, a passkey login is.
    app.use_module(
        (*app.module())
            .clone()
            .with_reauth_window(ReauthWindow::default()),
    );
    app.set_admins(true);
    let client = browser_code_login(&app, &email).await;
    let (_, _, status, body) = add_passkey(&app, &client).await;
    assert_verify_again(status, &body);
    assert_eq!(passkey_ids(&identity).await, first);
    let login = app.flow("login", true).await;
    let challenge = node(&login.json, "passkey_challenge").expect("passkey login");
    submitted(
        &app,
        &login,
        json!({"method": "passkey", "passkey_login": authenticator.assert(&challenge)}),
    )
    .await;
    let (_, _, status, body) = add_passkey(&app, &login.client).await;
    assert_eq!(status, Http::OK, "{body}");
    assert_eq!(passkey_ids(&identity).await.len(), 2);
    println!("D15 sp5c_admin_needs_more_than_a_code ok");
}

// ---- SS-6a: the first registration of an admin (E6a). ----

/// E2E でだけ保証すること: 製品の `kratos.yml` の保存前と保存後の hook が、実 Kratos の session と
/// flow で呼ばれて初回登録の記録ができ、その session の入場が `enter` になる。同じ admin の 2 つの
/// session を順に操作すると、後の session の提出は保存されない。
///
/// 下位層の対応試験: 規則と境界は `service::auth_settings::tests` と
/// `service::auth_assurance::tests`、記録は `database::postgres::first_registration::tests`、
/// hook の判定は `auth_mail::settings_hook_tests`。
#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_settings_first_registration() {
    let mut app = Harness::start().await;
    app.set_admins(true);
    let email = address("first-registration");
    let identity = app.create_identity(&email).await;
    app.sign_in_as(&identity);

    let client_a = browser_code_login(&app, &email).await;
    let client_b = browser_code_login(&app, &email).await;
    let (_, holder) = assurance(&app, &client_a).await;
    assert_eq!(holder["admin_entry"], "setup");
    // B gets as far as the options while the admin still has no credential.
    let settings_b = app.flow_with(client_b.clone(), "settings", true).await;
    let create_b = node(&settings_b.json, "passkey_create_data").expect("passkey settings");
    let (_, credential_b) = Passkey::create(&create_b);

    let (_, raw_id, status, body) = add_passkey(&app, &client_a).await;
    assert_eq!(status, Http::OK, "{body}");
    let first = vec![PasskeyCredentialId::parse(&raw_id).expect("rawId")];
    assert_eq!(passkey_ids(&identity).await, first);
    let (_, holder) = assurance(&app, &client_a).await;
    assert_eq!(holder["admin_entry"], "enter", "{holder}");
    assert!(holder["verified_until"].is_null(), "{holder}");
    let session_a = holder["kratos_session_id"].as_str().expect("session id");
    let records: Option<String> = app
        .scalar(
            "SELECT string_agg(concat_ws(' ', kratos_session_id, method, as_admin, state), ';') \
             FROM auth_first_registrations WHERE identity_id = $1",
            &identity,
        )
        .await;
    assert_eq!(records, Some(format!("{session_a} passkey t registered")));
    println!("D15 ss6a_first_registration_admits ok");

    let (status, body) = app
        .submit(
            &settings_b,
            json!({"method": "passkey", "passkey_settings_register": credential_b}),
        )
        .await;
    assert_verify_again(status, &body);
    assert_eq!(passkey_ids(&identity).await, first);
    let (_, holder) = assurance(&app, &client_b).await;
    assert_eq!(holder["admin_entry"], "reauth", "{holder}");
    println!("D15 ss6a_second_session_refused ok");
}

// ---- SS-6b: the recovery codes and the removal of the second step (E6a). ----

/// The recovery codes a settings flow shows after `lookup_secret_regenerate`, sorted.
async fn new_codes(app: &Harness, settings: &Flow) -> Vec<String> {
    let generated = submitted(
        app,
        settings,
        json!({"method": "lookup_secret", "lookup_secret_regenerate": true}),
    )
    .await;
    let mut codes: Vec<String> = generated["ui"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["attributes"]["id"] == "lookup_secret_codes")
        .and_then(|node| node["attributes"]["text"]["context"]["secrets"].as_array())
        .expect("recovery codes")
        .iter()
        .map(|secret| secret["text"].as_str().unwrap().to_string())
        .collect();
    codes.sort();
    codes
}

async fn confirm_codes(app: &Harness, settings: &Flow) -> (Http, Value) {
    app.submit(
        settings,
        json!({"method": "lookup_secret", "lookup_secret_confirm": true}),
    )
    .await
}

/// `(code, used)` of the recovery codes the admin API has, sorted; `None` without the credential.
async fn stored_codes(app: &Harness, identity: &str) -> Option<Vec<(String, bool)>> {
    let body: Value = app
        .http
        .get(format!(
            "{ADMIN}/admin/identities/{identity}?include_credential=lookup_secret"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lookup = body["credentials"].get("lookup_secret")?;
    let mut codes: Vec<(String, bool)> = lookup["config"]["recovery_codes"]
        .as_array()
        .expect("recovery codes")
        .iter()
        .map(|code| {
            let used = code["used_at"].as_str().is_some_and(|at| !at.is_empty());
            (code["code"].as_str().unwrap().to_string(), used)
        })
        .collect();
    codes.sort();
    Some(codes)
}

fn unused(codes: &[String]) -> Vec<(String, bool)> {
    codes.iter().map(|code| (code.clone(), false)).collect()
}

async fn whoami(client: &reqwest::Client) -> Value {
    client
        .get(format!("{PUBLIC}/sessions/whoami"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn second_step_flow(client: &reqwest::Client) -> reqwest::Response {
    client
        .get(format!("{PUBLIC}/self-service/login/browser?aal=aal2"))
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap()
}

/// A new code login, which does not verify while there are recovery codes, and then one of them on
/// the same session, which does.
async fn verify_with_a_recovery_code(app: &Harness, email: &str, code: &str) -> reqwest::Client {
    let client = browser_code_login(app, email).await;
    assert_eq!(
        whoami(&client).await["authenticator_assurance_level"],
        "aal1"
    );
    let (_, holder) = assurance(app, &client).await;
    assert_eq!(holder["second_step_pending"], true, "{holder}");
    assert!(holder["verified_until"].is_null(), "{holder}");
    let response = second_step_flow(&client).await;
    assert_eq!(response.status(), Http::OK);
    let flow = Flow {
        client: client.clone(),
        json: response.json().await.unwrap(),
        kind: "login",
        browser: true,
    };
    submitted(
        app,
        &flow,
        json!({"method": "lookup_secret", "lookup_secret": code}),
    )
    .await;
    let (_, holder) = assurance(app, &client).await;
    assert!(!holder["verified_until"].is_null(), "{holder}");
    client
}

/// E2E でだけ保証すること: 実 Kratos でのリカバリーコードの確定の時点 (保存前の hook を通り、session は
/// `aal2` になるが本人確認にはならない)、登録済みのコードの作り直しによる世代の入れ替え、admin API の
/// DELETE による削除。
///
/// 下位層の対応試験: 規則は `service::auth_settings::tests`、hook の判定は
/// `auth_mail::settings_hook_tests`、削除の順とやり直しは `route::auth_settings::tests`、
/// admin API の応答の扱いは `kratos_admin::tests`。
#[ignore = "dedicated real Kratos fixture; run e2e/registration-enforcement/run.sh"]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_kratos_settings_second_step() {
    let mut app = Harness::start().await;
    app.set_admins(false);
    let email = address("second-step");
    let identity = app.create_identity(&email).await;
    app.sign_in_as(&identity);

    // (1) Without a second step a code verifies, so the first codes are persisted. The session
    // becomes `aal2` but does not count as verified again.
    let client = browser_code_login(&app, &email).await;
    let signed_in_at = authenticated_at(&client).await;
    let settings = app.flow_with(client.clone(), "settings", true).await;
    let first = new_codes(&app, &settings).await;
    assert_eq!(first.len(), 12);
    let (status, body) = confirm_codes(&app, &settings).await;
    assert_eq!(status, Http::OK, "{body}");
    assert_eq!(stored_codes(&app, &identity).await, Some(unused(&first)));
    assert_eq!(
        whoami(&client).await["authenticator_assurance_level"],
        "aal2"
    );
    assert_eq!(authenticated_at(&client).await, signed_in_at);
    let (_, holder) = assurance(&app, &client).await;
    assert!(holder["verified_until"].is_null(), "{holder}");
    println!("D15 ss6b_first_codes_confirmed ok");

    // (2) That session cannot start a second step, so it is verified in a new one.
    assert_eq!(
        second_step_flow(&client).await.status(),
        Http::BAD_REQUEST,
        "session_already_available"
    );
    let client = verify_with_a_recovery_code(&app, &email, &first[0]).await;
    println!("D15 ss6b_verified_with_a_recovery_code ok");

    // (3) The flow of an identity with codes has no node to make new ones; Kratos takes the
    // submission all the same. The old codes stay until the confirmation.
    let settings = app.flow_with(client.clone(), "settings", true).await;
    let second = new_codes(&app, &settings).await;
    assert_eq!(second.len(), 12);
    let mut one_used = unused(&first);
    one_used[0].1 = true;
    assert_eq!(stored_codes(&app, &identity).await, Some(one_used));
    let (status, body) = confirm_codes(&app, &settings).await;
    assert_eq!(status, Http::OK, "{body}");
    assert!(second.iter().all(|code| !first.contains(code)));
    assert_eq!(stored_codes(&app, &identity).await, Some(unused(&second)));
    println!("D15 ss6b_codes_replaced ok");

    // (4) An admin who has signed in with a code alone cannot replace them.
    app.set_admins(true);
    let client = browser_code_login(&app, &email).await;
    let settings = app.flow_with(client.clone(), "settings", true).await;
    new_codes(&app, &settings).await;
    let (status, body) = confirm_codes(&app, &settings).await;
    assert_verify_again(status, &body);
    assert_eq!(stored_codes(&app, &identity).await, Some(unused(&second)));
    println!("D15 ss6b_unverified_admin_refused ok");

    // (5) Verified again as a general identity, it removes the second step; there is no
    // authenticator app, which counts as removed.
    app.set_admins(false);
    let client = verify_with_a_recovery_code(&app, &email, &second[0]).await;
    let response = client
        .post(format!("{APP}/api/v1/auth/settings/second-step/delete"))
        .bearer_auth(&app.token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), Http::NO_CONTENT);
    assert_eq!(stored_codes(&app, &identity).await, None);
    println!("D15 ss6b_second_step_removed ok");
}
