//! 実 DB (DATABASE_URL) を使う use case の統合テスト。provider・Keto は fake だが、
//! readiness・E15a の gate 状態は実 PostgreSQL に保存される。
//! `test_with::env` により DATABASE_URL 未設定時は skip される (CI では driver / coverage が実行する)。

use super::*;
use crate::service::registration_gate::{
    ChangeRegistrationGateUseCase, GetRegistrationGateUseCase,
};
use driver::database::PostgresDatabase;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::permission::{
    DependOnPermissionChecker, InstanceRole, PermissionChecker, PermissionReq,
};
use kernel::interfaces::repository::{
    DependOnEmailTransport, DependOnRegistrationGateRepository,
    DependOnRegistrationProtectionPolicy, DependOnTurnstileVerifier, RegistrationGateRepository,
};
use kernel::prelude::entity::{
    AdminState, CheckStage, ProbeStatus, ProtectionObservation, ReadinessPolicy, ReadinessStatus,
    RegistrationDecision, RegistrationGateState,
};
use sqlx::PgConnection;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::Duration;

mod cancel_sweep;
mod enforcement;
mod log_leak;

static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn config(protection: Protection, generation: &str) -> ProtectionConfigSnapshot {
    ProtectionConfigSnapshot {
        protection,
        provider: ProtectionProvider::for_protection(protection),
        enabled: true,
        issue: None,
        generation: ConfigGeneration::new(generation),
        fingerprint: "fp".to_string(),
    }
}

type VerificationBarrier = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

#[derive(Clone)]
struct FakeTurnstile {
    snapshot: Arc<Mutex<ProtectionConfigSnapshot>>,
    verify: Arc<Mutex<ProviderResult>>,
    probe: Arc<Mutex<ProviderResult>>,
    verify_calls: Arc<AtomicUsize>,
    verify_barrier: Arc<Mutex<Option<VerificationBarrier>>>,
}

impl TurnstileVerifier for FakeTurnstile {
    fn snapshot(&self) -> ProtectionConfigSnapshot {
        self.snapshot.lock().unwrap().clone()
    }

    async fn verify(&self, _check: &BotTokenCheck<'_>) -> ProviderResult {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        let barrier = self.verify_barrier.lock().unwrap().clone();
        if let Some((entered, release)) = barrier {
            entered.notify_one();
            release.notified().await;
        }
        *self.verify.lock().unwrap()
    }

    async fn probe_secret(&self) -> ProviderResult {
        *self.probe.lock().unwrap()
    }
}

#[derive(Clone)]
struct FakeEmail {
    snapshot: Arc<Mutex<ProtectionConfigSnapshot>>,
    canary: Option<String>,
    canary_send: Arc<Mutex<ProviderResult>>,
    probe: Arc<Mutex<ProviderResult>>,
    sent: Arc<Mutex<Vec<(String, String)>>>,
    purposes: Arc<Mutex<Vec<SendPurpose>>>,
}

impl EmailTransport for FakeEmail {
    fn snapshot(&self) -> ProtectionConfigSnapshot {
        self.snapshot.lock().unwrap().clone()
    }

    fn canary_address(&self) -> Option<String> {
        self.canary.clone()
    }

    async fn send_code(&self, to: &str, code: &str, purpose: SendPurpose) -> ProviderResult {
        self.purposes.lock().unwrap().push(purpose);
        let result = match purpose {
            SendPurpose::Registration => panic!("Emumet mails no registrant"),
            SendPurpose::Canary => *self.canary_send.lock().unwrap(),
        };
        if matches!(
            result.outcome,
            ProviderOutcome::Accepted | ProviderOutcome::BusinessSuccess
        ) {
            self.sent
                .lock()
                .unwrap()
                .push((to.to_string(), code.to_string()));
        }
        result
    }

    async fn probe_connection(&self) -> ProviderResult {
        *self.probe.lock().unwrap()
    }
}

#[derive(Clone)]
struct FakePermissionChecker {
    admins: Arc<Vec<AuthAccountId>>,
}

impl PermissionChecker for FakePermissionChecker {
    async fn check(
        &self,
        subject: &AuthAccountId,
        _req: &PermissionReq,
    ) -> error_stack::Result<bool, KernelError> {
        Ok(self.admins.contains(subject))
    }

    async fn list_instance_roles(
        &self,
        _subject: &AuthAccountId,
    ) -> error_stack::Result<Vec<InstanceRole>, KernelError> {
        Ok(Vec::new())
    }
}

#[derive(Clone)]
struct Module {
    db: PostgresDatabase,
    turnstile: FakeTurnstile,
    email: FakeEmail,
    permission_checker: FakePermissionChecker,
    readiness_policy: ReadinessPolicy,
}

kernel::impl_database_delegation!(Module, db, PostgresDatabase);

impl DependOnTurnstileVerifier for Module {
    type TurnstileVerifier = FakeTurnstile;
    fn turnstile_verifier(&self) -> &FakeTurnstile {
        &self.turnstile
    }
}

impl DependOnEmailTransport for Module {
    type EmailTransport = FakeEmail;
    fn email_transport(&self) -> &FakeEmail {
        &self.email
    }
}

impl DependOnPermissionChecker for Module {
    type PermissionChecker = FakePermissionChecker;
    fn permission_checker(&self) -> &FakePermissionChecker {
        &self.permission_checker
    }
}

impl DependOnRegistrationProtectionPolicy for Module {
    fn readiness_policy(&self) -> ReadinessPolicy {
        self.readiness_policy
    }
}

const ADMIN: i64 = 1;
const OUTSIDER: i64 = 2;
const CANARY: &str = "canary@example.com";

struct Fixture {
    module: Module,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

fn accepted() -> ProviderResult {
    ProviderResult::accepted(TransportClass::SmtpAccepted)
}

/// 実 adapter の接続 probe の成功: MAIL FROM まで検証し、宛先は提示しない。
fn probe_ok() -> ProviderResult {
    accepted().at_stage(CheckStage::MailFrom)
}

fn http_accepted() -> ProviderResult {
    ProviderResult::accepted(TransportClass::Http2xx)
}

fn http_success() -> ProviderResult {
    ProviderResult::business_success(TransportClass::Http2xx)
}

impl Fixture {
    async fn new() -> Self {
        let guard = DB_LOCK.lock().await;
        kernel::ensure_generator_initialized();
        let db = PostgresDatabase::new().await.expect("DATABASE_URL set");
        let mut conn = db.connection().await.unwrap();
        let con: &mut PgConnection = &mut conn;
        sqlx::query(
            "TRUNCATE registration_protection_readiness, registration_gate_event_reads, \
             registration_gate_events, registration_gate_audit, registration_gate_state, \
             registration_protection_schedule",
        )
        .execute(con)
        .await
        .unwrap();
        drop(conn);
        let module = Module {
            db,
            turnstile: FakeTurnstile {
                snapshot: Arc::new(Mutex::new(config(Protection::Bot, "b1"))),
                verify: Arc::new(Mutex::new(http_success())),
                probe: Arc::new(Mutex::new(http_accepted())),
                verify_calls: Arc::new(AtomicUsize::new(0)),
                verify_barrier: Default::default(),
            },
            email: FakeEmail {
                snapshot: Arc::new(Mutex::new(config(Protection::Email, "e1"))),
                canary: Some(CANARY.to_string()),
                canary_send: Arc::new(Mutex::new(accepted())),
                probe: Arc::new(Mutex::new(probe_ok())),
                sent: Arc::new(Mutex::new(Vec::new())),
                purposes: Arc::new(Mutex::new(Vec::new())),
            },
            permission_checker: FakePermissionChecker {
                admins: Arc::new(vec![AuthAccountId::new(ADMIN)]),
            },
            readiness_policy: ReadinessPolicy {
                success_ttl: Duration::hours(1),
                probe_max_age: Duration::minutes(10),
            },
        };
        Self {
            module,
            _guard: guard,
        }
    }

    fn admin(&self) -> AuthAccountId {
        AuthAccountId::new(ADMIN)
    }

    fn set_email_snapshot(&self, snapshot: ProtectionConfigSnapshot) {
        *self.module.email.snapshot.lock().unwrap() = snapshot;
    }

    async fn gate(&self) -> RegistrationGateState {
        let mut conn = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        self.module
            .registration_gate_repository()
            .load(&mut conn)
            .await
            .unwrap()
    }

    async fn set_gate_admin_state(&self, state: AdminState) {
        self.gate().await;
        let mut conn = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut conn;
        sqlx::query("UPDATE registration_gate_state SET admin_state = $1")
            .bind(match state {
                AdminState::Open => "open",
                AdminState::Closed => "closed",
            })
            .execute(con)
            .await
            .unwrap();
    }

    async fn views(&self) -> [ProtectionReadinessView; 2] {
        self.module
            .list_registration_protections(&self.admin())
            .await
            .unwrap()
    }

    async fn email_view(&self) -> ProtectionReadinessView {
        self.views().await[0].clone()
    }

    async fn bot_view(&self) -> ProtectionReadinessView {
        self.views().await[1].clone()
    }

    async fn scalar(&self, sql: &str) -> i64 {
        let mut conn = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut conn;
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(con)
            .await
            .unwrap()
    }

    /// 管理者の入力なしの再検証 (固定 canary への実送信の DATA 受理) でメールを operational にする。
    async fn bootstrap_email(&self) {
        let report = self
            .module
            .verify_registration_protection(&self.admin(), Protection::Email)
            .await
            .unwrap();
        assert_eq!(report.disposition, VerifyDisposition::Completed);
        assert_eq!(report.result.outcome, ProviderOutcome::BusinessSuccess);
        assert_eq!(
            report.readiness.effective.status,
            ReadinessStatus::Operational
        );
        assert_eq!(self.last_sent().0, CANARY);
    }

    /// 管理者の入力なしの再検証 (Siteverify が secret を有効と応答) で BOT を operational にする。
    async fn bootstrap_bot(&self) {
        let report = self
            .module
            .verify_registration_protection(&self.admin(), Protection::Bot)
            .await
            .unwrap();
        assert_eq!(report.result.outcome, ProviderOutcome::BusinessSuccess);
        assert_eq!(
            report.readiness.effective.status,
            ReadinessStatus::Operational
        );
    }

    fn last_sent(&self) -> (String, String) {
        self.module
            .email
            .sent
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap()
    }

    fn sent_count(&self) -> usize {
        self.module.email.sent.lock().unwrap().len()
    }

    fn reset_sent(&self) {
        self.module.email.sent.lock().unwrap().clear();
    }

    async fn ready_and_open(&self) {
        self.bootstrap_bot().await;
        self.bootstrap_email().await;
        self.set_gate_admin_state(AdminState::Open).await;
        self.reset_sent();
    }
}

fn kind<T: std::fmt::Debug>(result: error_stack::Result<T, KernelError>) -> KernelError {
    match result.expect_err("expected an error").current_context() {
        KernelError::PermissionDenied => KernelError::PermissionDenied,
        KernelError::Validation => KernelError::Validation,
        other => panic!("unexpected error {other:?}"),
    }
}

// ---- 管理者 API・bootstrap ---------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn admin_use_cases_reject_non_admins_before_any_provider_call() {
    let fx = Fixture::new().await;
    let outsider = AuthAccountId::new(OUTSIDER);
    assert_eq!(
        kind(fx.module.list_registration_protections(&outsider).await),
        KernelError::PermissionDenied
    );
    assert_eq!(
        kind(
            fx.module
                .verify_registration_protection(&outsider, Protection::Bot)
                .await
        ),
        KernelError::PermissionDenied
    );
    assert_eq!(fx.module.turnstile.verify_calls.load(Ordering::SeqCst), 0);
    assert_eq!(fx.sent_count(), 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn nothing_is_ready_before_a_real_verification() {
    let fx = Fixture::new().await;
    for view in fx.views().await {
        assert_eq!(view.effective.status, ReadinessStatus::Unverified);
        assert_eq!(view.effective.reason, ReasonCode::NeverVerified);
        assert!(view.last_check.is_none());
    }
    let gate = fx.module.sync_registration_observation().await.unwrap();
    assert_eq!(
        gate.state.observation.email,
        ProtectionObservation::new(true, ProbeStatus::Unknown)
    );
    assert!(!gate.state.observation.email.is_effective());
    assert!(!gate.state.observation.bot.is_effective());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn bot_becomes_operational_through_an_input_less_admin_verification_and_only_by_it() {
    let fx = Fixture::new().await;
    // 設定が有効なだけ (provider の応答を確認していない) では準備済みにならない。
    assert_eq!(
        fx.bot_view().await.effective.status,
        ReadinessStatus::Unverified
    );
    assert!(!fx.gate().await.observation.bot.is_effective());
    // 周期の再検証は、管理者の初回検証が無い generation を準備済みにしない。
    fx.module
        .run_registration_protection_maintenance(Duration::seconds(30))
        .await
        .unwrap();
    assert_eq!(
        fx.bot_view().await.effective.status,
        ReadinessStatus::Unverified,
        "periodic evidence cannot bootstrap a generation"
    );

    // 入力なしの管理者検証: provider が (有効な) secret で応答した → business success。
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Bot)
        .await
        .unwrap();
    assert_eq!(report.result.outcome, ProviderOutcome::BusinessSuccess);
    assert_eq!(report.result.reason, ReasonCode::BusinessSuccess);
    assert_eq!(report.result.transport, TransportClass::Http2xx);
    assert!(report.recorded);
    assert_eq!(report.disposition, VerifyDisposition::Completed);
    let view = fx.bot_view().await;
    let last = view.last_check.unwrap();
    assert_eq!(last.outcome, ProviderOutcome::BusinessSuccess);
    assert!(last.generation_matches);
    assert_eq!(view.effective.status, ReadinessStatus::Operational);
    assert!(view.effective.valid_until.is_some());
    assert!(fx.gate().await.observation.bot.is_effective());
    assert_eq!(
        fx.module.turnstile.verify_calls.load(Ordering::SeqCst),
        0,
        "no administrator-supplied widget token is verified"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn bot_verification_failures_never_make_the_protection_ready() {
    // HTTP 200 だけは根拠にならない。secret 不正・一時障害は、その分類で記録され準備済みにならない。
    for (probe, expected, observation) in [
        (
            ProviderResult::configuration_invalid(
                ReasonCode::InvalidSecret,
                TransportClass::Http4xx,
            ),
            ReadinessStatus::ConfigurationInvalid,
            ProtectionObservation::UNCONFIGURED,
        ),
        (
            ProviderResult::configuration_invalid(
                ReasonCode::MissingSecret,
                TransportClass::Http4xx,
            ),
            ReadinessStatus::ConfigurationInvalid,
            ProtectionObservation::UNCONFIGURED,
        ),
        (
            ProviderResult::temporarily_unavailable(
                ReasonCode::ProviderServerError,
                TransportClass::Http5xx,
            ),
            ReadinessStatus::TemporarilyUnavailable,
            ProtectionObservation::new(true, ProbeStatus::Unhealthy),
        ),
        (
            ProviderResult::temporarily_unavailable(
                ReasonCode::MalformedResponse,
                TransportClass::MalformedBody,
            ),
            ReadinessStatus::TemporarilyUnavailable,
            ProtectionObservation::new(true, ProbeStatus::Unhealthy),
        ),
    ] {
        let fx = Fixture::new().await;
        *fx.module.turnstile.probe.lock().unwrap() = probe;
        let report = fx
            .module
            .verify_registration_protection(&fx.admin(), Protection::Bot)
            .await
            .unwrap();
        assert_eq!(report.result.outcome, probe.outcome);
        assert!(report.recorded);
        assert_eq!(report.readiness.effective.status, expected);
        assert_eq!(fx.gate().await.observation.bot, observation);
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn email_becomes_operational_when_the_canary_delivery_is_accepted_without_any_code() {
    let fx = Fixture::new().await;
    // 設定が有効なだけでは準備済みにならない (送信していない)。
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Unverified
    );
    assert_eq!(fx.sent_count(), 0);
    // 周期の canary 配送再検証は、管理者の初回検証が無い generation を準備済みにしない。
    fx.module
        .revalidate_registration_email_delivery()
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Unverified,
        "periodic evidence cannot bootstrap a generation"
    );
    fx.reset_sent();

    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(report.disposition, VerifyDisposition::Completed);
    assert_eq!(report.result.outcome, ProviderOutcome::BusinessSuccess);
    assert!(report.recorded);
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::Operational
    );
    assert!(fx.gate().await.observation.email.is_effective());
    // 実送信は固定 canary 宛の 1 通だけ。code の確認は存在しない。
    assert_eq!(fx.sent_count(), 1);
    assert_eq!(fx.last_sent().0, CANARY);
    assert_eq!(
        fx.module.email.purposes.lock().unwrap().last().copied(),
        Some(SendPurpose::Canary)
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn email_acceptance_short_of_data_is_not_a_business_success() {
    // MAIL FROM までの受理 (宛先も本文も届いていない) を DATA 受理とは扱わない。
    let fx = Fixture::new().await;
    *fx.module.email.canary_send.lock().unwrap() = probe_ok();
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(report.result.outcome, ProviderOutcome::Accepted);
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::Unverified
    );
    assert!(!fx.gate().await.observation.email.is_effective());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn email_without_a_canary_mailbox_stays_unverified() {
    let mut fx = Fixture::new().await;
    fx.module.email.canary = None;
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(report.disposition, VerifyDisposition::CanaryNotConfigured);
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::Unverified
    );
    assert_eq!(fx.sent_count(), 0);
}

// ---- 分類と E15a 観測入力 ------------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn classifications_map_to_the_fixed_observation_inputs() {
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    let gate = fx.gate().await;
    assert!(gate.observation.email.is_effective() && gate.observation.bot.is_effective());

    *fx.module.turnstile.probe.lock().unwrap() = ProviderResult::temporarily_unavailable(
        ReasonCode::ProviderServerError,
        TransportClass::Http5xx,
    );
    fx.module
        .run_registration_protection_probe(Protection::Bot)
        .await
        .unwrap();
    let state = fx.gate().await;
    assert_eq!(
        state.observation.bot,
        ProtectionObservation::new(true, ProbeStatus::Unhealthy)
    );
    assert!(state.observation.email.is_effective());

    *fx.module.turnstile.probe.lock().unwrap() = http_accepted();
    fx.module
        .run_registration_protection_probe(Protection::Bot)
        .await
        .unwrap();
    assert!(fx.gate().await.observation.bot.is_effective());

    *fx.module.turnstile.probe.lock().unwrap() =
        ProviderResult::configuration_invalid(ReasonCode::InvalidSecret, TransportClass::Http4xx);
    fx.module
        .run_registration_protection_probe(Protection::Bot)
        .await
        .unwrap();
    let state = fx.gate().await;
    assert_eq!(state.observation.bot, ProtectionObservation::UNCONFIGURED);
    assert!(state.observation.email.is_effective());
    assert!(
        !state.config_lost_latch,
        "one protection lost does not latch"
    );
    assert_eq!(
        fx.bot_view().await.effective.status,
        ReadinessStatus::ConfigurationInvalid
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn both_protections_lost_latches_the_gate_and_missing_configuration_is_configuration_invalid()
{
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    fx.set_gate_admin_state(AdminState::Open).await;
    for protection in [Protection::Bot, Protection::Email] {
        let mut snapshot = config(protection, "lost");
        snapshot.enabled = false;
        snapshot.issue = Some(ReasonCode::NotConfigured);
        match protection {
            Protection::Bot => *fx.module.turnstile.snapshot.lock().unwrap() = snapshot,
            Protection::Email => fx.set_email_snapshot(snapshot),
        }
    }
    let gate = fx.module.sync_registration_observation().await.unwrap();
    assert!(gate.state.config_lost_latch);
    assert_eq!(
        gate.state.observation,
        RegistrationObservation::UNCONFIGURED
    );
    for view in fx.views().await {
        assert_eq!(view.effective.status, ReadinessStatus::ConfigurationInvalid);
        assert_eq!(view.effective.reason, ReasonCode::NotConfigured);
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn repeated_probes_do_not_bump_revision_or_notifications() {
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    let revision = fx.gate().await.revision;
    let events_before = fx
        .scalar("SELECT COUNT(*) FROM registration_gate_events")
        .await;
    for _ in 0..5 {
        fx.module
            .run_registration_protection_probe(Protection::Bot)
            .await
            .unwrap();
        fx.module
            .run_registration_protection_probe(Protection::Email)
            .await
            .unwrap();
        fx.module.sync_registration_observation().await.unwrap();
    }
    assert_eq!(fx.gate().await.revision, revision);
    assert_eq!(
        fx.scalar("SELECT COUNT(*) FROM registration_gate_events")
            .await,
        events_before
    );
}

// ---- 鮮度 (注入した時刻) ----------------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn freshness_expires_when_probes_stop_and_when_the_success_ages_out_even_with_probes() {
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    let start = now();

    let fresh = fx
        .module
        .registration_protection_readiness_at(start + Duration::minutes(1))
        .await
        .unwrap();
    assert!(fresh
        .iter()
        .all(|v| v.effective.status == ReadinessStatus::Operational));
    let stale_at = start + Duration::minutes(11);
    let stale = fx
        .module
        .registration_protection_readiness_at(stale_at)
        .await
        .unwrap();
    for view in &stale {
        assert_eq!(view.effective.status, ReadinessStatus::Unverified);
        assert_eq!(view.effective.reason, ReasonCode::ProbeStale);
    }
    let observation = fx
        .module
        .registration_observation_at(stale_at)
        .await
        .unwrap();
    assert_eq!(
        observation.email,
        ProtectionObservation::new(true, ProbeStatus::Unknown)
    );
    assert_eq!(
        observation.bot,
        ProtectionObservation::new(true, ProbeStatus::Unknown)
    );
    let gate = fx
        .module
        .sync_registration_observation_at(stale_at)
        .await
        .unwrap();
    assert!(!gate.state.observation.email.is_effective());
    let revision = gate.state.revision;
    fx.module
        .sync_registration_observation_at(stale_at)
        .await
        .unwrap();
    assert_eq!(fx.gate().await.revision, revision);

    let mut at = start;
    let mut last_operational = None;
    for step in 1..=8 {
        at = start + Duration::minutes(9 * step);
        fx.module
            .run_registration_protection_probe_at(Protection::Bot, at)
            .await
            .unwrap();
        let view = fx
            .module
            .registration_protection_readiness_at(at)
            .await
            .unwrap()[1]
            .clone();
        if view.effective.status == ReadinessStatus::Operational {
            last_operational = Some(at);
        } else {
            assert_eq!(
                view.effective.reason,
                ReasonCode::SuccessExpired,
                "at step {step}"
            );
        }
    }
    let last = last_operational.expect("operational while the success is fresh");
    assert!(last < start + Duration::hours(1));
    assert!(at >= start + Duration::hours(1));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_configuration_change_invalidates_readiness_and_runs_back_to_unverified() {
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    fx.set_email_snapshot(config(Protection::Email, "e2"));
    let view = fx.email_view().await;
    assert_eq!(view.effective.status, ReadinessStatus::Unverified);
    assert_eq!(view.effective.reason, ReasonCode::GenerationChanged);
    assert!(!view.last_check.unwrap().generation_matches);
    let gate = fx.module.sync_registration_observation().await.unwrap();
    assert!(!gate.state.observation.email.is_effective());
    assert!(gate.state.observation.bot.is_effective());

    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.reason,
        ReasonCode::NoBusinessSuccess
    );
    fx.bootstrap_email().await;
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
}

// ---- BOT token (hook から呼ぶ内部 use case) ------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn bot_token_verification_records_provider_outcomes_but_not_user_rejections() {
    let fx = Fixture::new().await;
    assert_eq!(
        fx.module
            .verify_registration_bot_token("token", Some("203.0.113.1"))
            .await
            .unwrap(),
        BotTokenVerdict::Verified
    );
    assert_eq!(
        fx.bot_view().await.effective.status,
        ReadinessStatus::Operational
    );
    assert!(fx.gate().await.observation.bot.is_effective());

    let before = fx.gate().await.observation;
    *fx.module.turnstile.verify.lock().unwrap() =
        ProviderResult::attempt_rejected(ReasonCode::TokenDuplicate, TransportClass::Http2xx);
    assert_eq!(
        fx.module
            .verify_registration_bot_token("replayed", None)
            .await
            .unwrap(),
        BotTokenVerdict::Rejected(ReasonCode::TokenDuplicate)
    );
    assert_eq!(fx.gate().await.observation, before);

    *fx.module.turnstile.verify.lock().unwrap() = ProviderResult::temporarily_unavailable(
        ReasonCode::ProviderRateLimited,
        TransportClass::Http429,
    );
    assert_eq!(
        fx.module
            .verify_registration_bot_token("token", None)
            .await
            .unwrap(),
        BotTokenVerdict::ProviderFailure(
            ProviderOutcome::TemporarilyUnavailable,
            ReasonCode::ProviderRateLimited
        )
    );
    assert_eq!(
        fx.gate().await.observation.bot,
        ProtectionObservation::new(true, ProbeStatus::Unhealthy)
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_canary_delivery_failure_makes_an_operational_email_unhealthy() {
    use driver::registration_protection::smtp::{classify_smtp_failure, SmtpFailure, SmtpStage};
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    assert!(fx.gate().await.observation.email.is_effective());
    let failure = SmtpFailure {
        stage: SmtpStage::Data,
        code: Some(452),
        ..SmtpFailure::default()
    };

    fx.set_gate_admin_state(AdminState::Open).await;

    // 管理者 canary (固定宛先) の配送で DATA 452 になれば、provider の一時障害として記録され、
    // operational だったメールは非健全 (Unhealthy) へ遷移する。
    *fx.module.email.canary_send.lock().unwrap() =
        classify_smtp_failure(failure, SendPurpose::Canary);
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        report.result.outcome,
        ProviderOutcome::TemporarilyUnavailable
    );
    assert!(report.recorded);
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::TemporarilyUnavailable
    );
    assert_eq!(
        fx.gate().await.observation.email,
        ProtectionObservation::new(true, ProbeStatus::Unhealthy)
    );
    assert!(fx.gate().await.observation.bot.is_effective());
    assert_eq!(
        fx.module.email.purposes.lock().unwrap().last().copied(),
        Some(SendPurpose::Canary)
    );

    // canary の配送が設定不正 (RCPT 550 = canary 宛先の不備) なら設定喪失として扱う。
    *fx.module.email.canary_send.lock().unwrap() = classify_smtp_failure(
        SmtpFailure {
            stage: SmtpStage::Rcpt,
            code: Some(550),
            ..SmtpFailure::default()
        },
        SendPurpose::Canary,
    );
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::ConfigurationInvalid
    );
    assert!(!fx.gate().await.observation.email.configured);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_delivery_failure_survives_connection_probes_until_a_canary_delivery_succeeds() {
    use driver::registration_protection::smtp::{classify_smtp_failure, SmtpFailure, SmtpStage};
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
    let canary_failure = |stage, code| {
        classify_smtp_failure(
            SmtpFailure {
                stage,
                code: Some(code),
                ..SmtpFailure::default()
            },
            SendPurpose::Canary,
        )
    };
    let verify_start = || async {
        fx.module
            .verify_registration_protection(&fx.admin(), Protection::Email)
            .await
            .unwrap()
    };

    for (failure, expected, observation) in [
        (
            canary_failure(SmtpStage::Data, 452),
            ReadinessStatus::TemporarilyUnavailable,
            ProtectionObservation::new(true, ProbeStatus::Unhealthy),
        ),
        (
            canary_failure(SmtpStage::Rcpt, 550),
            ReadinessStatus::ConfigurationInvalid,
            ProtectionObservation::UNCONFIGURED,
        ),
    ] {
        // operational (または前回の失敗) から、canary の配送失敗で非健全になる。
        *fx.module.email.canary_send.lock().unwrap() = failure;
        let report = verify_start().await;
        assert_eq!(report.readiness.effective.status, expected);
        assert_eq!(fx.gate().await.observation.email, observation);

        // 障害が続いている間は、接続・認証だけの probe が何度成功しても operational へ戻らない
        // (BOT のみへの縮退が解除されない)。
        for _ in 0..3 {
            let probe = fx
                .module
                .run_registration_protection_probe(Protection::Email)
                .await
                .unwrap();
            assert_eq!(probe.outcome, ProviderOutcome::Accepted);
            let view = fx.email_view().await;
            assert_eq!(view.effective.status, expected);
            assert_eq!(view.effective.reason, failure.reason);
            assert_eq!(fx.gate().await.observation.email, observation);
        }

        // 配送範囲の再検証 (canary の配送受理) に成功して初めて解除され、鮮度内の成功で operational に戻る。
        *fx.module.email.canary_send.lock().unwrap() = accepted();
        let recovered = verify_start().await;
        assert_eq!(
            recovered.readiness.effective.status,
            ReadinessStatus::Operational
        );
        assert!(fx.gate().await.observation.email.is_effective());
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_connection_level_failure_is_still_recovered_by_a_connection_probe() {
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    *fx.module.email.probe.lock().unwrap() = ProviderResult::temporarily_unavailable(
        ReasonCode::ConnectFailed,
        TransportClass::ConnectFailed,
    );
    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::TemporarilyUnavailable
    );
    *fx.module.email.probe.lock().unwrap() = probe_ok();
    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
    assert!(fx.gate().await.observation.email.is_effective());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_known_configuration_loss_survives_a_later_timeout_and_the_latch_needs_a_manual_resume() {
    use driver::registration_protection::smtp::{classify_smtp_failure, SmtpFailure, SmtpStage};
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;
    fx.set_gate_admin_state(AdminState::Open).await;
    fx.module.sync_registration_observation().await.unwrap();
    assert!(fx.gate().await.observation.email.is_effective());

    // canary の宛先拒否 (RCPT 550) で配送範囲の configuration_invalid を記録する。
    *fx.module.email.canary_send.lock().unwrap() = classify_smtp_failure(
        SmtpFailure {
            stage: SmtpStage::Rcpt,
            code: Some(550),
            ..SmtpFailure::default()
        },
        SendPurpose::Canary,
    );
    let report = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        report.readiness.effective.status,
        ReadinessStatus::ConfigurationInvalid
    );
    assert_eq!(
        fx.gate().await.observation.email,
        ProtectionObservation::UNCONFIGURED
    );

    // その後の接続 probe の timeout (一時障害) では、既知の configuration_invalid は一時障害へ軽くならない。
    *fx.module.email.probe.lock().unwrap() =
        ProviderResult::temporarily_unavailable(ReasonCode::Timeout, TransportClass::Timeout);
    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    let view = fx.email_view().await;
    assert_eq!(view.effective.status, ReadinessStatus::ConfigurationInvalid);
    assert_eq!(view.effective.reason, ReasonCode::SmtpPermanentFailure);
    assert_eq!(
        fx.gate().await.observation.email,
        ProtectionObservation::UNCONFIGURED
    );
    assert!(!fx.gate().await.config_lost_latch, "BOT is still healthy");

    // BOT も設定喪失 (無効な secret) になると、両方 configured=false で停止ラッチが成立する。
    *fx.module.turnstile.probe.lock().unwrap() =
        ProviderResult::configuration_invalid(ReasonCode::InvalidSecret, TransportClass::Http4xx);
    fx.module
        .verify_registration_protection(&fx.admin(), Protection::Bot)
        .await
        .unwrap();
    let latched = fx.gate().await;
    assert!(latched.config_lost_latch);
    assert_eq!(latched.observation, RegistrationObservation::UNCONFIGURED);
    let view = fx.module.get_registration_gate(&fx.admin()).await.unwrap();
    assert_eq!(view.decision, RegistrationDecision::Stopped);

    // 復旧 (BOT の成功・接続 probe の成功・canary の配送成功) だけでは再開しない。
    *fx.module.turnstile.probe.lock().unwrap() = http_accepted();
    fx.module
        .verify_registration_protection(&fx.admin(), Protection::Bot)
        .await
        .unwrap();
    *fx.module.email.probe.lock().unwrap() = probe_ok();
    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::ConfigurationInvalid,
        "a connection success does not clear the delivery failure"
    );
    *fx.module.email.canary_send.lock().unwrap() = accepted();
    fx.bootstrap_email().await;
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
    let recovered = fx.gate().await;
    assert!(recovered.observation.email.is_effective());
    assert!(recovered.config_lost_latch, "recovery alone never resumes");
    let view = fx.module.get_registration_gate(&fx.admin()).await.unwrap();
    assert_eq!(view.decision, RegistrationDecision::Stopped);

    // 管理者の手動再開でだけ受付に戻る。
    let resumed = fx
        .module
        .open_registration_gate(&fx.admin(), recovered.revision)
        .await
        .unwrap();
    assert!(resumed.decision.accepts());
    assert!(!resumed.state.config_lost_latch);
}

fn smtp_failure(
    stage: driver::registration_protection::smtp::SmtpStage,
    code: u16,
    purpose: SendPurpose,
) -> ProviderResult {
    use driver::registration_protection::smtp::{classify_smtp_failure, SmtpFailure};
    classify_smtp_failure(
        SmtpFailure {
            stage,
            code: Some(code),
            ..SmtpFailure::default()
        },
        purpose,
    )
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_canary_delivery_that_began_before_a_later_failure_does_not_clear_it() {
    use driver::registration_protection::smtp::SmtpStage;
    let fx = Fixture::new().await;
    fx.bootstrap_bot().await;
    fx.bootstrap_email().await;

    // 新しい canary の送信が宛先拒否で失敗する。
    *fx.module.email.canary_send.lock().unwrap() =
        smtp_failure(SmtpStage::Rcpt, 550, SendPurpose::Canary);
    let failed = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        failed.readiness.effective.status,
        ReadinessStatus::ConfigurationInvalid
    );

    // 失敗より前に始まった (遅れて届いた) 成功は、DATA 受理でも障害を解除しない。
    *fx.module.email.canary_send.lock().unwrap() =
        accepted().observed(now() - Duration::minutes(1));
    let late = fx
        .module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    assert_eq!(late.result.outcome, ProviderOutcome::BusinessSuccess);
    assert_eq!(
        late.readiness.effective.status,
        ReadinessStatus::ConfigurationInvalid,
        "evidence older than the failure cannot clear it"
    );
    assert_eq!(
        fx.gate().await.observation.email,
        ProtectionObservation::UNCONFIGURED
    );

    // 失敗より後の canary の配送成功 (DATA 受理) で回復する。
    *fx.module.email.canary_send.lock().unwrap() = accepted();
    fx.bootstrap_email().await;
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_mail_from_failure_is_cleared_only_by_a_probe_that_verifies_mail_from() {
    use driver::registration_protection::smtp::SmtpStage;
    let fx = Fixture::new().await;
    fx.ready_and_open().await;
    *fx.module.email.canary_send.lock().unwrap() =
        smtp_failure(SmtpStage::MailFrom, 550, SendPurpose::Canary);
    fx.module
        .verify_registration_protection(&fx.admin(), Protection::Email)
        .await
        .unwrap();
    let view = fx.email_view().await;
    assert_eq!(view.effective.status, ReadinessStatus::ConfigurationInvalid);
    assert_eq!(view.effective.reason, ReasonCode::SmtpPermanentFailure);

    // 接続・認証までしか検証しない成功では MAIL FROM の障害を解除しない。
    for stage in [CheckStage::Connect, CheckStage::StartTls, CheckStage::Auth] {
        *fx.module.email.probe.lock().unwrap() = accepted().at_stage(stage);
        fx.module
            .run_registration_protection_probe(Protection::Email)
            .await
            .unwrap();
        assert_eq!(
            fx.email_view().await.effective.status,
            ReadinessStatus::ConfigurationInvalid,
            "{stage:?}"
        );
    }
    *fx.module.email.probe.lock().unwrap() = probe_ok();
    fx.module
        .run_registration_protection_probe(Protection::Email)
        .await
        .unwrap();
    assert_eq!(
        fx.email_view().await.effective.status,
        ReadinessStatus::Operational
    );
}
