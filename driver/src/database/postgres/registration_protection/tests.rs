//! 実 DB (DATABASE_URL) テスト。`test_with::env` により DATABASE_URL 未設定時は skip されるが、
//! CI の check-driver (PostgreSQL service 付き) では必ず実行される。
//!
//! readiness 記録・E15a 観測入力への反映 (反復で revision を増やさない) を実 DB で固定する。

use super::PostgresRegistrationProtectionRepository;
use crate::database::{PostgresDatabase, REGISTRATION_GATE_DB_TEST_LOCK as DB_TEST_LOCK};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    apply_gate_observation, record_provider_result, RegistrationProtectionRepository,
};
use kernel::prelude::entity::{
    evaluate_readiness, observation_from_readiness, CheckStage, ConfigGeneration, Protection,
    ProtectionConfigSnapshot, ProtectionProvider, ProviderResult, ReadinessPolicy, ReadinessStatus,
    ReasonCode, TransportClass,
};
use sqlx::PgConnection;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

use super::super::registration_gate::PostgresRegistrationGateRepository;

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn readiness_policy() -> ReadinessPolicy {
    ReadinessPolicy {
        success_ttl: Duration::hours(1),
        probe_max_age: Duration::minutes(10),
    }
}

fn snapshot(protection: Protection, generation: &str) -> ProtectionConfigSnapshot {
    ProtectionConfigSnapshot {
        protection,
        provider: ProtectionProvider::for_protection(protection),
        enabled: true,
        issue: None,
        generation: ConfigGeneration::new(generation),
        fingerprint: "fp".to_string(),
    }
}

struct Fixture {
    db: Arc<PostgresDatabase>,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

impl Fixture {
    async fn new() -> Self {
        let guard = DB_TEST_LOCK.lock().await;
        kernel::ensure_generator_initialized();
        let db = PostgresDatabase::new().await.expect("DATABASE_URL set");
        let mut conn = db.connection().await.unwrap();
        let con: &mut PgConnection = &mut conn;
        sqlx::query(
            "TRUNCATE registration_protection_readiness, registration_gate_event_reads, \
             registration_gate_events, registration_gate_audit, registration_gate_state",
        )
        .execute(con)
        .await
        .unwrap();
        Self {
            db: Arc::new(db),
            _guard: guard,
        }
    }

    async fn record(
        &self,
        config: &ProtectionConfigSnapshot,
        result: ProviderResult,
        at: OffsetDateTime,
    ) -> bool {
        let config = config.clone();
        self.db
            .transaction(move |conn| {
                Box::pin(async move {
                    record_provider_result(
                        &PostgresRegistrationProtectionRepository,
                        conn,
                        &config,
                        &result,
                        at,
                        &readiness_policy(),
                    )
                    .await
                    .map(|record| record.is_some())
                })
            })
            .await
            .unwrap()
    }

    async fn readiness(
        &self,
        protection: Protection,
    ) -> Option<kernel::prelude::entity::ReadinessRecord> {
        let mut conn = self.db.connection().await.unwrap();
        PostgresRegistrationProtectionRepository
            .find(&mut conn, protection)
            .await
            .unwrap()
    }

    async fn count(&self, table: &str) -> i64 {
        let mut conn = self.db.connection().await.unwrap();
        let con: &mut PgConnection = &mut conn;
        sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(con)
            .await
            .unwrap()
    }
}

fn success() -> ProviderResult {
    ProviderResult::business_success(TransportClass::Http2xx)
}

fn accepted() -> ProviderResult {
    ProviderResult::accepted(TransportClass::Http2xx)
}

// ---- readiness ----------------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn readiness_round_trips_and_carries_the_success_only_within_one_generation() {
    let fx = Fixture::new().await;
    let bot = snapshot(Protection::Bot, "g1");
    assert!(fx.readiness(Protection::Bot).await.is_none());

    assert!(fx.record(&bot, success(), t0()).await);
    let stored = fx.readiness(Protection::Bot).await.unwrap();
    assert_eq!(stored.generation, ConfigGeneration::new("g1"));
    assert_eq!(stored.status, ReadinessStatus::Operational);
    assert_eq!(stored.last_success_at, Some(t0()));
    assert_eq!(stored.check_transport, TransportClass::Http2xx);

    // 同一 generation の negative probe は success を引き継ぐ。
    assert!(
        fx.record(&bot, accepted(), t0() + Duration::minutes(5))
            .await
    );
    let carried = fx.readiness(Protection::Bot).await.unwrap();
    assert_eq!(carried.last_success_at, Some(t0()));
    assert_eq!(carried.checked_at, t0() + Duration::minutes(5));

    // 別 generation の検証は旧 success を引き継がない。
    let changed = snapshot(Protection::Bot, "g2");
    assert!(
        fx.record(&changed, accepted(), t0() + Duration::minutes(6))
            .await
    );
    let reset = fx.readiness(Protection::Bot).await.unwrap();
    assert_eq!(reset.generation, ConfigGeneration::new("g2"));
    assert_eq!(reset.last_success_at, None);
    assert_eq!(
        evaluate_readiness(
            &changed,
            Some(&reset),
            t0() + Duration::minutes(6),
            &readiness_policy()
        )
        .status,
        ReadinessStatus::Unverified
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn attempt_rejected_is_not_recorded() {
    let fx = Fixture::new().await;
    let bot = snapshot(Protection::Bot, "g1");
    assert!(fx.record(&bot, success(), t0()).await);
    let before = fx.readiness(Protection::Bot).await.unwrap();
    let rejected =
        ProviderResult::attempt_rejected(ReasonCode::TokenRejected, TransportClass::Http2xx);
    assert!(!fx.record(&bot, rejected, t0() + Duration::minutes(1)).await);
    assert_eq!(fx.readiness(Protection::Bot).await.unwrap(), before);
    assert_eq!(fx.count("registration_protection_readiness").await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn concurrent_readiness_writes_never_lose_the_business_success() {
    let fx = Fixture::new().await;
    let bot = snapshot(Protection::Bot, "g1");
    // 初回 (行が存在しない) から並行に success と accepted を書く。
    let mut tasks = Vec::new();
    for index in 0..12i64 {
        let db = fx.db.clone();
        let config = bot.clone();
        let result = if index == 5 { success() } else { accepted() };
        let at = t0() + Duration::seconds(index);
        tasks.push(tokio::spawn(async move {
            db.transaction(move |conn| {
                Box::pin(async move {
                    record_provider_result(
                        &PostgresRegistrationProtectionRepository,
                        conn,
                        &config,
                        &result,
                        at,
                        &readiness_policy(),
                    )
                    .await
                    .map(|_| ())
                })
            })
            .await
            .unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let stored = fx.readiness(Protection::Bot).await.unwrap();
    // 書込順によらず、success を持つ書込みか success を引き継ぐ書込みしかないので、
    // lost update があれば last_success_at が None になる (行ロック・advisory lock で直列化される)。
    assert!(
        stored.last_success_at.is_some(),
        "the business success must never be lost"
    );
    assert_eq!(fx.count("registration_protection_readiness").await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn repeated_probes_do_not_bump_the_gate_revision_or_events() {
    let fx = Fixture::new().await;
    let email = snapshot(Protection::Email, "e1");
    let bot = snapshot(Protection::Bot, "b1");
    let at = t0();
    assert!(fx.record(&email, success(), at).await);
    assert!(fx.record(&bot, success(), at).await);
    let policy = readiness_policy();

    let observe = |at: OffsetDateTime| {
        let db = fx.db.clone();
        let email = email.clone();
        let bot = bot.clone();
        async move {
            let mut conn = db.connection().await.unwrap();
            let email_record = PostgresRegistrationProtectionRepository
                .find(&mut conn, Protection::Email)
                .await
                .unwrap();
            let bot_record = PostgresRegistrationProtectionRepository
                .find(&mut conn, Protection::Bot)
                .await
                .unwrap();
            drop(conn);
            let observation = observation_from_readiness(
                &evaluate_readiness(&email, email_record.as_ref(), at, &policy),
                &evaluate_readiness(&bot, bot_record.as_ref(), at, &policy),
            );
            db.transaction(move |conn| {
                Box::pin(async move {
                    apply_gate_observation(
                        &PostgresRegistrationGateRepository,
                        conn,
                        observation,
                        at,
                    )
                    .await
                })
            })
            .await
            .unwrap()
        }
    };
    let first = observe(at).await;
    assert!(first.observation.email.is_effective());
    assert!(first.observation.bot.is_effective());
    let revision = first.revision;
    let audits = fx.count("registration_gate_audit").await;
    let events = fx.count("registration_gate_events").await;
    for step in 1..=5 {
        // 同じ評価結果の反復 probe。
        let at = at + Duration::seconds(step);
        assert!(fx.record(&bot, accepted(), at).await);
        let state = observe(at).await;
        assert_eq!(state.revision, revision, "step {step}");
    }
    assert_eq!(fx.count("registration_gate_audit").await, audits);
    assert_eq!(fx.count("registration_gate_events").await, events);

    // 一方 (bot) だけが設定喪失になっても、他方 (email) の観測は巻き込まれず effective のまま。
    let invalid =
        ProviderResult::configuration_invalid(ReasonCode::InvalidSecret, TransportClass::Http4xx);
    let later = at + Duration::minutes(1);
    assert!(fx.record(&bot, invalid, later).await);
    let state = observe(later).await;
    assert!(state.observation.email.is_effective());
    assert!(!state.observation.bot.configured);
    assert!(
        !state.config_lost_latch,
        "one protection lost does not latch"
    );
}

async fn record_at(
    fx: &Fixture,
    config: &ProtectionConfigSnapshot,
    result: ProviderResult,
    at: OffsetDateTime,
) -> bool {
    let db = fx.db.clone();
    let config = config.clone();
    db.transaction(move |conn| {
        Box::pin(async move {
            record_provider_result(
                &PostgresRegistrationProtectionRepository,
                conn,
                &config,
                &result,
                at,
                &readiness_policy(),
            )
            .await
            .map(|record| record.is_some())
        })
    })
    .await
    .unwrap()
}

fn smtp_failed(
    outcome: kernel::prelude::entity::ProviderOutcome,
    stage: CheckStage,
    reason: ReasonCode,
) -> ProviderResult {
    ProviderResult::new(outcome, reason, TransportClass::SmtpPermanent).at_stage(stage)
}

fn reached(stage: CheckStage, at: OffsetDateTime) -> ProviderResult {
    ProviderResult::accepted(TransportClass::SmtpAccepted)
        .at_stage(stage)
        .observed(at)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn known_failures_persist_with_their_stage_and_time_and_clear_only_with_covering_later_evidence(
) {
    use kernel::prelude::entity::ProviderOutcome;
    let fx = Fixture::new().await;
    let email = snapshot(Protection::Email, "e1");
    let state = |at: OffsetDateTime| {
        let fx = &fx;
        let email = email.clone();
        async move {
            let record = fx.readiness(Protection::Email).await.unwrap();
            let status = evaluate_readiness(&email, Some(&record), at, &readiness_policy()).status;
            (record, status)
        }
    };
    let business = ProviderResult::business_success(TransportClass::SmtpAccepted)
        .at_stage(CheckStage::Data)
        .observed(t0());
    assert!(record_at(&fx, &email, business, t0()).await);

    // MAIL FROM の障害 (接続範囲) と RCPT の障害 (配送範囲) がそれぞれ段階・時刻つきで保存される。
    let mail_from = smtp_failed(
        ProviderOutcome::ConfigurationInvalid,
        CheckStage::MailFrom,
        ReasonCode::SmtpPermanentFailure,
    )
    .observed(t0() + Duration::minutes(1));
    assert!(record_at(&fx, &email, mail_from, t0() + Duration::minutes(1)).await);
    let rcpt = smtp_failed(
        ProviderOutcome::TemporarilyUnavailable,
        CheckStage::Rcpt,
        ReasonCode::SmtpTransientFailure,
    )
    .observed(t0() + Duration::minutes(2));
    assert!(record_at(&fx, &email, rcpt, t0() + Duration::minutes(2)).await);
    let (record, status) = state(t0() + Duration::minutes(2)).await;
    let connection = record
        .connection_failure
        .expect("connection failure stored");
    assert_eq!(connection.stage, CheckStage::MailFrom);
    assert_eq!(connection.at, t0() + Duration::minutes(1));
    let delivery = record.delivery_failure.expect("delivery failure stored");
    assert_eq!(delivery.stage, CheckStage::Rcpt);
    assert_eq!(delivery.at, t0() + Duration::minutes(2));
    assert_eq!(status, ReadinessStatus::ConfigurationInvalid);

    // 認証までしか検証しない成功、証拠時刻が障害より前の成功は、どちらも解除しない。
    assert!(
        record_at(
            &fx,
            &email,
            reached(CheckStage::Auth, t0() + Duration::minutes(3)),
            t0() + Duration::minutes(3)
        )
        .await
    );
    assert!(
        record_at(
            &fx,
            &email,
            reached(CheckStage::Data, t0() + Duration::minutes(1)),
            t0() + Duration::minutes(4)
        )
        .await
    );
    let (record, status) = state(t0() + Duration::minutes(4)).await;
    assert!(record.connection_failure.is_some() && record.delivery_failure.is_some());
    assert_eq!(status, ReadinessStatus::ConfigurationInvalid);

    // MAIL FROM まで検証した新しい probe は接続範囲だけを解除する (RCPT の障害は残る)。
    assert!(
        record_at(
            &fx,
            &email,
            reached(CheckStage::MailFrom, t0() + Duration::minutes(5)),
            t0() + Duration::minutes(5)
        )
        .await
    );
    let (record, status) = state(t0() + Duration::minutes(5)).await;
    assert!(record.connection_failure.is_none());
    assert_eq!(
        record.delivery_failure.map(|failure| failure.stage),
        Some(CheckStage::Rcpt)
    );
    assert_eq!(status, ReadinessStatus::TemporarilyUnavailable);

    // 新しい DATA 受理 (canary の配送成功) で配送範囲も解除され、鮮度内の business success で operational。
    assert!(
        record_at(
            &fx,
            &email,
            reached(CheckStage::Data, t0() + Duration::minutes(6)),
            t0() + Duration::minutes(6)
        )
        .await
    );
    let (record, status) = state(t0() + Duration::minutes(6)).await;
    assert!(record.connection_failure.is_none() && record.delivery_failure.is_none());
    assert_eq!(status, ReadinessStatus::Operational);

    // 設定変更 (generation) は保持した障害を破棄する。
    let failure = smtp_failed(
        ProviderOutcome::ConfigurationInvalid,
        CheckStage::Auth,
        ReasonCode::SmtpAuthFailed,
    );
    assert!(record_at(&fx, &email, failure, t0() + Duration::minutes(7)).await);
    let next = snapshot(Protection::Email, "e2");
    assert!(
        record_at(
            &fx,
            &next,
            ProviderResult::accepted(TransportClass::SmtpAccepted),
            t0() + Duration::minutes(8)
        )
        .await
    );
    let record = fx.readiness(Protection::Email).await.unwrap();
    assert!(record.connection_failure.is_none() && record.delivery_failure.is_none());
}
