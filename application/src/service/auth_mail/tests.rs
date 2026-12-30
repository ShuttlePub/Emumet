//! 認証メール (E4) の use case の試験。permit・到着・outbox・lease・readiness・掃除は実 PostgreSQL
//! (試験ごとの独立 DB)、SMTP・Turnstile・Kratos は fake。`DATABASE_URL` がなければ DB の試験は skip される。

use super::registration::{NoticeOutcome, RegistrationMailUseCase};
use super::*;
use driver::database::isolated_db::IsolatedDatabase;
use driver::database::PostgresDatabase;
use kernel::interfaces::auth_assurance::{
    DependOnRegisteredIdentifierLookup, RegisteredIdentifierLookup,
};
use kernel::interfaces::database::{
    DatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::login_consent::{UpstreamError, UpstreamErrorKind};
use kernel::interfaces::repository::{
    AuthMailDelivery, AuthMailFailureDiagnostic, BotTokenCheck, DependOnEmailTransport,
    DependOnRegistrationProtectionPolicy, DependOnRegistrationProtectionRepository,
    DependOnTurnstileVerifier, EmailTransport, RegistrationProtectionRepository, RenderedMail,
    SendPurpose, TurnstileVerifier,
};
use kernel::prelude::entity::{
    CheckStage, ConfigGeneration, ProtectionConfigSnapshot, ProtectionProvider, ProviderResult,
    ReadinessPolicy, ReasonCode, TransportClass,
};
use kernel::test_utils::LogCapture;
use sqlx::PgPool;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::Duration;

const HOST: &str = "emumet.example";
const CODE: &str = "246810";
const REMAINING: std::time::Duration = std::time::Duration::from_secs(5);

fn email(local: &str) -> NormalizedEmail {
    NormalizedEmail::parse(&format!("{local}@mail.example")).unwrap()
}

// ---- テンプレート (DB 不要) ------------------------------------------------------------------

const PURPOSES: [(AuthMailPurpose, &str); 4] = [
    (AuthMailPurpose::Registration, "新規登録の確認コード"),
    (AuthMailPurpose::Reauth, "本人確認のコード"),
    (AuthMailPurpose::Login, "ログインコード"),
    (
        AuthMailPurpose::EmailChange,
        "メールアドレス変更の確認コード",
    ),
];

#[test]
fn auth_mail_template_matches_the_snapshots_for_every_purpose() {
    let text = include_str!("snapshots/body.txt");
    let html = include_str!("snapshots/body.html");
    for (purpose, subject) in PURPOSES {
        let mail = template::render(purpose, "012345", "emumet.example");
        assert_eq!(mail.subject, subject);
        assert_eq!(mail.text, text, "{purpose:?} text");
        assert_eq!(mail.html, html, "{purpose:?} html");
        for body in [&mail.text, &mail.html] {
            let code = body.find("012345").expect("code");
            let warning = body
                .find("Emumet (emumet.example) 以外の画面には入力しないでください")
                .expect("warning with host");
            let validity = body
                .find("10 分有効 · 心当たりがなければ無視してください")
                .expect("validity");
            assert!(code < warning && warning < validity, "order in {body}");
            assert!(!body.contains("http"), "no URL: {body}");
        }
    }
}

#[test]
fn auth_mail_template_escapes_the_site_host_in_html_only() {
    let mail = template::render(AuthMailPurpose::Login, "012345", "a&b<c>\"d'.example");
    assert!(mail.html.contains("a&amp;b&lt;c&gt;&quot;d&#39;.example"));
    assert!(!mail.html.contains("a&b<c>"));
    assert!(mail.text.contains("a&b<c>\"d'.example"));
}

// ---- fake ----------------------------------------------------------------------------------

#[derive(Clone)]
struct FakeTurnstile {
    snapshot: ProtectionConfigSnapshot,
}

impl TurnstileVerifier for FakeTurnstile {
    fn snapshot(&self) -> ProtectionConfigSnapshot {
        self.snapshot.clone()
    }
    async fn verify(&self, _check: &BotTokenCheck<'_>) -> ProviderResult {
        ProviderResult::business_success(TransportClass::Http2xx)
    }
    async fn probe_secret(&self) -> ProviderResult {
        ProviderResult::accepted(TransportClass::Http2xx)
    }
}

#[derive(Clone)]
struct FakeEmail {
    snapshot: ProtectionConfigSnapshot,
}

impl EmailTransport for FakeEmail {
    fn snapshot(&self) -> ProtectionConfigSnapshot {
        self.snapshot.clone()
    }
    fn canary_address(&self) -> Option<String> {
        None
    }
    async fn send_code(&self, _to: &str, _code: &str, _purpose: SendPurpose) -> ProviderResult {
        ProviderResult::accepted(TransportClass::SmtpAccepted)
    }
    async fn probe_connection(&self) -> ProviderResult {
        ProviderResult::accepted(TransportClass::SmtpAccepted).at_stage(CheckStage::MailFrom)
    }
}

/// 送信の fake。`script` の結果を順に返し、呼び出しを記録する。
#[derive(Clone)]
struct FakeMail {
    usable: Arc<AtomicBool>,
    host: Arc<Mutex<Option<String>>>,
    script: Arc<Mutex<VecDeque<AuthMailDelivery>>>,
    calls: Arc<AtomicUsize>,
    sent: Arc<Mutex<Vec<(String, RenderedMail)>>>,
    start_befores: Arc<Mutex<Vec<std::time::Instant>>>,
    pause: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>>,
}

impl FakeMail {
    fn new() -> Self {
        Self {
            usable: Arc::new(AtomicBool::new(true)),
            host: Arc::new(Mutex::new(Some(HOST.to_string()))),
            script: Arc::new(Mutex::new(VecDeque::new())),
            calls: Arc::new(AtomicUsize::new(0)),
            sent: Arc::new(Mutex::new(Vec::new())),
            start_befores: Arc::new(Mutex::new(Vec::new())),
            pause: Arc::new(Mutex::new(None)),
        }
    }

    fn push(&self, delivery: AuthMailDelivery) {
        self.script.lock().unwrap().push_back(delivery);
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn delivery(class: AuthMailClass) -> AuthMailDelivery {
    AuthMailDelivery::without_readiness(class)
}

impl AuthMailTransport for FakeMail {
    fn usable(&self) -> bool {
        self.usable.load(Ordering::SeqCst)
    }
    fn site_host(&self) -> Option<String> {
        self.host.lock().unwrap().clone()
    }
    fn send_deadline(&self) -> std::time::Duration {
        std::time::Duration::from_secs(10)
    }
    async fn send_auth_mail(
        &self,
        to: &str,
        mail: &RenderedMail,
        start_before: std::time::Instant,
    ) -> AuthMailDelivery {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.start_befores.lock().unwrap().push(start_before);
        let pause = self.pause.lock().unwrap().clone();
        if let Some(pause) = pause {
            pause.notified().await;
        }
        self.sent
            .lock()
            .unwrap()
            .push((to.to_string(), mail.clone()));
        self.script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| delivery(AuthMailClass::Accepted))
    }
}

/// `None` は照会の失敗。
#[derive(Clone)]
struct FakeLookup(Arc<Mutex<Option<bool>>>);

impl RegisteredIdentifierLookup for FakeLookup {
    async fn is_registered(&self, _identifier: &str) -> Result<bool, UpstreamError> {
        self.0
            .lock()
            .unwrap()
            .ok_or_else(|| UpstreamError::new(UpstreamErrorKind::Unreachable, "unreachable"))
    }
}

#[derive(Clone)]
struct Module {
    db: PostgresDatabase,
    turnstile: FakeTurnstile,
    email: FakeEmail,
    mail: FakeMail,
    lookup: FakeLookup,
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

impl DependOnRegisteredIdentifierLookup for Module {
    type RegisteredIdentifierLookup = FakeLookup;
    fn registered_identifier_lookup(&self) -> &FakeLookup {
        &self.lookup
    }
}

impl DependOnRegistrationProtectionPolicy for Module {
    fn readiness_policy(&self) -> ReadinessPolicy {
        ReadinessPolicy::default()
    }
}

impl DependOnAuthMailTransport for Module {
    type AuthMailTransport = FakeMail;
    fn auth_mail_transport(&self) -> &FakeMail {
        &self.mail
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
    module: Module,
    iso: IsolatedDatabase,
}

impl Fixture {
    async fn new() -> Self {
        kernel::ensure_generator_initialized();
        let iso = IsolatedDatabase::create().await;
        let module = Module {
            db: iso.database.clone(),
            turnstile: FakeTurnstile {
                snapshot: snapshot(Protection::Bot, "b1"),
            },
            email: FakeEmail {
                snapshot: snapshot(Protection::Email, "e1"),
            },
            mail: FakeMail::new(),
            lookup: FakeLookup(Arc::new(Mutex::new(Some(true)))),
        };
        Self { module, iso }
    }

    fn pool(&self) -> &PgPool {
        &self.iso.pool
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(self.pool())
            .await
            .unwrap()
    }

    async fn exec(&self, sql: &str) {
        sqlx::query(sql).execute(self.pool()).await.unwrap();
    }

    async fn open_registration_gate(&self) {
        self.exec(
            "UPDATE registration_gate_state SET admin_state = 'open', email_configured = true, \
             email_probe = 'healthy', bot_configured = true, bot_probe = 'healthy'",
        )
        .await;
    }

    async fn permit(&self, purpose: AuthMailPurpose, to: &NormalizedEmail) -> PermitOutcome {
        self.module
            .issue_auth_mail_permit(purpose, to, REMAINING)
            .await
            .unwrap()
    }

    async fn allowed(&self, purpose: AuthMailPurpose, to: &NormalizedEmail) -> String {
        match self.permit(purpose, to).await {
            PermitOutcome::Allowed { permit_id } => permit_id,
            other => panic!("expected a permit, got {other:?}"),
        }
    }

    /// permit を 60 秒より前の時刻にずらして、interval に当たらないようにする。
    async fn age_permits(&self, secs: i64) {
        sqlx::query(
            "UPDATE auth_mail_permits SET created_at = created_at - make_interval(secs => $1)",
        )
        .bind(secs as f64)
        .execute(self.pool())
        .await
        .unwrap();
    }

    async fn arrive(&self, message: CourierMessage) {
        self.module
            .receive_auth_mail_courier_message(message, REMAINING)
            .await
            .unwrap();
    }

    async fn status_of(&self, sql_filter: &str) -> Vec<(String, Option<String>)> {
        sqlx::query_as::<_, (String, Option<String>)>(&format!(
            "SELECT status, reason FROM auth_mail_outbox {sql_filter} ORDER BY id"
        ))
        .fetch_all(self.pool())
        .await
        .unwrap()
    }

    async fn only_row(&self) -> (String, Option<String>) {
        let rows = self.status_of("").await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        rows.into_iter().next().unwrap()
    }
}

fn courier(
    template: &str,
    to: &NormalizedEmail,
    permit_id: Option<&str>,
    request_url: Option<&str>,
) -> CourierMessage {
    CourierMessage {
        template_type: template.to_string(),
        recipient: to.clone(),
        code: CODE.to_string(),
        request_url: request_url.map(str::to_string),
        permit_id: permit_id.map(str::to_string),
    }
}

// ---- permit の判定 (E4-4) ---------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_allows_then_limits_by_interval_across_purposes() {
    let f = Fixture::new().await;
    let to = email("a");
    let first = f.allowed(AuthMailPurpose::Login, &to).await;
    assert_eq!(first.len(), 32);
    assert!(first
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    // 用途をまたいで数える: reauth も interval に当たる。
    match f.permit(AuthMailPurpose::Reauth, &to).await {
        PermitOutcome::Limited(limit) => {
            assert_eq!(limit.limit, SendLimit::Interval);
            assert!((1..=60).contains(&limit.retry_after_secs), "{limit:?}");
            assert!(limit.retry_at > OffsetDateTime::now_utc());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 1);
    // 別の宛先は影響を受けない。
    f.allowed(AuthMailPurpose::Login, &email("b")).await;
    // 60 秒たてば許可される。
    f.age_permits(61).await;
    f.open_registration_gate().await;
    f.allowed(AuthMailPurpose::Registration, &to).await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_hourly_limit_and_retry_at_is_not_rounded() {
    let f = Fixture::new().await;
    f.open_registration_gate().await;
    let to = email("hourly");
    let hash = recipient_hash(&to);
    // 15 件を 100 秒おきに作る (最新は 100 秒前、最古は 1,500 秒前)。
    for i in 0..15 {
        sqlx::query(
            "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) \
             VALUES (md5($1::text), $2, 'login', clock_timestamp() - make_interval(secs => $3))",
        )
        .bind(i.to_string())
        .bind(&hash)
        .bind(100.0 * (i as f64 + 1.0))
        .execute(f.pool())
        .await
        .unwrap();
    }
    let PermitOutcome::Limited(limit) = f.permit(AuthMailPurpose::Login, &to).await else {
        panic!("expected a limit");
    };
    assert_eq!(limit.limit, SendLimit::Hourly);
    // 15 件目 (1,500 秒前) + 1 時間 = 2,100 秒後。interval の解除 (最新 + 60 秒) より遅い。
    assert!(
        (2_090..=2_101).contains(&limit.retry_after_secs),
        "{limit:?}"
    );
    // 小数秒つきの RFC 3339 (UTC)。
    let text = limit.retry_at_rfc3339();
    assert!(text.ends_with('Z'), "{text}");
    assert_eq!(
        time::OffsetDateTime::parse(&text, &time::format_description::well_known::Rfc3339).unwrap(),
        limit.retry_at
    );
    // 窓の端 (1 時間前ちょうど以前) は数えない: 最古を 1 時間より前にずらすと 14 件になり許可される。
    f.exec(
        "UPDATE auth_mail_permits SET created_at = clock_timestamp() - interval '3601 seconds' \
         WHERE created_at = (SELECT min(created_at) FROM auth_mail_permits)",
    )
    .await;
    f.exec("UPDATE auth_mail_permits SET created_at = created_at - interval '70 seconds'")
        .await;
    f.allowed(AuthMailPurpose::Login, &to).await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_denies_reserved_addresses_and_closed_registration_without_a_limit() {
    let f = Fixture::new().await;
    let reserved = NormalizedEmail::parse(&format!(
        "emumet-probe-{}@registration-canary.invalid",
        "0123456789abcdef0123456789abcdef"
    ))
    .unwrap();
    assert_eq!(
        f.permit(AuthMailPurpose::Login, &reserved).await,
        PermitOutcome::Denied
    );
    // gate が受付中でなければ registration だけ不許可。login・reauth は影響を受けない。
    let to = email("gate");
    assert_eq!(
        f.permit(AuthMailPurpose::Registration, &to).await,
        PermitOutcome::Denied
    );
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 0);
    f.open_registration_gate().await;
    f.allowed(AuthMailPurpose::Registration, &to).await;
    f.allowed(AuthMailPurpose::Login, &email("gate-login"))
        .await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_concurrent_permits_for_one_recipient_allow_exactly_one() {
    let f = Fixture::new().await;
    let to = email("race");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let module = f.module.clone();
        let to = to.clone();
        handles.push(tokio::spawn(async move {
            module
                .issue_auth_mail_permit(AuthMailPurpose::Login, &to, REMAINING)
                .await
                .unwrap()
        }));
    }
    let mut allowed = 0;
    let mut interval = 0;
    for handle in handles {
        match handle.await.unwrap() {
            PermitOutcome::Allowed { .. } => allowed += 1,
            PermitOutcome::Limited(limit) if limit.limit == SendLimit::Interval => interval += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((allowed, interval), (1, 7));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_decision_uses_the_time_after_the_recipient_lock() {
    let f = Fixture::new().await;
    let to = email("lock");
    let hash = recipient_hash(&to);
    // 58 秒前の許可がある。別の transaction が宛先の lock を 3 秒持つと、判定は lock の後の時刻で
    // 行われ (interval は 60 秒を過ぎて) 許可になる。lock を持たない対照は interval。
    sqlx::query(
        "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) \
         VALUES (repeat('a', 32), $1, 'login', clock_timestamp() - interval '58 seconds')",
    )
    .bind(&hash)
    .execute(f.pool())
    .await
    .unwrap();
    assert!(matches!(
        f.permit(AuthMailPurpose::Login, &to).await,
        PermitOutcome::Limited(_)
    ));
    let mut holder = f.pool().begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('emumet/auth-mail/recipient:' || $1, 0))",
    )
    .bind(&hash)
    .execute(&mut *holder)
    .await
    .unwrap();
    let module = f.module.clone();
    let waiting = {
        let to = to.clone();
        tokio::spawn(async move {
            module
                .issue_auth_mail_permit(AuthMailPurpose::Login, &to, REMAINING)
                .await
                .unwrap()
        })
    };
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    holder.rollback().await.unwrap();
    assert!(matches!(
        waiting.await.unwrap(),
        PermitOutcome::Allowed { .. }
    ));
}

// ---- enqueue_auth_code (E4-3・E4-4) -----------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_enqueue_commits_with_the_callers_transaction_and_rolls_back_with_it() {
    let f = Fixture::new().await;
    let module = f.module.clone();
    let to = email("enqueue");
    let repository = module.auth_mail_repository();

    // rollback: 何も残らない。
    let outcome = module
        .transaction_manager()
        .transaction({
            let to = to.clone();
            let deps = module.clone();
            move |executor| {
                Box::pin(async move {
                    deps.enqueue_auth_code(executor, &to, "012345", AUTH_MAIL_CODE_TTL)
                        .await?;
                    Err::<(), _>(Report::new(KernelError::Internal))
                })
            }
        })
        .await;
    assert!(outcome.is_err());
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 0);

    // commit: permit (消費済み)・pending・返り値の期限がそろう。
    let expires = module
        .transaction_manager()
        .transaction({
            let to = to.clone();
            let deps = module.clone();
            move |executor| {
                Box::pin(async move {
                    deps.enqueue_auth_code(executor, &to, "012345", AUTH_MAIL_CODE_TTL)
                        .await
                })
            }
        })
        .await
        .unwrap();
    let EnqueueOutcome::Enqueued { code_expires_at } = expires else {
        panic!("{expires:?}");
    };
    assert_eq!(
        f.count(
            "SELECT count(*) FROM auth_mail_permits \
             WHERE purpose = 'email_change' AND consumed_at = created_at"
        )
        .await,
        1
    );
    let (stored, purpose): (OffsetDateTime, String) = sqlx::query_as(
        "SELECT code_expires_at, purpose FROM auth_mail_outbox WHERE status = 'pending'",
    )
    .fetch_one(f.pool())
    .await
    .unwrap();
    assert_eq!(stored, code_expires_at);
    assert_eq!(purpose, "email_change");
    let created: OffsetDateTime = sqlx::query_scalar("SELECT created_at FROM auth_mail_permits")
        .fetch_one(f.pool())
        .await
        .unwrap();
    assert_eq!(created + AUTH_MAIL_CODE_TTL, code_expires_at);
    let _ = repository;

    // 直後の 2 回目は interval。何も書かない。
    let again = module
        .transaction_manager()
        .transaction({
            let to = to.clone();
            let deps = module.clone();
            move |executor| {
                Box::pin(async move {
                    deps.enqueue_auth_code(executor, &to, "012345", AUTH_MAIL_CODE_TTL)
                        .await
                })
            }
        })
        .await
        .unwrap();
    assert!(matches!(
        again,
        EnqueueOutcome::Limited(PermitLimit {
            limit: SendLimit::Interval,
            ..
        })
    ));
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_enqueue_rejects_bad_codes_ttl_and_non_transactions_without_writing() {
    let f = Fixture::new().await;
    let module = f.module.clone();
    let to = email("invalid");
    for (code, ttl, ok) in [
        ("012345", AUTH_MAIL_CODE_TTL, true),
        ("12345", AUTH_MAIL_CODE_TTL, false),
        ("1234567", AUTH_MAIL_CODE_TTL, false),
        ("12345a", AUTH_MAIL_CODE_TTL, false),
        ("０１２３４５", AUTH_MAIL_CODE_TTL, false),
        ("123456", Duration::seconds(599), false),
        ("123456", Duration::seconds(601), false),
    ] {
        let to = NormalizedEmail::parse(&format!(
            "{}{}@mail.example",
            to.as_str().split('@').next().unwrap(),
            code.len() + ttl.whole_seconds() as usize
        ))
        .unwrap();
        let result = module
            .transaction_manager()
            .transaction({
                let deps = module.clone();
                move |executor| {
                    Box::pin(async move { deps.enqueue_auth_code(executor, &to, code, ttl).await })
                }
            })
            .await;
        assert_eq!(result.is_ok(), ok, "{code} {ttl}");
    }
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 1);
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);

    // transaction でない executor には何も書かずに Err。
    let mut connection = module.database_connection().connection().await.unwrap();
    let result = module
        .enqueue_auth_code(
            &mut connection,
            &email("plain"),
            "012345",
            AUTH_MAIL_CODE_TTL,
        )
        .await;
    assert!(result.is_err());
    drop(connection);
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 1);
}

// ---- courier の到着 (E4-5) --------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_arrival_stores_a_pending_row_and_consumes_the_permit_once() {
    let f = Fixture::new().await;
    let to = email("arrive");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    assert_eq!(f.only_row().await, ("pending".into(), None));
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );
    let (expires, created): (OffsetDateTime, OffsetDateTime) = sqlx::query_as(
        "SELECT o.code_expires_at, p.created_at FROM auth_mail_outbox o, auth_mail_permits p",
    )
    .fetch_one(f.pool())
    .await
    .unwrap();
    assert_eq!(expires, created + AUTH_MAIL_CODE_TTL);
    // 同じ到着を何度入れても増えない (e)。
    for _ in 0..9 {
        f.arrive(courier("login_code_valid", &to, Some(&permit), None))
            .await;
    }
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
    // 同じ 6 桁でも別の発行 (別の permit) は別の行。
    f.age_permits(61).await;
    let second = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("login_code_valid", &to, Some(&second), None))
        .await;
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 2);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_arrival_derives_the_purpose_from_template_and_request_url() {
    let f = Fixture::new().await;
    f.open_registration_gate().await;
    let cases: [(&str, AuthMailPurpose, Option<&str>, &str); 6] = [
        (
            "registration_code_valid",
            AuthMailPurpose::Registration,
            None,
            "registration",
        ),
        (
            "login_code_valid",
            AuthMailPurpose::Reauth,
            Some("https://x.example/login?refresh=true"),
            "reauth",
        ),
        ("login_code_valid", AuthMailPurpose::Login, None, "login"),
        (
            "login_code_valid",
            AuthMailPurpose::Login,
            Some("https://x.example/login?refresh=TRUE"),
            "login",
        ),
        (
            "login_code_valid",
            AuthMailPurpose::Login,
            Some("https://x.example/login?refresh=true&refresh=true"),
            "login",
        ),
        (
            "login_code_valid",
            AuthMailPurpose::Login,
            Some("https://x.example/login#refresh=true"),
            "login",
        ),
    ];
    for (index, (template, purpose, url, expected)) in cases.into_iter().enumerate() {
        let to = email(&format!("purpose{index}"));
        let permit = f.allowed(purpose, &to).await;
        f.arrive(courier(template, &to, Some(&permit), url)).await;
        let stored: String = sqlx::query_scalar(
            "SELECT purpose FROM auth_mail_outbox WHERE recipient_hash = $1 AND status = 'pending'",
        )
        .bind(recipient_hash(&to))
        .fetch_one(f.pool())
        .await
        .unwrap();
        assert_eq!(stored, expected, "{template} {url:?}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_arrival_suppresses_without_using_the_permit_slot() {
    let f = Fixture::new().await;
    let to = email("suppress");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;

    // b: 知らない template。有効な permit は消費しない。
    f.arrive(courier("verification_code_valid", &to, Some(&permit), None))
        .await;
    // c: 予約アドレス。permit は使わない (captured)。
    let reserved = NormalizedEmail::parse(
        "emumet-probe-0123456789abcdef0123456789abcdef@registration-canary.invalid",
    )
    .unwrap();
    f.arrive(courier("login_code_valid", &reserved, Some(&permit), None))
        .await;
    // d: permit_id がない。
    f.arrive(courier("login_code_valid", &to, None, None)).await;
    // f: 未知の permit_id (形式の不正を含む)。
    f.arrive(courier(
        "login_code_valid",
        &to,
        Some(&"b".repeat(32)),
        None,
    ))
    .await;
    f.arrive(courier("login_code_valid", &to, Some("NOT-A-PERMIT"), None))
        .await;
    // f: 宛先・用途の不一致。
    f.arrive(courier(
        "login_code_valid",
        &email("someone-else"),
        Some(&permit),
        None,
    ))
    .await;
    f.arrive(courier("registration_code_valid", &to, Some(&permit), None))
        .await;
    let rows = f.status_of("").await;
    let reasons: Vec<_> = rows
        .iter()
        .map(|(status, reason)| format!("{status}:{}", reason.clone().unwrap_or_default()))
        .collect();
    assert_eq!(
        reasons,
        [
            "suppressed:unknown_template",
            "captured:",
            "suppressed:no_permit_missing",
            "suppressed:no_permit_unknown",
            "suppressed:no_permit_unknown",
            "suppressed:no_permit_mismatch",
            "suppressed:no_permit_mismatch",
        ]
    );
    // b・c・d・f の行は permit_id が NULL で、permit は未消費のまま。
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE permit_id IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        0
    );
    // その後に正しく届けば pending になり、permit は消費される。
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'pending'")
            .await,
        1
    );
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_arrival_after_expiry_is_suppressed_and_the_other_permit_is_untouched() {
    let f = Fixture::new().await;
    let to = email("late");
    let permit_a = f.allowed(AuthMailPurpose::Login, &to).await;
    f.age_permits(61).await;
    let permit_b = f.allowed(AuthMailPurpose::Login, &to).await;
    // A の発行から 605 秒後 (B は 544 秒後)。
    f.exec("UPDATE auth_mail_permits SET created_at = created_at - interval '544 seconds'")
        .await;
    f.arrive(courier("login_code_valid", &to, Some(&permit_b), None))
        .await;
    f.arrive(courier("login_code_valid", &to, Some(&permit_a), None))
        .await;
    let rows = f.status_of("").await;
    assert_eq!(rows[0].0, "pending", "B");
    assert_eq!(rows[1], ("suppressed".into(), Some("expired".into())), "A");
    // 期限切れの到着でも permit は消費される (permit_id は行に入る)。
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        2
    );
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE permit_id IS NOT NULL")
            .await,
        2
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_arrival_decides_expiry_after_the_permit_row_lock() {
    let f = Fixture::new().await;
    let to = email("rowlock");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.exec("UPDATE auth_mail_permits SET created_at = clock_timestamp() - interval '598 seconds'")
        .await;
    let mut holder = f.pool().begin().await.unwrap();
    sqlx::query("SELECT 1 FROM auth_mail_permits FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let module = f.module.clone();
    let message = courier("login_code_valid", &to, Some(&permit), None);
    let waiting = tokio::spawn(async move {
        module
            .receive_auth_mail_courier_message(message, REMAINING)
            .await
            .unwrap()
    });
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    holder.rollback().await.unwrap();
    waiting.await.unwrap();
    assert_eq!(
        f.only_row().await,
        ("suppressed".into(), Some("expired".into()))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_consumed_permit_is_a_duplicate_even_when_the_recipient_differs() {
    let f = Fixture::new().await;
    let to = email("consumed");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    // 消費済みの permit は mismatch より先に重複として扱う (行は増えない)。
    f.arrive(courier(
        "login_code_valid",
        &email("other"),
        Some(&permit),
        None,
    ))
    .await;
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
}

// ---- captured (E4-5 L-1) ---------------------------------------------------------------------

fn probe() -> EnforcementProbeId {
    EnforcementProbeId::parse("0123456789abcdef0123456789abcdef").unwrap()
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_captured_code_is_returned_once_and_never_twice_for_one_address() {
    let f = Fixture::new().await;
    let reserved = NormalizedEmail::parse(&probe().email()).unwrap();
    let message = || courier("login_code_valid", &reserved, None, None);
    f.arrive(message()).await;
    f.arrive(message()).await;
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
    // 同時に 2 つ取りに来ても 1 つだけ。
    let (first_probe, second_probe) = (probe(), probe());
    let (a, b) = tokio::join!(
        f.module.take_auth_mail_captured_code(&first_probe),
        f.module.take_auth_mail_captured_code(&second_probe)
    );
    let taken: Vec<_> = [a.unwrap(), b.unwrap()].into_iter().flatten().collect();
    assert_eq!(taken, [CODE.to_string()]);
    assert_eq!(
        f.module
            .take_auth_mail_captured_code(&probe())
            .await
            .unwrap(),
        None
    );
    // 消費後は (consumed の行が残るので) 同じアドレスへ 2 つ目を保存しない。
    f.arrive(message()).await;
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'captured'")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_captured_code_is_none_after_expiry_even_before_the_sweep() {
    let f = Fixture::new().await;
    let reserved = NormalizedEmail::parse(&probe().email()).unwrap();
    f.arrive(courier("login_code_valid", &reserved, None, None))
        .await;
    f.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '300 milliseconds'",
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        f.module
            .take_auth_mail_captured_code(&probe())
            .await
            .unwrap(),
        None
    );
    // 行は captured のまま (掃除が code を消す)。
    assert_eq!(
        f.count(
            "SELECT count(*) FROM auth_mail_outbox WHERE status = 'captured' AND code IS NOT NULL"
        )
        .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_captured_code_waits_for_the_row_lock_and_checks_expiry_afterwards() {
    for (hold, expect_code) in [(0u64, true), (900, false)] {
        let f = Fixture::new().await;
        let reserved = NormalizedEmail::parse(&probe().email()).unwrap();
        f.arrive(courier("login_code_valid", &reserved, None, None))
            .await;
        // 期限まで 500 ms。別の接続が行を変えずに lock だけ持つ。
        f.exec(
            "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '500 milliseconds'",
        )
        .await;
        let mut holder = f.pool().begin().await.unwrap();
        sqlx::query("SELECT 1 FROM auth_mail_outbox FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let module = f.module.clone();
        let waiting =
            tokio::spawn(
                async move { module.take_auth_mail_captured_code(&probe()).await.unwrap() },
            );
        tokio::time::sleep(std::time::Duration::from_millis(hold.max(100))).await;
        holder.rollback().await.unwrap();
        let taken = waiting.await.unwrap();
        assert_eq!(taken.is_some(), expect_code, "held {hold} ms");
        if !expect_code {
            assert_eq!(
                f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'captured'")
                    .await,
                1
            );
        }
    }
}

// ---- 送信 worker の 1 件ぶん (E4-5・E4-7) -----------------------------------------------------

async fn pending_row(f: &Fixture, local: &str) -> NormalizedEmail {
    let to = email(local);
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    to
}

async fn lease(f: &Fixture) -> LeasedAuthMail {
    match lease_next_auth_mail(&f.module).await.unwrap() {
        LeaseOutcome::Leased(leased) => leased,
        LeaseOutcome::Idle => panic!("nothing to lease"),
        LeaseOutcome::Settled => panic!("settled instead of a lease"),
    }
}

async fn is_idle(f: &Fixture) -> bool {
    matches!(
        lease_next_auth_mail(&f.module).await.unwrap(),
        LeaseOutcome::Idle
    )
}

async fn make_due(f: &Fixture) {
    f.exec("UPDATE auth_mail_outbox SET next_attempt_at = clock_timestamp() - interval '1 second' WHERE status IN ('pending', 'retry_wait', 'sending')")
        .await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_accepted_delivery_marks_sent_and_clears_the_payload() {
    let f = Fixture::new().await;
    pending_row(&f, "send").await;
    let leased = lease(&f).await;
    assert_eq!(leased.attempts, 1);
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(f.only_row().await, ("sent".into(), None));
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE code IS NULL AND recipient IS NULL AND lease_token IS NULL")
            .await,
        1
    );
    let sent = f.module.mail.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, "send@mail.example");
    assert_eq!(sent[0].1.subject, "ログインコード");
    assert!(sent[0].1.text.contains(CODE));
    assert!(sent[0]
        .1
        .text
        .contains("Emumet (emumet.example) 以外の画面には入力しないでください"));
    assert!(is_idle(&f).await);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_temporary_and_unknown_results_retry_with_backoff_and_stop_at_five_attempts() {
    let f = Fixture::new().await;
    pending_row(&f, "retry").await;
    let backoffs = [5.0, 15.0, 45.0, 135.0];
    for (index, expected) in backoffs.into_iter().enumerate() {
        f.module.mail.push(delivery(if index % 2 == 0 {
            AuthMailClass::Temporary
        } else {
            AuthMailClass::Unknown
        }));
        let leased = lease(&f).await;
        assert_eq!(leased.attempts as usize, index + 1);
        deliver_leased_auth_mail(&f.module, leased).await.unwrap();
        assert_eq!(f.only_row().await.0, "retry_wait");
        let wait: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM next_attempt_at - clock_timestamp())::float8 FROM auth_mail_outbox",
        )
        .fetch_one(f.pool())
        .await
        .unwrap();
        assert!(
            (expected - 1.0..=expected).contains(&wait),
            "attempt {} waits {wait}",
            index + 1
        );
        assert!(is_idle(&f).await, "not due yet");
        make_due(&f).await;
    }
    f.module.mail.push(delivery(AuthMailClass::Unknown));
    let leased = lease(&f).await;
    assert_eq!(leased.attempts, 5);
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("attempts".into()))
    );
    assert_eq!(f.module.mail.calls(), 5);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_fifth_attempt_can_still_succeed_after_four_temporary_failures() {
    let f = Fixture::new().await;
    pending_row(&f, "fifth").await;
    for _ in 0..4 {
        f.module.mail.push(delivery(AuthMailClass::Temporary));
        let leased = lease(&f).await;
        deliver_leased_auth_mail(&f.module, leased).await.unwrap();
        make_due(&f).await;
    }
    let leased = lease(&f).await;
    assert_eq!(leased.attempts, 5);
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(f.only_row().await, ("sent".into(), None));
    assert_eq!(
        f.count("SELECT attempts::bigint FROM auth_mail_outbox")
            .await,
        5
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permanent_failure_stops_immediately() {
    let f = Fixture::new().await;
    pending_row(&f, "permanent").await;
    f.module.mail.push(delivery(AuthMailClass::Permanent));
    let leased = lease(&f).await;
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("permanent".into()))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_start_deadline_is_checked_at_lease_and_after_the_lease() {
    // (i) lease の中で T_s ≥ exp − m なら試行せず abandoned(expired)。
    let f = Fixture::new().await;
    pending_row(&f, "expired-at-lease").await;
    f.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '9 seconds'",
    )
    .await;
    assert!(matches!(
        lease_next_auth_mail(&f.module).await.unwrap(),
        LeaseOutcome::Settled
    ));
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("expired".into()))
    );
    assert_eq!(f.module.mail.calls(), 0);

    // 期限まで余裕があれば start_before は exp − m − T_s までの単調時計の時刻になる。
    let g = Fixture::new().await;
    pending_row(&g, "window").await;
    g.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '40 seconds'",
    )
    .await;
    let before = std::time::Instant::now();
    let leased = lease(&g).await;
    let margin = leased.start_before.saturating_duration_since(before);
    assert!(
        (std::time::Duration::from_secs(28)..=std::time::Duration::from_secs(30)).contains(&margin),
        "{margin:?}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_not_attempted_expired_is_abandoned_without_touching_readiness() {
    let f = Fixture::new().await;
    pending_row(&f, "not-attempted").await;
    f.module
        .mail
        .push(delivery(AuthMailClass::NotAttempted(NotAttempted::Expired)));
    let leased = lease(&f).await;
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("expired".into()))
    );
    assert_eq!(
        f.count("SELECT count(*) FROM registration_protection_readiness")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_fencing_discards_the_result_of_a_lost_lease() {
    let f = Fixture::new().await;
    pending_row(&f, "fence").await;
    // A が lease を取り、送信中に止まる。lease が失効して B が取り直す。
    let pause = Arc::new(tokio::sync::Notify::new());
    *f.module.mail.pause.lock().unwrap() = Some(pause.clone());
    f.module.mail.push(AuthMailDelivery {
        class: AuthMailClass::Accepted,
        readiness: None,
        diagnostic: None,
    });
    let leased_a = lease(&f).await;
    let module = f.module.clone();
    let slow_a = tokio::spawn(async move { deliver_leased_auth_mail(&module, leased_a).await });
    while f.module.mail.calls() == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    *f.module.mail.pause.lock().unwrap() = None;
    f.exec(
        "UPDATE auth_mail_outbox SET lease_until = clock_timestamp() - interval '1 second', \
         next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .await;
    let leased_b = lease(&f).await;
    assert_eq!(leased_b.attempts, 2);
    // A が 2xx を受け取っても、A の書込みは 0 行で状態は変わらない。B は sent にする。
    pause.notify_one();
    slow_a.await.unwrap().unwrap();
    assert_eq!(f.only_row().await.0, "sending");
    deliver_leased_auth_mail(&f.module, leased_b).await.unwrap();
    assert_eq!(f.only_row().await, ("sent".into(), None));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_lost_lease_is_retaken_until_the_deadline_or_the_fifth_attempt() {
    let f = Fixture::new().await;
    pending_row(&f, "lost").await;
    // 4 回目の lease を取った直後に止まった sending (attempts = 4)。
    f.exec("UPDATE auth_mail_outbox SET attempts = 3").await;
    let stalled = lease(&f).await;
    assert_eq!(stalled.attempts, 4);
    drop(stalled);
    // 期限の前に復旧すると、attempts + 1 で取り直す。
    f.exec("UPDATE auth_mail_outbox SET next_attempt_at = clock_timestamp() - interval '1 second'")
        .await;
    let retaken = lease(&f).await;
    assert_eq!(retaken.attempts, 5);
    drop(retaken);
    // 5 回目の途中で止まった行は、これ以上試行しない。
    f.exec("UPDATE auth_mail_outbox SET next_attempt_at = clock_timestamp() - interval '1 second'")
        .await;
    assert!(matches!(
        lease_next_auth_mail(&f.module).await.unwrap(),
        LeaseOutcome::Settled
    ));
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("attempts".into()))
    );
    assert_eq!(f.module.mail.calls(), 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_lost_lease_after_the_start_deadline_is_not_retaken() {
    let f = Fixture::new().await;
    pending_row(&f, "lost-late").await;
    let stalled = lease(&f).await;
    drop(stalled);
    // exp − m を過ぎてから、掃除の前に別の worker が復旧させる。
    f.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '5 seconds', \
         next_attempt_at = clock_timestamp() - interval '1 second', \
         lease_until = clock_timestamp() - interval '1 second'",
    )
    .await;
    let attempts_before = f
        .count("SELECT attempts::bigint FROM auth_mail_outbox")
        .await;
    assert!(matches!(
        lease_next_auth_mail(&f.module).await.unwrap(),
        LeaseOutcome::Settled
    ));
    assert_eq!(
        f.only_row().await,
        ("abandoned".into(), Some("expired".into()))
    );
    assert_eq!(
        f.count("SELECT attempts::bigint FROM auth_mail_outbox")
            .await,
        attempts_before
    );
    assert_eq!(f.module.mail.calls(), 0);
    assert_eq!(
        f.count("SELECT count(*) FROM registration_protection_readiness")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_unusable_transport_takes_no_lease_and_recovers_in_another_process() {
    let f = Fixture::new().await;
    pending_row(&f, "unusable").await;
    f.module.mail.usable.store(false, Ordering::SeqCst);
    assert!(is_idle(&f).await);
    assert_eq!(f.only_row().await.0, "pending");
    assert_eq!(
        f.count("SELECT attempts::bigint FROM auth_mail_outbox")
            .await,
        0
    );
    // 別のプロセス (使える状態) が同じ DB を引き継ぐと送れる。
    f.module.mail.usable.store(true, Ordering::SeqCst);
    let leased = lease(&f).await;
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(f.only_row().await, ("sent".into(), None));
    // 期限を過ぎた行は、接続せずに abandoned(expired)。
    let g = Fixture::new().await;
    pending_row(&g, "unusable-late").await;
    g.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '3 seconds'",
    )
    .await;
    assert!(matches!(
        lease_next_auth_mail(&g.module).await.unwrap(),
        LeaseOutcome::Settled
    ));
    assert_eq!(g.module.mail.calls(), 0);
}

fn failure(result: ProviderResult, stage: CheckStage, reason: ReasonCode) -> AuthMailDelivery {
    AuthMailDelivery {
        class: AuthMailClass::Temporary,
        readiness: Some(result.observed(OffsetDateTime::now_utc())),
        diagnostic: Some(AuthMailFailureDiagnostic { reason, stage }),
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_records_only_pre_recipient_provider_failures_in_email_readiness() {
    let f = Fixture::new().await;
    let repository = f.module.registration_protection_repository();
    let readiness_rows = || async {
        let mut connection = f.module.database_connection().connection().await.unwrap();
        repository
            .find(&mut connection, Protection::Email)
            .await
            .unwrap()
    };

    // 宛先提示後の失敗 (attempt_rejected) と、本文の後の結果不明は記録しない。
    for (index, delivery) in [
        failure(
            ProviderResult::attempt_rejected(
                ReasonCode::RecipientRejected,
                TransportClass::SmtpPermanent,
            ),
            CheckStage::Rcpt,
            ReasonCode::RecipientRejected,
        ),
        AuthMailDelivery {
            class: AuthMailClass::Unknown,
            readiness: None,
            diagnostic: None,
        },
    ]
    .into_iter()
    .enumerate()
    {
        pending_row(&f, &format!("ready-{index}")).await;
        f.module.mail.push(delivery);
        let leased = lease(&f).await;
        deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    }
    assert!(readiness_rows().await.is_none());

    // 宛先提示前の失敗 (MAIL FROM への一時障害) は、観測時刻つきで記録される。
    pending_row(&f, "ready-conn").await;
    let started = OffsetDateTime::now_utc();
    f.module.mail.push(failure(
        ProviderResult::temporarily_unavailable(
            ReasonCode::SmtpTransientFailure,
            TransportClass::SmtpTransient,
        )
        .at_stage(CheckStage::MailFrom),
        CheckStage::MailFrom,
        ReasonCode::SmtpTransientFailure,
    ));
    let leased = lease(&f).await;
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    let record = readiness_rows().await.expect("a failure is recorded");
    let failure = record.connection_failure.expect("connection failure");
    assert!(failure.at >= started - Duration::milliseconds(1));
    assert!(failure.at <= OffsetDateTime::now_utc() + Duration::milliseconds(1));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_fenced_out_failure_does_not_touch_readiness() {
    let f = Fixture::new().await;
    pending_row(&f, "fenced-readiness").await;
    let leased = lease(&f).await;
    // 別の worker が lease を取り直したので、この結果は書けない。
    f.exec("UPDATE auth_mail_outbox SET lease_token = 'someone-else'")
        .await;
    f.module.mail.push(failure(
        ProviderResult::configuration_invalid(
            ReasonCode::SmtpAuthFailed,
            TransportClass::SmtpAuthRejected,
        )
        .at_stage(CheckStage::Auth),
        CheckStage::Auth,
        ReasonCode::SmtpAuthFailed,
    ));
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    assert_eq!(f.only_row().await.0, "sending");
    assert_eq!(
        f.count("SELECT count(*) FROM registration_protection_readiness")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_logs_one_diagnostic_line_per_failed_attempt_without_secrets() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");
    let f = Fixture::new().await;
    let to = pending_row(&f, "diagnostic").await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM auth_mail_outbox")
        .fetch_one(f.pool())
        .await
        .unwrap();
    f.module.mail.push(failure(
        ProviderResult::configuration_invalid(
            ReasonCode::SmtpTlsFailure,
            TransportClass::TlsFailed,
        )
        .at_stage(CheckStage::StartTls),
        CheckStage::StartTls,
        ReasonCode::SmtpTlsFailure,
    ));
    let leased = lease(&f).await;
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    let logs = capture.text();
    let lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("auth mail delivery attempt failed"))
        .collect();
    assert_eq!(lines.len(), 1, "{logs}");
    assert!(
        lines[0].contains(&format!("outbox_id={id}")),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains("SmtpTlsFailure"), "{}", lines[0]);
    assert!(lines[0].contains("StartTls"), "{}", lines[0]);
    for secret in [to.as_str(), CODE, "mail.example"] {
        assert!(!logs.contains(secret), "log leaks {secret}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_paths_never_log_addresses_codes_or_permit_ids() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");
    let f = Fixture::new().await;
    let to = email("no-logs");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("verification_code_valid", &to, Some(&permit), None))
        .await;
    f.arrive(courier("login_code_valid", &to, None, None)).await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    let leased = lease(&f).await;
    f.module.mail.push(delivery(AuthMailClass::Temporary));
    deliver_leased_auth_mail(&f.module, leased).await.unwrap();
    let hash = recipient_hash(&to);
    let logs = capture.text();
    for secret in [
        to.as_str(),
        "no-logs",
        CODE,
        permit.as_str(),
        hash.as_str(),
        HOST,
    ] {
        assert!(!logs.contains(secret), "log leaks {secret}: {logs}");
    }
}

// ---- 掃除 (E4-5) -----------------------------------------------------------------------------

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_cleanup_clears_a_backlog_of_2500_in_one_pass() {
    let f = Fixture::new().await;
    // 24 時間を過ぎた permit・outbox、期限切れの captured、期限切れの pending。
    f.exec(
        "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) \
         SELECT md5(g::text), 'h' || g, 'login', clock_timestamp() - interval '25 hours' \
         FROM generate_series(1, 2500) g",
    )
    .await;
    f.exec(
        "INSERT INTO auth_mail_outbox (status, reason, recipient_hash, received_at) \
         SELECT 'suppressed', 'unknown_template', 'o' || g, clock_timestamp() - interval '25 hours' \
         FROM generate_series(1, 2500) g",
    )
    .await;
    f.exec(
        "INSERT INTO auth_mail_outbox (status, code, recipient_hash, code_expires_at, received_at) \
         SELECT 'captured', '123456', 'c' || g, clock_timestamp() - interval '1 second', clock_timestamp() \
         FROM generate_series(1, 2500) g",
    )
    .await;
    f.exec(
        "INSERT INTO auth_mail_outbox (status, purpose, recipient, code, recipient_hash, code_expires_at, next_attempt_at, received_at) \
         SELECT 'pending', 'login', 'x' || g || '@mail.example', '123456', 'p' || g, \
                clock_timestamp() + interval '5 seconds', clock_timestamp() + interval '1 hour', clock_timestamp() \
         FROM generate_series(1, 2500) g",
    )
    .await;
    let processed = run_auth_mail_cleanup(&f.module, || false).await.unwrap();
    assert!(processed >= 2500 * 4, "{processed}");
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 0);
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'suppressed'")
            .await,
        0
    );
    assert_eq!(
        f.count(
            "SELECT count(*) FROM auth_mail_outbox WHERE status = 'captured' AND code IS NOT NULL"
        )
        .await,
        0
    );
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'abandoned' AND reason = 'expired'")
            .await,
        2500
    );
    // NULL にした captured は、次の周期の対象にならない。
    assert_eq!(run_auth_mail_cleanup(&f.module, || false).await.unwrap(), 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_cleanup_keeps_rows_inside_the_retention_window() {
    let f = Fixture::new().await;
    f.exec(
        "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) VALUES \
         (repeat('1', 32), 'h1', 'login', clock_timestamp() - interval '23 hours 59 minutes 58 seconds'), \
         (repeat('2', 32), 'h2', 'login', clock_timestamp() - interval '24 hours 2 seconds')",
    )
    .await;
    f.exec(
        "INSERT INTO auth_mail_outbox (status, reason, recipient_hash, received_at) VALUES \
         ('suppressed', 'expired', 'o1', clock_timestamp() - interval '23 hours 59 minutes 58 seconds'), \
         ('suppressed', 'expired', 'o2', clock_timestamp() - interval '24 hours 2 seconds')",
    )
    .await;
    run_auth_mail_cleanup(&f.module, || false).await.unwrap();
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_permits").await, 1);
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
    // permit だけ消えても outbox の重複排除は残り、再到達は unknown で送らない。
    let to = email("retention");
    let permit = f.allowed(AuthMailPurpose::Login, &to).await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    f.exec("DELETE FROM auth_mail_permits").await;
    f.arrive(courier("login_code_valid", &to, Some(&permit), None))
        .await;
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'pending'")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_cleanup_settles_overdue_sending_rows_and_leaves_live_ones() {
    let f = Fixture::new().await;
    pending_row(&f, "overdue").await;
    let leased = lease(&f).await;
    drop(leased);
    // 期限切れ (exp − m を過ぎた) の失った lease は abandoned(expired)、attempts が 5 のものは attempts。
    f.exec(
        "UPDATE auth_mail_outbox SET code_expires_at = clock_timestamp() + interval '5 seconds', \
         next_attempt_at = clock_timestamp() - interval '1 second'",
    )
    .await;
    pending_row(&f, "exhausted").await;
    f.exec("UPDATE auth_mail_outbox SET status = 'sending', attempts = 5, lease_token = 't', lease_until = clock_timestamp() - interval '1 second', next_attempt_at = clock_timestamp() - interval '1 second' WHERE id = (SELECT max(id) FROM auth_mail_outbox)")
        .await;
    pending_row(&f, "live").await;
    run_auth_mail_cleanup(&f.module, || false).await.unwrap();
    let rows = f.status_of("").await;
    assert_eq!(
        rows,
        [
            ("abandoned".to_string(), Some("expired".to_string())),
            ("abandoned".to_string(), Some("attempts".to_string())),
            ("pending".to_string(), None),
        ]
    );
}

// ---- 登録済みの案内 (E5) ----------------------------------------------------------------------

async fn notify(f: &Fixture, permit_id: &str, to: &NormalizedEmail) -> NoticeOutcome {
    f.module
        .notify_registered(permit_id, to, REMAINING)
        .await
        .unwrap()
}

#[test]
fn auth_mail_registration_exists_template_matches_the_snapshot() {
    let mail = template::render_registration_exists("emumet.example");
    assert_eq!(mail.subject, "このアドレスは登録済みです");
    assert_eq!(mail.text, include_str!("snapshots/registration-exists.txt"));
    assert_eq!(
        mail.html,
        include_str!("snapshots/registration-exists.html")
    );
    for host in ["localhost", "localhost:3000"] {
        let local = template::render_registration_exists(host);
        assert!(local.text.contains(&format!("http://{host}/login")));
        assert!(local
            .html
            .contains(&format!("href=\"http://{host}/login\"")));
    }
    let other = template::render_registration_exists("localhost.example");
    assert!(other.text.contains("https://localhost.example/login"));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_registration_notice_uses_the_permit_and_is_sent_without_a_code() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");
    let f = Fixture::new().await;
    f.open_registration_gate().await;
    let to = email("taken");
    let permit = f.allowed(AuthMailPurpose::Registration, &to).await;

    assert_eq!(notify(&f, &permit, &to).await, NoticeOutcome::Notified);

    assert_eq!(f.only_row().await, ("pending".into(), None));
    assert_eq!(
        f.count(
            "SELECT count(*) FROM auth_mail_outbox o JOIN auth_mail_permits p USING (permit_id) \
             WHERE o.kind = 'registration_exists' AND o.code IS NULL AND o.purpose = 'registration' \
             AND o.code_expires_at = p.created_at + interval '600 seconds' \
             AND p.consumed_at IS NOT NULL",
        )
        .await,
        1
    );
    deliver_leased_auth_mail(&f.module, lease(&f).await)
        .await
        .unwrap();

    assert_eq!(f.only_row().await, ("sent".into(), None));
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_outbox WHERE recipient IS NULL")
            .await,
        1
    );
    let sent = f.module.mail.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, to.as_str());
    assert_eq!(sent[0].1, template::render_registration_exists(HOST));
    let logs = capture.text();
    for secret in [to.as_str(), permit.as_str(), recipient_hash(&to).as_str()] {
        assert!(!logs.contains(secret), "log leaks {secret}: {logs}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_registration_notice_writes_nothing_for_an_unregistered_address() {
    let f = Fixture::new().await;
    f.open_registration_gate().await;
    let to = email("new");
    let permit = f.allowed(AuthMailPurpose::Registration, &to).await;
    *f.module.lookup.0.lock().unwrap() = Some(false);

    assert_eq!(notify(&f, &permit, &to).await, NoticeOutcome::NotRegistered);
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 0);
    f.arrive(courier("registration_code_valid", &to, Some(&permit), None))
        .await;
    assert_eq!(f.only_row().await, ("pending".into(), None));

    *f.module.lookup.0.lock().unwrap() = None;
    assert!(f
        .module
        .notify_registered(&permit, &to, REMAINING)
        .await
        .is_err());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_registration_notice_refuses_a_permit_it_cannot_use() {
    let f = Fixture::new().await;
    f.open_registration_gate().await;
    let to = email("refused");
    let permit = f.allowed(AuthMailPurpose::Registration, &to).await;
    let login = f.allowed(AuthMailPurpose::Login, &email("login")).await;

    for (permit_id, recipient) in [
        ("not-a-permit", &to),
        ("0123456789abcdef0123456789abcdef", &to),
        (permit.as_str(), &email("someone-else")),
        (login.as_str(), &email("login")),
    ] {
        assert_eq!(
            notify(&f, permit_id, recipient).await,
            NoticeOutcome::PermitRejected,
            "{permit_id}"
        );
    }
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 0);
    assert_eq!(
        f.count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        0
    );

    f.age_permits(601).await;
    assert_eq!(
        notify(&f, &permit, &to).await,
        NoticeOutcome::PermitRejected
    );
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 0);
    f.age_permits(-3).await;
    assert_eq!(notify(&f, &permit, &to).await, NoticeOutcome::Notified);
    assert_eq!(
        notify(&f, &permit, &to).await,
        NoticeOutcome::PermitRejected,
        "a used permit"
    );
    assert_eq!(f.count("SELECT count(*) FROM auth_mail_outbox").await, 1);
}
