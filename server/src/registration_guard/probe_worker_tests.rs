//! probe worker の停止 (shutdown) と再起動で、強制 probe (negative canary) とゲートの通知が
//! 消失・重複・捏造されず、fail-open もしないことの実 DB テスト。Kratos は axum の模擬サーバー。
//!
//! worker は停止要求で実行中のサイクルの future を drop する (= 途中中断)。ここでは、中断が
//! canary 準備前・送信中・クリーンアップ中のどこで起きても、再起動後のサイクルが収束し、中断だけで
//! 通知イベントが増えないことを固定する。

use super::{probe, worker};
use crate::handler::AppModule;
use crate::route::registration_gate::test_support::{
    observation, GateTestApp, GATE_ROUTE_TEST_LOCK, HEALTHY,
};
use application::service::auth_mail::{AuthMailUseCase, CourierMessage};
use application::service::registration_enforcement_probe::RegistrationEnforcementMonitorUseCase;
use application::service::registration_gate::{
    ChangeRegistrationGateUseCase, RecordRegistrationObservationUseCase,
};
use axum::extract::{Path, RawQuery, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use driver::database::PostgresDatabase;
use driver::registration_enforcement_probe::{HttpKratosEnforcementProbe, ProbeTargetSettings};
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    DependOnRegistrationEnforcementProbeClient, DependOnRegistrationEnforcementProbeRepository,
    EnforcementCanary, EnforcementProbeEvidence, EnforcementProbeId,
    RegistrationEnforcementProbeClient, RegistrationEnforcementProbeRepository,
};
use kernel::prelude::entity::{NormalizedEmail, RegistrationDecision};
use sqlx::PgConnection;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use wiremock::MockServer;

const INTERVAL: time::Duration = time::Duration::seconds(60);
const CODE: &str = "123456";
/// password の登録で検査していた時代の世代。現行の世代と一致しない値であればよい。
const PASSWORD_ERA_GENERATION: &str = "kratos-password-pre-persist-negative-v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stall {
    Initialize,
    /// コードを要求された後、コードを届けない (worker はコードを待ち続ける)。
    CodeWait,
    /// コードを取得した後、提出に応答しない。
    Submit,
    Cleanup,
}

#[derive(Clone, Copy, Default)]
struct Behavior {
    stall: Option<Stall>,
    /// この mode の flow は、コードの提出を拒否しない。
    accept_code: Option<&'static str>,
    /// この mode の flow のコードは、試験が届けるまで届けない。
    hold_code: Option<&'static str>,
    initialize_delay: Duration,
    /// コードの要求に応答するまで。
    request_delay: Duration,
    /// 応答の後、コードが届くまで。
    delivery_delay: Duration,
    /// コードの提出に応答するまで。
    submit_delay: Duration,
}

/// 模擬 Kratos。`stall` の地点に来たリクエストは応答せずに固まる (その間に worker を止める)。
struct Kratos {
    module: OnceLock<AppModule>,
    behavior: Mutex<Behavior>,
    /// stall の地点に到達した経路の数。
    entered: Semaphore,
    /// flow id → mode。
    flows: Mutex<HashMap<String, String>>,
    requested_probe_ids: Mutex<Vec<String>>,
    held_emails: Mutex<Vec<String>>,
    cleaned_emails: Mutex<Vec<String>>,
}

impl Kratos {
    fn behavior(&self) -> Behavior {
        *self.behavior.lock().unwrap()
    }

    async fn maybe_stall(&self, at: Stall) {
        if self.behavior().stall == Some(at) {
            self.entered.add_permits(1);
            std::future::pending::<()>().await;
        }
    }

    /// 本物の courier と同じ: E4 の受け口にコードを届ける (予約アドレスは captured になる)。
    async fn deliver_code(&self, email: &str) {
        self.module
            .get()
            .expect("module is set before serving")
            .receive_auth_mail_courier_message(
                CourierMessage {
                    template_type: "registration_code_valid".to_string(),
                    recipient: NormalizedEmail::parse(email).expect("canary address"),
                    code: CODE.to_string(),
                    request_url: None,
                    permit_id: None,
                },
                Duration::from_secs(5),
            )
            .await
            .expect("the code is captured");
    }
}

async fn initialize(State(kratos): State<Arc<Kratos>>, Path(mode): Path<String>) -> Response {
    tokio::time::sleep(kratos.behavior().initialize_delay).await;
    kratos.maybe_stall(Stall::Initialize).await;
    let id = uuid::Uuid::new_v4().to_string();
    kratos
        .flows
        .lock()
        .unwrap()
        .insert(id.clone(), mode.clone());
    let body = serde_json::json!({
        "id": id,
        "type": mode,
        "ui": {"nodes": [
            {"group": "default", "attributes": {"name": "csrf_token", "value": "csrf-value"}}
        ]},
    });
    let mut response = Json(body).into_response();
    if mode == "browser" {
        response.headers_mut().append(
            header::SET_COOKIE,
            "csrf_token_probe=cookie-value; Path=/".parse().unwrap(),
        );
    }
    response
}

async fn submit(
    State(kratos): State<Arc<Kratos>>,
    RawQuery(query): RawQuery,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let flow = query
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("flow=").map(str::to_string))
        .unwrap_or_default();
    let mode = kratos.flows.lock().unwrap().get(&flow).cloned();
    let probe_id = body["transient_payload"]["registration_probe_id"]
        .as_str()
        .map(str::to_string);
    let email = body["traits"]["email"].as_str().unwrap_or_default();
    assert_eq!(body["method"], "code");
    assert!(body.get("password").is_none());
    let behavior = kratos.behavior();

    let Some(code) = body["code"].as_str() else {
        tokio::time::sleep(behavior.request_delay).await;
        if let Some(id) = &probe_id {
            kratos.requested_probe_ids.lock().unwrap().push(id.clone());
        }
        if behavior.stall == Some(Stall::CodeWait) {
            kratos.entered.add_permits(1);
        } else if behavior.hold_code.is_some() && behavior.hold_code == mode.as_deref() {
            kratos.held_emails.lock().unwrap().push(email.to_string());
        } else if behavior.delivery_delay.is_zero() {
            kratos.deliver_code(email).await;
        } else {
            let (kratos, email) = (kratos.clone(), email.to_string());
            tokio::spawn(async move {
                tokio::time::sleep(behavior.delivery_delay).await;
                kratos.deliver_code(&email).await;
            });
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"state": "sent_email"})),
        )
            .into_response();
    };

    tokio::time::sleep(behavior.submit_delay).await;
    kratos.maybe_stall(Stall::Submit).await;
    if code != CODE {
        return Json(serde_json::json!({})).into_response();
    }
    // 本物の hook と同じ: 予約済みの canary を受信済みとして記録し、登録は拒否する。
    let _ = kratos
        .module
        .get()
        .expect("module is set before serving")
        .receive_registration_enforcement_canary(probe_id.as_deref(), &flow, email)
        .await;
    if behavior.accept_code.is_some() && behavior.accept_code == mode.as_deref() {
        return Json(serde_json::json!({})).into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"ui": {"messages": [{"id": 4_000_001}]}})),
    )
        .into_response()
}

async fn identities(State(kratos): State<Arc<Kratos>>, RawQuery(query): RawQuery) -> Response {
    kratos.maybe_stall(Stall::Cleanup).await;
    let email = query
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| {
            pair.strip_prefix("credentials_identifier=")
                .map(str::to_string)
        })
        .unwrap_or_default()
        .replace("%40", "@");
    kratos.cleaned_emails.lock().unwrap().push(email);
    Json(serde_json::json!([])).into_response()
}

struct Fixture {
    module: Arc<AppModule>,
    kratos: Arc<Kratos>,
    /// (target, mode) の経路の数。
    paths: u32,
    _keto: MockServer,
    app: GateTestApp,
}

impl Fixture {
    async fn new() -> Self {
        Self::with(1, None).await
    }

    /// `database` を渡すと、worker 側の module だけをその pool に向ける。
    async fn with(targets: u32, database: Option<PostgresDatabase>) -> Self {
        let keto = MockServer::start().await;
        let app = GateTestApp::new(&keto).await;
        let kratos = Arc::new(Kratos {
            module: OnceLock::new(),
            behavior: Mutex::new(Behavior::default()),
            entered: Semaphore::new(0),
            flows: Mutex::new(HashMap::new()),
            requested_probe_ids: Mutex::new(Vec::new()),
            held_emails: Mutex::new(Vec::new()),
            cleaned_emails: Mutex::new(Vec::new()),
        });
        kratos.module.set(app.module.clone()).ok();
        let mut settings = Vec::new();
        for _ in 0..targets {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}/", listener.local_addr().unwrap());
            let router = Router::new()
                .route("/self-service/registration/{mode}", get(initialize))
                .route("/self-service/registration", post(submit))
                .route("/admin/identities", get(identities))
                .with_state(kratos.clone());
            tokio::spawn(async move {
                let _ = axum::serve(listener, router).await;
            });
            settings.push(ProbeTargetSettings {
                public_url: base.clone(),
                admin_url: base,
            });
        }
        let mut module = app
            .module
            .clone()
            .with_enforcement_probe(HttpKratosEnforcementProbe::new(settings));
        if let Some(database) = database {
            module = module.with_database(database);
        }
        Self {
            module: Arc::new(module),
            kratos,
            paths: targets * 2,
            _keto: keto,
            app,
        }
    }

    fn set_behavior(&self, behavior: Behavior) {
        *self.kratos.behavior.lock().unwrap() = behavior;
    }

    fn set_stall(&self, stall: Option<Stall>) {
        self.set_behavior(Behavior {
            stall,
            ..Behavior::default()
        });
    }

    async fn latched(&self) -> bool {
        self.module
            .refresh_registration_enforcement()
            .await
            .unwrap()
            .state
            .enforcement_lost_latch
    }

    async fn sql_scalar<T>(&self, sql: &str) -> T
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        let mut db = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut db;
        sqlx::query_scalar(sql).fetch_one(con).await.unwrap()
    }

    async fn event_count(&self) -> i64 {
        self.sql_scalar("SELECT count(*) FROM registration_gate_events")
            .await
    }

    async fn make_due(&self) {
        let mut db = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut db;
        sqlx::query(
            "UPDATE registration_enforcement_probe_schedule \
             SET next_probe_at = now() - interval '1 second'",
        )
        .execute(con)
        .await
        .unwrap();
    }

    /// 時計を進める代わりに、保存されている予約の時刻と証拠の時刻を同じだけ過去へ戻す。
    async fn advance(&self, by: time::Duration) {
        let mut db = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut db;
        for sql in [
            "UPDATE registration_enforcement_probe_schedule \
             SET next_probe_at = next_probe_at - make_interval(secs => $1)",
            "UPDATE registration_enforcement_probe_state \
             SET checked_at = checked_at - make_interval(secs => $1), \
                 valid_until = valid_until - make_interval(secs => $1)",
        ] {
            sqlx::query(sql)
                .bind(by.as_seconds_f64())
                .execute(&mut *con)
                .await
                .unwrap();
        }
    }

    /// (probe_id, settled, received) を古い順に。
    async fn canaries(&self) -> Vec<(String, bool, bool)> {
        let mut db = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let con: &mut PgConnection = &mut db;
        sqlx::query_as(
            "SELECT probe_id, settled, received_at IS NOT NULL \
             FROM registration_enforcement_canaries ORDER BY created_at, probe_id",
        )
        .fetch_all(con)
        .await
        .unwrap()
    }

    async fn evidence(&self) -> kernel::interfaces::repository::EnforcementProbeEvidence {
        let mut db = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        self.module
            .registration_enforcement_probe_repository()
            .evidence(&mut db)
            .await
            .unwrap()
            .expect("evidence exists")
    }

    async fn enforcement_verified(&self) -> bool {
        self.module
            .refresh_registration_enforcement()
            .await
            .unwrap()
            .state
            .observation
            .enforcement_verified
    }

    /// 1 サイクル。別 worker のロールバックが完了するまでの短い間は予約が取れないので、有界に再試行する。
    async fn cycle_until_it_runs(&self) {
        for _ in 0..60 {
            if self
                .module
                .run_registration_enforcement_probe(INTERVAL)
                .await
                .unwrap()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the probe cycle could not be reserved after the interruption");
    }

    /// 健全な初回サイクルで verified な基準状態を作り、その時点の通知イベント数を返す。
    async fn baseline(&self) -> (i64, usize) {
        self.cycle_until_it_runs().await;
        assert!(self.evidence().await.verified);
        assert!(self.enforcement_verified().await);
        (self.event_count().await, self.canaries().await.len())
    }

    /// すべての経路が stall の地点に到達するまで待つ。
    async fn wait_entered(&self) {
        tokio::time::timeout(
            Duration::from_secs(10),
            self.kratos.entered.acquire_many(self.paths),
        )
        .await
        .expect("the cycle reached the stall point")
        .unwrap()
        .forget();
    }

    fn spawn_cycle(
        &self,
    ) -> tokio::task::JoinHandle<error_stack::Result<bool, kernel::KernelError>> {
        let module = self.module.clone();
        tokio::spawn(async move { module.run_registration_enforcement_probe(INTERVAL).await })
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn probe_cycle_interrupted_at_any_stage_leaves_no_fabricated_notification_and_converges_after_restart(
) {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    for stall in [
        Stall::Initialize,
        Stall::CodeWait,
        Stall::Submit,
        Stall::Cleanup,
    ] {
        let fx = Fixture::new().await;
        let (events_before, canaries_before) = fx.baseline().await;
        let evidence_before = fx.evidence().await;
        fx.make_due().await;
        fx.set_stall(Some(stall));

        let cycle = fx.spawn_cycle();
        fx.wait_entered().await;
        // worker の停止と同じ: 実行中のサイクルの future が drop される。
        cycle.abort();
        assert!(cycle.await.unwrap_err().is_cancelled());
        fx.set_stall(None);

        // 中断しただけでは通知を作らず、証拠も書き換えない (= 検証済みを偽装しない)。
        assert_eq!(fx.event_count().await, events_before, "{stall:?}");
        let evidence = fx.evidence().await;
        assert_eq!(evidence.checked_at, evidence_before.checked_at, "{stall:?}");
        assert!(evidence.verified);

        // 準備済みの canary は失われない (準備前の中断では増えない)。
        let canaries = fx.canaries().await;
        let aborted: Vec<_> = canaries[canaries_before..].to_vec();
        match stall {
            Stall::Initialize => assert!(aborted.is_empty(), "{aborted:?}"),
            Stall::CodeWait | Stall::Submit | Stall::Cleanup => {
                assert_eq!(aborted.len(), fx.paths as usize, "{aborted:?}")
            }
        }
        for (_, settled, _) in &aborted {
            assert!(
                !settled,
                "an interrupted canary is never settled as confirmed"
            );
        }

        // 再起動後のサイクルは (予約が rollback されているので) すぐ走り、収束する。
        fx.cycle_until_it_runs().await;
        let evidence = fx.evidence().await;
        assert!(evidence.verified, "{stall:?}");
        assert!(
            evidence.checked_at > evidence_before.checked_at,
            "{stall:?}"
        );
        assert!(fx.enforcement_verified().await, "{stall:?}");
        assert_eq!(
            fx.event_count().await,
            events_before,
            "no duplicate or fabricated notification: {stall:?}"
        );

        // 中断された canary は、再起動後に Kratos 側の取り残し (作られた identity) が無いか確認される。
        for (probe_id, _, _) in &aborted {
            let email = EnforcementProbeId::parse(probe_id).unwrap().email();
            assert!(
                fx.kratos.cleaned_emails.lock().unwrap().contains(&email),
                "the interrupted canary was verified clean after restart: {stall:?}"
            );
        }
        // どの canary も 1 回しか送られない (重複した probe を作らない)。
        let mut ids = fx.kratos.requested_probe_ids.lock().unwrap().clone();
        let submitted = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), submitted, "{stall:?}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn probe_worker_loop_returns_on_shutdown_mid_cycle_and_a_restarted_loop_converges() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    let (events_before, canaries_before) = fx.baseline().await;
    let evidence_before = fx.evidence().await;
    fx.make_due().await;
    fx.set_stall(Some(Stall::Submit));

    let (tx, rx) = watch::channel(false);
    let worker = tokio::spawn(probe::run(fx.module.clone(), rx));
    fx.wait_entered().await;
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the probe loop returns promptly on shutdown")
        .unwrap();
    // 停止後は次の tick を実行しない。
    let submitted = fx.kratos.requested_probe_ids.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fx.kratos.requested_probe_ids.lock().unwrap().len(),
        submitted
    );
    assert_eq!(fx.event_count().await, events_before);
    assert_eq!(
        fx.canaries().await.len(),
        canaries_before + fx.paths as usize
    );
    assert_eq!(fx.evidence().await.checked_at, evidence_before.checked_at);

    // 再起動したループが収束する。
    fx.set_stall(None);
    fx.make_due().await;
    let (tx, rx) = watch::channel(false);
    let worker = tokio::spawn(probe::run(fx.module.clone(), rx));
    let mut converged = false;
    for _ in 0..200 {
        if fx.evidence().await.checked_at > evidence_before.checked_at {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(converged, "the restarted loop ran a cycle");
    assert!(fx.evidence().await.verified);
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the restarted loop stops")
        .unwrap();
    assert_eq!(fx.event_count().await, events_before);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn probe_path_failure_stops_the_gate_before_the_other_path_finishes_and_stays_failed() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    fx.baseline().await;
    fx.make_due().await;
    fx.set_behavior(Behavior {
        accept_code: Some("api"),
        hold_code: Some("browser"),
        ..Behavior::default()
    });

    let cycle = fx.spawn_cycle();
    tokio::time::timeout(Duration::from_secs(5), async {
        while fx.evidence().await.verified || fx.kratos.held_emails.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the failed path persists the stop while the other one waits");
    assert!(!cycle.is_finished(), "the other path is still waiting");
    assert!(fx.latched().await);

    let held = fx.kratos.held_emails.lock().unwrap().clone();
    fx.kratos.deliver_code(&held[0]).await;
    assert!(cycle.await.unwrap().unwrap());
    assert!(
        !fx.evidence().await.verified,
        "a later success never overwrites the failure"
    );
    assert!(!fx.enforcement_verified().await);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn probe_waiting_paths_hold_no_database_connection() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    // サイクルの排他の transaction が 1 本を持ち続けるので、残りの 2 本を 8 経路と refresh が使う。
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(3)
        .connect(&std::env::var("DATABASE_URL").unwrap())
        .await
        .unwrap();
    let fx = Fixture::with(4, Some(PostgresDatabase::from_pool(pool))).await;
    assert_eq!(fx.paths, 8);
    fx.set_stall(Some(Stall::CodeWait));
    fx.make_due().await;

    let cycle = fx.spawn_cycle();
    fx.wait_entered().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    tokio::time::timeout(
        Duration::from_secs(2),
        fx.module.refresh_registration_enforcement(),
    )
    .await
    .expect("refresh is not starved by the waiting paths")
    .unwrap();
    assert!(!cycle.is_finished());
    cycle.abort();
    let _ = cycle.await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn probe_cycle_longer_than_the_limit_is_abandoned_and_invalidates() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    fx.baseline().await;
    fx.make_due().await;
    // 各段は HTTP の上限 (5 秒) とコード待ちの上限 (10 秒) の内で成功するが、合計は周期の上限
    // (20 秒) を超える: 4.5 + 4.5 + 8 + 4.5 = 21.5 秒。
    fx.set_behavior(Behavior {
        initialize_delay: Duration::from_millis(4_500),
        request_delay: Duration::from_millis(4_500),
        delivery_delay: Duration::from_secs(8),
        submit_delay: Duration::from_millis(4_500),
        ..Behavior::default()
    });

    let (tx, rx) = watch::channel(false);
    let started = std::time::Instant::now();
    let worker = tokio::spawn(probe::run(fx.module.clone(), rx));
    tokio::time::timeout(Duration::from_secs(30), async {
        while fx.evidence().await.verified {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the overlong cycle invalidates the evidence");
    assert!(
        started.elapsed() >= Duration::from_millis(19_500),
        "{:?}",
        started.elapsed()
    );
    assert!(fx.latched().await);
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the probe loop stops")
        .unwrap();
}

/// 保証: 少し早い tick でも証拠が更新されて開いたゲートは latch せず、probe が止まって証拠の
/// 期限が切れたら latch する。
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_early_tick_keeps_the_gate_open_and_only_a_stopped_probe_latches_it() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    // REGISTRATION_ENFORCEMENT_PROBE_PERIOD_SECS の既定値。
    let period = time::Duration::seconds(30);
    let cycle = || fx.module.run_registration_enforcement_probe(period);
    assert!(cycle().await.unwrap());
    fx.module
        .record_registration_observation(observation(HEALTHY, HEALTHY))
        .await
        .unwrap();
    let revision = fx
        .module
        .refresh_registration_enforcement()
        .await
        .unwrap()
        .state
        .revision;
    fx.module
        .open_registration_gate(&fx.app.admin_a.auth_account_id, revision)
        .await
        .unwrap();

    // 次の tick が予約の時刻より少し早く来る。
    fx.advance(period - time::Duration::seconds(2)).await;
    assert!(cycle().await.unwrap(), "the early tick was skipped");
    // 最初の証拠の期限 (周期の 2 倍) を過ぎても、更新した証拠は期限内。
    fx.advance(period + time::Duration::seconds(2)).await;
    let open = fx.module.refresh_registration_enforcement().await.unwrap();
    assert!(!open.state.enforcement_lost_latch);
    assert!(matches!(open.decision, RegistrationDecision::Accept { .. }));

    // probe が止まり、証拠の期限が切れる。
    fx.advance(period * 2).await;
    let stopped = fx.module.refresh_registration_enforcement().await.unwrap();
    assert!(stopped.state.enforcement_lost_latch);
    assert_eq!(stopped.decision, RegistrationDecision::Stopped);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn password_era_evidence_is_rejected_and_the_stop_needs_a_manual_reopen() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    fx.baseline().await;
    fx.module
        .record_registration_observation(observation(HEALTHY, HEALTHY))
        .await
        .unwrap();
    let admin = &fx.app.admin_a.auth_account_id;
    let revision = fx
        .module
        .refresh_registration_enforcement()
        .await
        .unwrap()
        .state
        .revision;
    let opened = fx
        .module
        .open_registration_gate(admin, revision)
        .await
        .unwrap();
    assert!(matches!(
        opened.decision,
        RegistrationDecision::Accept { .. }
    ));

    // password の時代の worker が残した証拠 (期限内) と、同じ target の未処理の canary。
    let target_key = fx
        .module
        .registration_enforcement_probe_client()
        .target_keys()
        .remove(0);
    let old_canary = EnforcementCanary {
        id: EnforcementProbeId::parse(&uuid::Uuid::new_v4().simple().to_string()).unwrap(),
        target_key,
        flow_id: uuid::Uuid::new_v4().to_string(),
        created_at: time::OffsetDateTime::now_utc(),
    };
    let lost_events = "SELECT count(*) FROM registration_gate_events \
                       WHERE kind = 'enforcement_lost_stopped'";
    let lost_before: i64 = fx.sql_scalar(lost_events).await;
    let write_old_evidence = || async {
        let mut db = fx.module.database_connection().connection().await.unwrap();
        let checked_at = time::OffsetDateTime::now_utc();
        fx.module
            .registration_enforcement_probe_repository()
            .save_evidence(
                &mut db,
                &EnforcementProbeEvidence {
                    generation: PASSWORD_ERA_GENERATION.to_string(),
                    verified: true,
                    checked_at,
                    valid_until: checked_at + time::Duration::hours(1),
                },
            )
            .await
            .unwrap();
    };
    write_old_evidence().await;
    {
        let mut db = fx.module.database_connection().connection().await.unwrap();
        fx.module
            .registration_enforcement_probe_repository()
            .prepare(&mut db, &old_canary)
            .await
            .unwrap();
    }

    // 起動時の refresh。
    let stopped = fx.module.refresh_registration_enforcement().await.unwrap();
    assert_eq!(stopped.decision, RegistrationDecision::Stopped);
    assert!(stopped.state.enforcement_lost_latch);
    assert_eq!(fx.sql_scalar::<i64>(lost_events).await, lost_before + 1);

    // 最初の周期が旧い canary を片づける。成功しても手動の再開まで Stopped。
    fx.make_due().await;
    fx.cycle_until_it_runs().await;
    assert!(fx
        .kratos
        .cleaned_emails
        .lock()
        .unwrap()
        .contains(&old_canary.id.email()));
    let after = fx.module.refresh_registration_enforcement().await.unwrap();
    assert!(after.state.observation.enforcement_verified);
    assert_eq!(after.decision, RegistrationDecision::Stopped);
    let reopened = fx
        .module
        .open_registration_gate(admin, after.state.revision)
        .await
        .unwrap();
    assert!(matches!(
        reopened.decision,
        RegistrationDecision::Accept { .. }
    ));

    // 世代の違う 2 つの worker が同じ DB に交互に書いても、相手の証拠は current にならない。
    for _ in 0..2 {
        write_old_evidence().await;
        assert!(!fx.enforcement_verified().await);
        fx.make_due().await;
        fx.cycle_until_it_runs().await;
        let evidence = fx.evidence().await;
        let now = time::OffsetDateTime::now_utc();
        let current = fx
            .module
            .registration_enforcement_probe_client()
            .generation();
        assert!(evidence.is_current(current, now));
        assert!(!evidence.is_current(PASSWORD_ERA_GENERATION, now));
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn protection_maintenance_loop_returns_on_shutdown_and_does_not_tick_afterwards() {
    let _guard = GATE_ROUTE_TEST_LOCK.lock().await;
    let fx = Fixture::new().await;
    let events_before = fx.event_count().await;

    let (tx, rx) = watch::channel(false);
    let worker = tokio::spawn(worker::run(fx.module.clone(), Duration::from_secs(1), rx));
    tokio::time::sleep(Duration::from_millis(400)).await;
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("the maintenance loop returns promptly on shutdown")
        .unwrap();
    let next_run: time::OffsetDateTime = fx
        .sql_scalar("SELECT next_run_at FROM registration_protection_schedule WHERE id = 1")
        .await;
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let after: time::OffsetDateTime = fx
        .sql_scalar("SELECT next_run_at FROM registration_protection_schedule WHERE id = 1")
        .await;
    assert_eq!(after, next_run, "no maintenance cycle ran after the stop");
    assert_eq!(fx.event_count().await, events_before);
}
