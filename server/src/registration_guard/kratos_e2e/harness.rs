//! The running stack of one test: production routers (admin API, guard hook, E4 listener and
//! worker), the fixtures around them and the observations the tests assert on.
use super::fixtures::{CourierProxy, KratosProcess, Rule, Smtp};
use super::mail_code::{self, Mail};
use super::*;
use crate::auth::{
    encode_test_jwt, generate_test_keys, AuthClaims, JwksCache, OidcConfig, OneOrMany, TestKeys,
};
use crate::auth_mail::settings_hook::{
    settings_hook_router, HookedSubmission, SettingsHookService,
};
use crate::auth_mail::{AuthMailApi, AuthMailConfig, AuthMailService, EndpointConfig};
use crate::handler::AppModule;
use application::service::auth_mail::{CourierMessage, PermitOutcome};
use application::service::auth_settings::SettingsChangeVerdict;
use application::service::registration_protection::RegistrationProtectionReadinessUseCase;
use driver::registration_protection::EnvSource;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    DependOnRegistrationEnforcementProbeClient, DependOnRegistrationEnforcementProbeRepository,
    DependOnRegistrationGateRepository, EnforcementProbeId, RegistrationEnforcementProbeClient,
    RegistrationEnforcementProbeRepository, RegistrationGateRepository,
};
use kernel::prelude::entity::{
    evaluate, AdminState, AuthMailPurpose, NormalizedEmail, RegistrationDecision,
    RegistrationGateState,
};
use reqwest::{Client, StatusCode as Http};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex, RwLock,
};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

pub const APP: &str = "http://127.0.0.1:19480";
const HOOK: &str = "127.0.0.1:19481";
const PROXY: &str = "127.0.0.1:19482";
const E4: &str = "127.0.0.1:19483";
const SECRET: &str = "fixture-only-guard-secret-at-least-32-bytes";
const COURIER_SECRET: &str = "fixture-only-courier-secret-at-least-32-bytes";
const PERMIT_SECRET: &str = "fixture-only-permit-secret-at-least-32-bytes";
const SETTINGS_SECRET: &str = "fixture-only-settings-hook-secret-at-least-32-bytes";
pub const CANARY: &str = "canary@example.test";
pub const GATE: &str = "/api/v1/admin/registration-gate";
pub const HOOK_DEADLINE: Duration = Duration::from_secs(5);
const DELAYED_OBSERVATION: Duration = Duration::from_secs(10);
const CODE_WAIT: Duration = Duration::from_secs(30);
const SUBJECTS: [&str; 3] = ["新規登録の確認コード", "ログインコード", "本人確認のコード"];
const EVIDENCE_MARGIN: time::Duration = time::Duration::seconds(15);

/// Siteverify of the fixture: 0 works, 1 is down, 2 rejects the secret.
pub const BOT_HEALTHY: usize = 0;
pub const BOT_DOWN: usize = 1;
pub const BOT_BAD_SECRET: usize = 2;

/// The module the hook, the E4 listener and the worker currently run with. Replacing it instead of
/// restarting the listeners keeps reused Kratos connections from reaching an old configuration.
#[derive(Clone)]
struct Current(Arc<RwLock<Arc<AppModule>>>);
impl Current {
    fn get(&self) -> Arc<AppModule> {
        self.0.read().unwrap().clone()
    }
}

/// What the hook server does with the next requests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HookFault {
    #[default]
    None,
    /// The guard answers later than its deadline.
    Slow,
    /// The hook server answers 503 itself.
    Unavailable,
}

#[derive(Default)]
struct HookLog {
    /// `(method, verdict)` of every request that was not a canary.
    verdicts: Vec<(&'static str, RegistrationVerdict)>,
    fault: HookFault,
    faulted: usize,
    inflight: usize,
}

/// Counts one hook request until it ends, including when the guard deadline drops it.
struct ActiveHook(Arc<Mutex<HookLog>>);
impl Drop for ActiveHook {
    fn drop(&mut self) {
        self.0.lock().unwrap().inflight -= 1;
    }
}

#[derive(Clone)]
struct CountingGuard {
    current: Current,
    log: Arc<Mutex<HookLog>>,
}
impl GuardService for CountingGuard {
    async fn check(&self, context: HookContext) -> RegistrationVerdict {
        let method = match context.method {
            RegistrationMethod::Code => "code",
            RegistrationMethod::Passkey => "passkey",
        };
        let reserved = EnforcementProbeId::is_reserved_email(&context.email);
        let slow = {
            let mut log = self.log.lock().unwrap();
            log.inflight += 1;
            !reserved && log.fault == HookFault::Slow
        };
        let _active = ActiveHook(self.log.clone());
        if slow {
            tokio::time::sleep(HOOK_DEADLINE + Duration::from_secs(1)).await;
        }
        let verdict = GuardApi(self.current.get()).check(context).await;
        if !reserved {
            self.log.lock().unwrap().verdicts.push((method, verdict));
        }
        verdict
    }
}

#[derive(Clone)]
struct CurrentAuthMail(Current);
impl AuthMailService for CurrentAuthMail {
    async fn issue_permit(
        &self,
        purpose: AuthMailPurpose,
        recipient: NormalizedEmail,
        remaining: Duration,
    ) -> Result<PermitOutcome, ()> {
        AuthMailApi(self.0.get())
            .issue_permit(purpose, recipient, remaining)
            .await
    }
    async fn receive(&self, message: CourierMessage, remaining: Duration) -> Result<(), ()> {
        AuthMailApi(self.0.get()).receive(message, remaining).await
    }
}

impl SettingsHookService for CurrentAuthMail {
    async fn judge(&self, submission: HookedSubmission) -> SettingsChangeVerdict {
        AuthMailApi(self.0.get()).judge(submission).await
    }

    async fn persisted(&self, submission: HookedSubmission) {
        AuthMailApi(self.0.get()).persisted(submission).await
    }
}

/// The control state a test phase expects. Evidence validity is checked separately, so that an
/// expired proof is never mistaken for, or hidden by, a latch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expect {
    pub decision: Decision,
    pub closed: bool,
    pub overridden: bool,
    pub config_lost: bool,
    pub enforcement_lost: bool,
}

/// What `fresh` saw: the deadline of the next registration permit, hook call or restart, and the
/// control state that call has to leave behind.
#[derive(Clone, Copy)]
pub struct Window {
    deadline: Instant,
    pub expect: Expect,
}

impl Window {
    /// The same deadline for a call whose own outcome changes the control state.
    pub fn then(self, expect: Expect) -> Self {
        Self { expect, ..self }
    }
}

pub fn within(window: Window) {
    assert!(Instant::now() < window.deadline, "harness-evidence-window");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Accept,
    TemporaryReject,
    Stopped,
    AdminClosed,
}

impl Expect {
    pub const ACCEPT: Self = Self {
        decision: Decision::Accept,
        closed: false,
        overridden: false,
        config_lost: false,
        enforcement_lost: false,
    };
}

pub struct Flow {
    pub client: Client,
    pub json: Value,
    pub kind: &'static str,
    pub browser: bool,
}

impl Flow {
    pub fn id(&self) -> &str {
        self.json["id"].as_str().unwrap()
    }
    pub fn action(&self) -> &str {
        self.json["ui"]["action"].as_str().unwrap()
    }
}

/// The value of the node named `name` of a flow or of a flow error response.
pub fn node(flow: &Value, name: &str) -> Option<String> {
    flow["ui"]["nodes"]
        .as_array()?
        .iter()
        .find(|n| n["attributes"]["name"] == name)?["attributes"]["value"]
        .as_str()
        .map(str::to_string)
}

pub fn message_ids(body: &Value) -> Vec<i64> {
    let mut ids: Vec<i64> = body["ui"]["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["id"].as_i64())
        .collect();
    for node in body["ui"]["nodes"].as_array().into_iter().flatten() {
        ids.extend(
            node["messages"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m["id"].as_i64()),
        );
    }
    ids
}

/// The body of the code method of a flow; `code` is absent when a code is requested.
pub fn code_body(flow: &Flow, email: &str, code: Option<&str>, transient: Value) -> Value {
    let mut body = json!({"method": "code", "transient_payload": transient});
    if flow.kind == "registration" {
        body["traits"] = json!({"email": email});
    } else {
        body["identifier"] = json!(email);
    }
    if let Some(code) = code {
        body["code"] = json!(code);
    }
    body
}

/// A code that arrived for a flow and has not been submitted yet.
pub struct Sent {
    pub flow: Flow,
    pub email: String,
    pub code: String,
    pub permit_id: String,
}

/// A fresh address.
pub fn address(label: &str) -> String {
    format!("{label}-{}@example.test", uuid::Uuid::new_v4().simple())
}

/// The outbox key of an address, as E4 computes it.
pub fn recipient_hash(email: &str) -> String {
    application::service::auth_mail::recipient_hash(&NormalizedEmail::parse(email).unwrap())
}

pub fn source(smtp: &Smtp, email: bool, bot: bool) -> EnvSource {
    EnvSource::new()
        .with("REGISTRATION_SMTP_HOST", "127.0.0.1")
        .with("REGISTRATION_SMTP_PORT", &smtp.port.to_string())
        .with("REGISTRATION_SMTP_TLS", "plaintext")
        .with("REGISTRATION_EMAIL_FROM", "guard@example.test")
        .with("REGISTRATION_EMAIL_CANARY_ADDRESS", CANARY)
        .with("AUTH_MAIL_SITE_HOST", "localhost:3000")
        .with(
            "REGISTRATION_EMAIL_ENABLED",
            if email { "true" } else { "false" },
        )
        .with("REGISTRATION_TURNSTILE_SITE_KEY", "fixture-site")
        .with("REGISTRATION_TURNSTILE_SECRET", "fixture-secret")
        .with("REGISTRATION_TURNSTILE_EXPECTED_HOSTNAME", "guard.example")
        .with("REGISTRATION_TURNSTILE_EXPECTED_ACTION", "register")
        .with(
            "REGISTRATION_TURNSTILE_ENABLED",
            if bot { "true" } else { "false" },
        )
}

pub struct Harness {
    current: Current,
    siteverify: String,
    /// What the Keto fake answers (every subject is an admin until `set_admins`).
    keto_admins: Arc<AtomicBool>,
    /// What the test judge of the settings hook answers (nobody is an admin until `set_admins`).
    hook_admins: Arc<AtomicBool>,
    pub bot_mode: Arc<AtomicUsize>,
    pub provider: MockServer,
    pub smtp: Smtp,
    pub proxy: CourierProxy,
    pub kratos: KratosProcess,
    hook: Arc<Mutex<HookLog>>,
    keys: TestKeys,
    oidc: Arc<OidcConfig>,
    jwks: Arc<JwksCache>,
    pub token: String,
    app: Option<JoinHandle<()>>,
    listeners: Vec<JoinHandle<()>>,
    hook_listener: Option<JoinHandle<()>>,
    worker: Option<(watch::Sender<bool>, JoinHandle<()>)>,
    pub http: Client,
    pub kratos_db: sqlx::PgPool,
    denied: Mutex<Vec<String>>,
    _key_file: tempfile::NamedTempFile,
}

impl Drop for Harness {
    fn drop(&mut self) {
        for task in self
            .listeners
            .iter()
            .chain(self.app.iter())
            .chain(self.hook_listener.iter())
        {
            task.abort();
        }
        if let Some((_, task)) = &self.worker {
            task.abort();
        }
    }
}

const ISSUER: &str = "https://issuer.e15d.example";

fn claims(subject: &str) -> AuthClaims {
    AuthClaims {
        iss: ISSUER.into(),
        sub: subject.into(),
        aud: OneOrMany::One("account".into()),
        exp: (time::OffsetDateTime::now_utc().unix_timestamp() + 3600) as u64,
    }
}

async fn mock_provider(bot_mode: Arc<AtomicUsize>, keto_admins: Arc<AtomicBool>) -> MockServer {
    let provider = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/siteverify"))
        .respond_with(move |request: &wiremock::Request| {
            match bot_mode.load(Ordering::SeqCst) {
                BOT_DOWN => return ResponseTemplate::new(503),
                BOT_BAD_SECRET => {
                    return ResponseTemplate::new(200).set_body_json(
                        json!({"success": false, "error-codes": ["invalid-input-secret"]}),
                    )
                }
                _ => {}
            }
            let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
            let token = form.get("response").map(String::as_str).unwrap_or_default();
            if token.starts_with("valid-") {
                ResponseTemplate::new(200).set_body_json(json!({
                    "success": true,
                    "hostname": "guard.example",
                    "action": "register",
                    "challenge_ts": time::OffsetDateTime::now_utc()
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap(),
                }))
            } else if token == "timeout" {
                ResponseTemplate::new(503).set_delay(Duration::from_secs(6))
            } else {
                ResponseTemplate::new(200).set_body_json(
                    json!({"success": false, "error-codes": ["invalid-input-response"]}),
                )
            }
        })
        .mount(&provider)
        .await;
    Mock::given(method("POST"))
        .and(path("/relation-tuples/check"))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200)
                .set_body_json(json!({"allowed": keto_admins.load(Ordering::SeqCst)}))
        })
        .mount(&provider)
        .await;
    for (verb, route, status) in [
        ("PUT", "/admin/relation-tuples", 201),
        ("POST", "/webhook", 204),
    ] {
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(ResponseTemplate::new(status))
            .mount(&provider)
            .await;
    }
    provider
}

impl Harness {
    /// Starts the whole stack on empty state with Email and Bot protection configured.
    pub async fn start() -> Self {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_test_writer()
            .try_init();
        assert_eq!(std::env::var("REGISTRATION_KRATOS_E2E").as_deref(), Ok("1"));
        kernel::ensure_generator_initialized();
        let kratos = KratosProcess::new();
        let smtp = Smtp::start().await;
        let bot_mode = Arc::new(AtomicUsize::new(BOT_HEALTHY));
        let keto_admins = Arc::new(AtomicBool::new(true));
        let hook_admins = Arc::new(AtomicBool::new(false));
        let provider = mock_provider(bot_mode.clone(), keto_admins.clone()).await;
        let siteverify = format!("{}/siteverify", provider.uri());
        let key_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(key_file.path(), b"fixture-only-master-key-password").unwrap();
        // The key engine starts on the fixture's own password only, never on a local default file.
        let module = AppModule::new_for_test_database_without_engine(
            driver::database::PostgresDatabase::new().await.unwrap(),
            provider.uri(),
            super::PUBLIC.to_string(),
            provider.uri(),
            provider.uri(),
        )
        .await
        .unwrap()
        .with_kratos_admin_url(super::ADMIN.to_string())
        .with_identity_admin_judge(hook_admins.clone())
        .with_registration_fixture(&source(&smtp, true, true), &siteverify)
        .with_password_provider(driver::crypto::FilePasswordProvider::with_paths(
            key_file.path(),
            key_file.path(),
        ))
        .await
        .with_webhook_sender(
            driver::webhook::HttpWebhookSender::from_values_allowing_insecure_loopback(
                &format!("{}/webhook", provider.uri()),
                "fixture-webhook-secret-at-least-32-bytes",
            ),
        );
        let database = std::env::var("DATABASE_URL").unwrap();
        let kratos_db = sqlx::PgPool::connect(&database.replace("/emumet", "/kratos"))
            .await
            .unwrap();
        let keys = generate_test_keys();
        let oidc = Arc::new(OidcConfig {
            issuer_url: ISSUER.into(),
            expected_audience: "account".into(),
            jwks_refetch_interval_secs: 0,
        });
        let jwks = Arc::new(JwksCache::new_with_jwks(
            ISSUER.into(),
            keys.jwk_set.clone(),
        ));
        let token = encode_test_jwt(
            &claims(&uuid::Uuid::new_v4().to_string()),
            &keys.encoding_key,
            &keys.kid,
        );
        let current = Current(Arc::new(RwLock::new(Arc::new(module))));
        let proxy = CourierProxy::start(PROXY, format!("http://{E4}")).await;
        let mut harness = Self {
            current,
            siteverify,
            keto_admins,
            hook_admins,
            bot_mode,
            provider,
            smtp,
            proxy,
            kratos,
            hook: Arc::new(Mutex::new(HookLog::default())),
            keys,
            oidc,
            jwks,
            token,
            app: None,
            listeners: Vec::new(),
            hook_listener: None,
            worker: None,
            http: Client::builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .build()
                .unwrap(),
            kratos_db,
            denied: Mutex::new(Vec::new()),
            _key_file: key_file,
        };
        harness.reset_state().await;
        harness.start_auth_mail().await;
        harness.start_hook().await;
        harness.start_app().await;
        harness.start_worker();
        // As production startup does: events before the baseline are never delivered.
        crate::webhook_worker::prepare_baseline(&harness.module())
            .await
            .unwrap();
        harness
    }

    async fn reset_state(&mut self) {
        self.kratos.start("guarded.json").await;
        let identities: Vec<Value> = self
            .http
            .get(format!("{}/admin/identities?page_size=250", super::ADMIN))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        for identity in identities {
            let email = identity["traits"]["email"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase();
            assert!(
                email.ends_with("@example.test") || email.ends_with("@registration-canary.invalid")
            );
            assert!(self
                .http
                .delete(format!(
                    "{}/admin/identities/{}",
                    super::ADMIN,
                    identity["id"].as_str().unwrap()
                ))
                .send()
                .await
                .unwrap()
                .status()
                .is_success());
        }
        sqlx::query("TRUNCATE courier_messages CASCADE")
            .execute(&self.kratos_db)
            .await
            .unwrap();
        self.execute(
            "TRUNCATE registration_gate_webhook_attempts, registration_gate_webhook_deliveries, \
             registration_gate_webhook_endpoints, registration_gate_webhook_endpoint_audit, \
             registration_gate_webhook_env_import, registration_gate_webhook_state, \
             registration_gate_event_reads, registration_gate_events, registration_gate_audit, \
             registration_gate_state, registration_enforcement_probe_state, \
             registration_enforcement_probe_schedule, registration_enforcement_canaries, \
             registration_protection_readiness, registration_protection_schedule, \
             auth_mail_permits, auth_mail_outbox, passkey_names CASCADE",
        )
        .await;
        self.kratos.start_courier().await;
    }

    pub fn module(&self) -> Arc<AppModule> {
        self.current.get()
    }

    /// Reconfigures Emumet on the same database, as a restart with another environment would.
    pub async fn restart(&mut self, source: EnvSource) {
        self.stop_worker().await;
        let module = (*self.module())
            .clone()
            .with_registration_fixture(&source, &self.siteverify);
        *self.current.0.write().unwrap() = Arc::new(module);
        self.start_app().await;
        self.start_worker();
        self.module().sync_registration_observation().await.unwrap();
        self.module()
            .refresh_registration_enforcement()
            .await
            .unwrap();
    }

    /// Switches both the Keto fake and the judge of the settings hook.
    pub fn set_admins(&self, admins: bool) {
        self.keto_admins.store(admins, Ordering::SeqCst);
        self.hook_admins.store(admins, Ordering::SeqCst);
    }

    /// Replaces the module for the hook, the E4 listener and the probe only.
    pub fn use_module(&self, module: AppModule) {
        *self.current.0.write().unwrap() = Arc::new(module);
    }

    async fn start_app(&mut self) {
        if let Some(task) = self.app.take() {
            task.abort();
            let _ = task.await;
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:19480")
            .await
            .unwrap();
        let root = crate::root_router::build_root_router(
            (*self.module()).clone(),
            self.oidc.clone(),
            self.jwks.clone(),
        );
        self.app = Some(tokio::spawn(async move {
            axum::serve(
                listener,
                root.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        }));
    }

    async fn start_auth_mail(&mut self) {
        let listener = tokio::net::TcpListener::bind(E4).await.unwrap();
        let config = AuthMailConfig {
            listen: listener.local_addr().unwrap(),
            courier_secret: COURIER_SECRET.to_string(),
            permit_secret: PERMIT_SECRET.to_string(),
            courier_peers: vec!["127.0.0.1".parse().unwrap()],
            permit_peers: vec!["127.0.0.1".parse().unwrap()],
            settings_hook_secret: Some(SETTINGS_SECRET.to_string()),
            settings_hook_peers: vec!["127.0.0.1".parse().unwrap()],
        };
        let settings_hook = settings_hook_router(
            EndpointConfig {
                secret: SETTINGS_SECRET.to_string(),
                peers: config.settings_hook_peers.clone(),
            },
            CurrentAuthMail(self.current.clone()),
        );
        let router = crate::auth_mail::router(config, CurrentAuthMail(self.current.clone()))
            .merge(settings_hook);
        self.listeners.push(tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        }));
    }

    pub fn start_worker(&mut self) {
        assert!(self.worker.is_none());
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(crate::auth_mail::worker::run(self.module(), rx));
        self.worker = Some((tx, task));
    }

    pub async fn stop_worker(&mut self) {
        if let Some((tx, task)) = self.worker.take() {
            let _ = tx.send(true);
            task.await.unwrap();
        }
    }

    async fn start_hook(&mut self) {
        let listener = tokio::net::TcpListener::bind(HOOK).await.unwrap();
        let guard = router(
            GuardConfig {
                listen: listener.local_addr().unwrap(),
                allowed_peers: vec!["127.0.0.1".parse().unwrap()],
                secret: SECRET.to_string(),
                deadline: HOOK_DEADLINE,
                period: Duration::from_secs(30),
            },
            CountingGuard {
                current: self.current.clone(),
                log: self.hook.clone(),
            },
        );
        let log = self.hook.clone();
        let guard = guard.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let log = log.clone();
                async move {
                    let unavailable = {
                        let mut log = log.lock().unwrap();
                        let unavailable = log.fault == HookFault::Unavailable;
                        if unavailable {
                            log.faulted += 1;
                        }
                        unavailable
                    };
                    if unavailable {
                        return axum::response::IntoResponse::into_response(
                            axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        );
                    }
                    next.run(request).await
                }
            },
        ));
        self.hook_listener = Some(tokio::spawn(async move {
            axum::serve(
                listener,
                guard.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        }));
    }

    /// The hook port refuses connections until `restore_hook`.
    pub async fn remove_hook_listener(&mut self) {
        if let Some(task) = self.hook_listener.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn restore_hook(&mut self) {
        self.start_hook().await;
    }

    pub fn set_hook_fault(&self, fault: HookFault) {
        self.hook.lock().unwrap().fault = fault;
    }

    pub fn hook_faulted(&self) -> usize {
        self.hook.lock().unwrap().faulted
    }

    pub fn hook_total(&self) -> usize {
        self.hook.lock().unwrap().verdicts.len()
    }

    pub fn hook_count(&self, method: &str, verdict: RegistrationVerdict) -> usize {
        self.hook
            .lock()
            .unwrap()
            .verdicts
            .iter()
            .filter(|(m, v)| *m == method && *v == verdict)
            .count()
    }

    pub async fn wait_for_hook_quiescence(&self) {
        tokio::time::timeout(HOOK_DEADLINE * 3, async {
            while self.hook.lock().unwrap().inflight != 0 {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("observed hook requests finish");
    }

    // ---- database ----

    pub async fn execute(&self, sql: &str) {
        let mut connection = self
            .module()
            .database_connection()
            .connection()
            .await
            .unwrap();
        sqlx::query(sql).execute(&mut *connection).await.unwrap();
    }

    pub async fn scalar<T>(&self, sql: &str, bind: &str) -> T
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        let mut connection = self
            .module()
            .database_connection()
            .connection()
            .await
            .unwrap();
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&mut *connection)
            .await
            .unwrap()
    }

    pub async fn kratos_scalar<T>(&self, sql: &str, bind: &str) -> T
    where
        T: for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres> + Send + Unpin,
    {
        sqlx::query_scalar(sql)
            .bind(bind)
            .fetch_one(&self.kratos_db)
            .await
            .unwrap()
    }

    /// `(status, reason, attempts)` of the outbox row of a permit.
    pub async fn outbox(&self, permit_id: &str) -> Vec<(String, Option<String>, i16)> {
        let mut connection = self
            .module()
            .database_connection()
            .connection()
            .await
            .unwrap();
        sqlx::query_as("SELECT status, reason, attempts FROM auth_mail_outbox WHERE permit_id = $1")
            .bind(permit_id)
            .fetch_all(&mut *connection)
            .await
            .unwrap()
    }

    pub async fn wait_outbox(&self, permit_id: &str, status: &str, limit: Duration) {
        let until = Instant::now() + limit;
        loop {
            let rows = self.outbox(permit_id).await;
            if rows.len() == 1 && rows[0].0 == status {
                return;
            }
            assert!(Instant::now() < until, "{status} not reached: {rows:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    // ---- admin API ----

    pub async fn get(&self, path: &str) -> Value {
        let response = self
            .http
            .get(format!("{APP}{path}"))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::OK, "{path}");
        response.json().await.unwrap()
    }

    pub async fn post(&self, path: &str, body: Value, expected: Http) -> Value {
        let response = self
            .http
            .post(format!("{APP}{path}"))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap();
        assert_eq!(
            status,
            expected,
            "{path}: {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    pub async fn command(&self, command: &str, ack: bool, status: Http) -> Value {
        let state = self.get(GATE).await;
        println!(
            "command {command}: decision={} enforcement={} latch={}",
            state["decision"],
            state["observation"]["enforcement_verified"],
            state["enforcement_lost_latch"]
        );
        self.post(
            &format!("{GATE}/{command}"),
            json!({"revision": state["revision"], "acknowledge_warning": ack}),
            status,
        )
        .await
    }

    /// Uses the Kratos identity of a session for the following authenticated requests.
    pub fn sign_in_as(&mut self, subject: &str) {
        self.token = encode_test_jwt(&claims(subject), &self.keys.encoding_key, &self.keys.kid);
    }

    // ---- protections and gate state ----

    /// The administrator's input-less verification of the configured protections.
    pub async fn bootstrap(&self, email: bool, bot: bool) {
        for (name, wanted) in [("bot", bot), ("email", email)] {
            if !wanted {
                continue;
            }
            let delivered = self.smtp.data_count(CANARY);
            let result = self
                .post(
                    &format!("{GATE}/protections/{name}/verify"),
                    json!({}),
                    Http::OK,
                )
                .await;
            assert_eq!(result["result"]["outcome"], "business_success");
            assert_eq!(result["readiness"]["status"], "operational");
            assert!(result["pending_challenge"].is_null());
            if name == "email" {
                assert_eq!(self.smtp.data_count(CANARY), delivered + 1);
            }
        }
        self.module().sync_registration_observation().await.unwrap();
    }

    pub fn email_outage(&self, rule: Option<Rule>) {
        self.smtp.set_rule(CANARY, rule);
    }

    pub async fn maintenance(&self) {
        self.execute("DELETE FROM registration_protection_schedule")
            .await;
        self.module()
            .run_registration_protection_maintenance(time::Duration::seconds(30))
            .await
            .unwrap();
    }

    /// One negative canary cycle. Only the test scheduler is advanced, never the evidence.
    pub async fn probe(&self) {
        self.execute("DELETE FROM registration_enforcement_probe_schedule")
            .await;
        assert!(self
            .module()
            .run_registration_enforcement_probe(time::Duration::seconds(30))
            .await
            .unwrap());
    }

    pub async fn gate(&self) -> RegistrationGateState {
        let module = self.module();
        let mut connection = module.database_connection().connection().await.unwrap();
        module
            .registration_gate_repository()
            .load(&mut connection)
            .await
            .unwrap()
    }

    async fn control_state(&self) -> Expect {
        let state = self.gate().await;
        Expect {
            decision: match evaluate(&state) {
                RegistrationDecision::Accept { .. } => Decision::Accept,
                RegistrationDecision::TemporaryReject => Decision::TemporaryReject,
                RegistrationDecision::Stopped => Decision::Stopped,
                RegistrationDecision::AdminClosed => Decision::AdminClosed,
            },
            closed: state.admin == AdminState::Closed,
            overridden: state.override_info.is_some(),
            config_lost: state.config_lost_latch,
            enforcement_lost: state.enforcement_lost_latch,
        }
    }

    /// `valid_until` of the evidence if it is current.
    pub async fn current_evidence(&self) -> Option<time::OffsetDateTime> {
        let module = self.module();
        let mut connection = module.database_connection().connection().await.unwrap();
        let evidence = module
            .registration_enforcement_probe_repository()
            .evidence(&mut connection)
            .await
            .unwrap()?;
        evidence
            .is_current(
                module.registration_enforcement_probe_client().generation(),
                time::OffsetDateTime::now_utc(),
            )
            .then_some(evidence.valid_until)
    }

    pub async fn intact(&self, expect: Expect) {
        let valid_until = self.current_evidence().await;
        assert!(
            valid_until.is_some_and(|v| v > time::OffsetDateTime::now_utc() + EVIDENCE_MARGIN),
            "harness-evidence-lost: {valid_until:?}"
        );
        assert_eq!(self.control_state().await, expect, "harness-gate-drift");
    }

    /// Probes, checks the expectation and returns the window of the evidence.
    pub async fn fresh(&self, expect: Expect) -> Window {
        self.probe().await;
        self.intact(expect).await;
        let left = self.current_evidence().await.unwrap()
            - time::OffsetDateTime::now_utc()
            - EVIDENCE_MARGIN;
        Window {
            deadline: Instant::now() + Duration::try_from(left).unwrap(),
            expect,
        }
    }

    pub async fn lost_notifications(&self) -> i64 {
        self.scalar(
            "SELECT count(*) FROM registration_gate_events WHERE kind = $1",
            "enforcement_lost_stopped",
        )
        .await
    }

    /// The intended loss of enforcement: evidence gone, latched, notified once more.
    pub async fn expect_lost(&self, expect: Expect, notified_before: i64) {
        assert!(self.current_evidence().await.is_none());
        assert_eq!(self.lost_notifications().await, notified_before + 1);
        assert!(expect.enforcement_lost);
        assert_eq!(self.control_state().await, expect, "harness-gate-drift");
    }

    // ---- Kratos ----

    pub async fn identity_count(&self, email: &str) -> i64 {
        let rows: Value = self
            .http
            .get(format!("{}/admin/identities?page_size=250", super::ADMIN))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let email = email.to_ascii_lowercase();
        let admin_count = rows
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["traits"]["email"]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case(&email))
            })
            .count() as i64;
        let db_count: i64 = self
            .kratos_scalar(
                "SELECT count(*) FROM identities WHERE lower(traits::jsonb ->> 'email') = $1",
                &email,
            )
            .await;
        assert_eq!(admin_count, db_count, "Kratos admin/DB must agree");
        db_count
    }

    pub async fn flow(&self, kind: &'static str, browser: bool) -> Flow {
        let client = Client::builder()
            .cookie_store(true)
            .no_proxy()
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        self.flow_with(client, kind, browser).await
    }

    pub async fn flow_with(&self, client: Client, kind: &'static str, browser: bool) -> Flow {
        let mode = if browser { "browser" } else { "api" };
        let response = client
            .get(format!("{}/self-service/{kind}/{mode}", super::PUBLIC))
            .header("Accept", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::OK, "{kind} {mode}");
        Flow {
            client,
            json: response.json().await.unwrap(),
            kind,
            browser,
        }
    }

    /// Submits `body` to the flow, with the CSRF token of a browser flow.
    pub async fn submit(&self, flow: &Flow, mut body: Value) -> (Http, Value) {
        if flow.browser {
            body["csrf_token"] = json!(node(&flow.json, "csrf_token").unwrap());
        }
        let response = flow
            .client
            .post(flow.action())
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.bytes().await.unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    // ---- auth mail ----

    /// The BFF's permit request.
    pub async fn permit(&self, purpose: &str, email: &str) -> Value {
        let response = self
            .http
            .post(format!("http://{E4}/auth-mail/permits"))
            .bearer_auth(PERMIT_SECRET)
            .json(&json!({"purpose": purpose, "recipient": email}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::OK);
        response.json().await.unwrap()
    }

    pub async fn permit_id(&self, purpose: &str, email: &str) -> String {
        let answer = self.permit(purpose, email).await;
        assert_eq!(answer["allowed"], true, "{purpose} {email}: {answer}");
        answer["permit_id"].as_str().unwrap().to_string()
    }

    pub fn known_mails(&self) -> HashSet<String> {
        self.smtp.mails().into_iter().map(|m| m.id).collect()
    }

    pub async fn receive_code(&self, email: &str, known: &HashSet<String>) -> String {
        self.receive_code_within(email, known, CODE_WAIT).await
    }

    pub async fn receive_code_within(
        &self,
        email: &str,
        known: &HashSet<String>,
        limit: Duration,
    ) -> String {
        let list = || std::future::ready::<Vec<Mail>>(self.smtp.mails());
        mail_code::wait_code(list, email, &SUBJECTS, known, limit)
            .await
            .unwrap_or_else(|e| panic!("{e:?} for {email}"))
    }

    /// First step of the code method. Kratos answers 400 with `sent_email`.
    pub async fn request_code(&self, flow: &Flow, email: &str, permit_id: Option<&str>) {
        let transient = match permit_id {
            Some(id) => json!({"permit_id": id}),
            None => json!({}),
        };
        let (status, body) = self
            .submit(flow, code_body(flow, email, None, transient))
            .await;
        assert_eq!(status, Http::BAD_REQUEST, "{body}");
        assert_eq!(body["state"], "sent_email", "{body}");
    }

    /// Permit, first submit and the mail: everything up to the submission of the code.
    pub async fn send(&self, kind: &'static str, browser: bool, email: &str) -> Sent {
        let flow = self.flow(kind, browser).await;
        self.send_on(flow, email).await
    }

    pub async fn send_on(&self, flow: Flow, email: &str) -> Sent {
        let purpose = if flow.kind == "registration" {
            "registration"
        } else {
            "login"
        };
        let permit_id = self.permit_id(purpose, email).await;
        let known = self.known_mails();
        self.request_code(&flow, email, Some(&permit_id)).await;
        let code = self.receive_code(email, &known).await;
        Sent {
            flow,
            email: email.to_string(),
            code,
            permit_id,
        }
    }

    pub async fn finish(&self, sent: &Sent, transient: Value) -> (Http, Value) {
        self.submit(
            &sent.flow,
            code_body(&sent.flow, &sent.email, Some(&sent.code), transient),
        )
        .await
    }

    /// The registration is persisted and the guard saw it exactly once.
    pub async fn accepted(&self, sent: &Sent, transient: Value, window: Window) -> Value {
        let before = self.hook_count("code", RegistrationVerdict::Accept);
        let total = self.hook_total();
        within(window);
        let (status, body) = self.finish(sent, transient).await;
        self.intact(window.expect).await;
        assert_eq!(status, Http::OK, "{}: {body}", sent.email);
        assert_eq!(self.identity_count(&sent.email).await, 1);
        assert_eq!(
            self.hook_count("code", RegistrationVerdict::Accept),
            before + 1
        );
        assert_eq!(self.hook_total(), total + 1);
        println!("registration {}: created HTTP={status}", sent.email);
        body
    }

    /// The guard answers `verdict` and nothing is persisted.
    pub async fn rejected(
        &self,
        sent: &Sent,
        transient: Value,
        window: Window,
        verdict: RegistrationVerdict,
    ) {
        let before = self.hook_count("code", verdict);
        let total = self.hook_total();
        within(window);
        let (status, body) = self.finish(sent, transient).await;
        self.intact(window.expect).await;
        assert!(!status.is_success(), "{}: {body}", sent.email);
        self.deny(&sent.email).await;
        assert_eq!(
            self.hook_count("code", verdict),
            before + 1,
            "{} {verdict:?}: {body}",
            sent.email
        );
        assert_eq!(self.hook_total(), total + 1);
        println!("registration {}: denied HTTP={status}", sent.email);
    }

    /// Records a rejected address for the delayed observation.
    pub async fn deny(&self, email: &str) {
        assert_eq!(self.identity_count(email).await, 0, "{email}");
        self.denied.lock().unwrap().push(email.to_string());
    }

    /// Every rejected address stays absent for two hook deadlines: a check at response time does
    /// not exclude a later persist.
    pub async fn observe_denied_after_processing(&self, phase: &str) {
        self.wait_for_hook_quiescence().await;
        assert!(DELAYED_OBSERVATION >= HOOK_DEADLINE * 2);
        let denied = self.denied.lock().unwrap().clone();
        assert!(!denied.is_empty());
        let began = Instant::now();
        while began.elapsed() < DELAYED_OBSERVATION {
            for email in &denied {
                assert_eq!(
                    self.identity_count(email).await,
                    0,
                    "late identity persistence: {email} ({phase})"
                );
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        println!(
            "D15 denied_identity_reobserved_{phase} emails={} window_secs={} ok",
            denied.len(),
            began.elapsed().as_secs()
        );
    }

    /// Code login of an existing identity; returns the session response.
    pub async fn login(&self, email: &str) -> Value {
        let sent = self.send("login", false, email).await;
        let (status, body) = self.finish(&sent, json!({})).await;
        assert_eq!(status, Http::OK, "login {email}: {body}");
        body
    }

    /// Creates a verified identity without credentials through the admin API.
    pub async fn create_identity(&self, email: &str) -> String {
        let response = self
            .http
            .post(format!("{}/admin/identities", super::ADMIN))
            .json(&json!({
                "schema_id": "default",
                "traits": {"email": email},
                "verifiable_addresses": [{
                    "value": email, "verified": true, "via": "email", "status": "completed"
                }],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), Http::CREATED);
        response.json::<Value>().await.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
}
