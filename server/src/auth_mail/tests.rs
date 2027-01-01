//! 認証メールの listener の試験 (E4-2・E4-8)。実際の TCP listener に HTTP で要求する。
//! 境界 (認証・接続元・schema) と 5 秒の期限は fake の service で、保存・再到達・lock 待ち・pool 枯渇は
//! 独立 DB を使う実の `AppModule` で確かめる。

use super::config::{
    AuthMailConfig, ENV_COURIER_PEERS, ENV_COURIER_SECRET, ENV_COURIER_SECRET_FILE, ENV_LISTEN,
    ENV_PERMIT_SECRET,
};
use super::*;
use crate::handler::AppModule;
use application::service::auth_mail::{recipient_hash, PermitLimit};
use driver::database::isolated_db::IsolatedDatabase;
use driver::database::PostgresDatabase;
use driver::registration_protection::EnvSource;
use kernel::prelude::entity::SendLimit;
use kernel::test_utils::LogCapture;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const COURIER_SECRET: &str = "courier-secret-0123456789abcdefghijklmnop";
const PERMIT_SECRET: &str = "permit-secret-0123456789abcdefghijklmnopqr";
const CODE: &str = "246810";

fn config(courier_peers: Vec<IpAddr>, permit_peers: Vec<IpAddr>) -> AuthMailConfig {
    AuthMailConfig {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        courier_secret: COURIER_SECRET.to_string(),
        permit_secret: PERMIT_SECRET.to_string(),
        courier_peers,
        permit_peers,
        settings_hook_secret: None,
        settings_hook_peers: Vec::new(),
    }
}

fn loopback() -> Vec<IpAddr> {
    vec![IpAddr::from(Ipv4Addr::LOCALHOST)]
}

async fn serve<S: AuthMailService>(service: S, config: AuthMailConfig) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = router(config, service);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(0)
        .build()
        .unwrap()
}

async fn post(addr: SocketAddr, path: &str, bearer: Option<&str>, body: &Value) -> u16 {
    post_raw(addr, path, bearer, body.to_string()).await.0
}

async fn post_raw(
    addr: SocketAddr,
    path: &str,
    bearer: Option<&str>,
    body: String,
) -> (u16, String) {
    let mut request = client()
        .post(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .body(body);
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    let response = request.send().await.unwrap();
    (
        response.status().as_u16(),
        response.text().await.unwrap_or_default(),
    )
}

fn courier_body(recipient: &str, permit_id: Option<&str>) -> Value {
    json!({
        "template_type": "login_code_valid",
        "recipient": recipient,
        "code": CODE,
        "request_url": null,
        "permit_id": permit_id,
    })
}

// ---- 設定 (E4-8) ----------------------------------------------------------------------------

fn source(pairs: &[(&str, &str)]) -> EnvSource {
    pairs.iter().fold(EnvSource::new(), |source, (key, value)| {
        source.with(key, value)
    })
}

#[test]
fn auth_mail_listener_config_requires_both_secrets_and_defaults_to_loopback() {
    // 4 つの secret の変数がすべて未設定なら起動しない (error ではない)。
    assert!(matches!(
        AuthMailConfig::from_source(&EnvSource::new()),
        Ok(None)
    ));
    // 一方だけ・同じ値・短い値・両方の指定は設定の誤り。
    for pairs in [
        vec![(ENV_COURIER_SECRET, COURIER_SECRET)],
        vec![(ENV_PERMIT_SECRET, PERMIT_SECRET)],
        vec![
            (ENV_COURIER_SECRET, COURIER_SECRET),
            (ENV_PERMIT_SECRET, COURIER_SECRET),
        ],
        vec![
            (ENV_COURIER_SECRET, "short"),
            (ENV_PERMIT_SECRET, PERMIT_SECRET),
        ],
        vec![
            (ENV_COURIER_SECRET, COURIER_SECRET),
            (ENV_COURIER_SECRET_FILE, "/nonexistent"),
            (ENV_PERMIT_SECRET, PERMIT_SECRET),
        ],
        vec![
            (ENV_COURIER_SECRET, COURIER_SECRET),
            (ENV_PERMIT_SECRET, PERMIT_SECRET),
            (ENV_COURIER_PEERS, "not-an-ip"),
        ],
        vec![
            (ENV_COURIER_SECRET, COURIER_SECRET),
            (ENV_PERMIT_SECRET, PERMIT_SECRET),
            (ENV_LISTEN, "not-an-address"),
        ],
    ] {
        assert!(AuthMailConfig::from_source(&source(&pairs)).is_err());
    }
    let config = AuthMailConfig::from_source(&source(&[
        (ENV_COURIER_SECRET, COURIER_SECRET),
        (ENV_PERMIT_SECRET, PERMIT_SECRET),
    ]))
    .unwrap()
    .unwrap();
    assert_eq!(config.listen, "127.0.0.1:8082".parse().unwrap());
    assert_eq!(config.courier_peers.len(), 2);
    assert_eq!(config.permit_peers.len(), 2);
}

#[test]
fn auth_mail_paths_are_not_part_of_the_public_router() {
    let routes = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/route");
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, hits);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for needle in ["/courier/messages", "/auth-mail/permits"] {
                    if text.contains(needle) && !path.ends_with("tests.rs") {
                        hits.push(format!("{}: {needle}", path.display()));
                    }
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(&routes, &mut hits);
    assert!(hits.is_empty(), "{hits:?}");
}

// ---- fake の service で境界と 5 秒を確かめる (E4-2) -------------------------------------------

#[derive(Clone)]
struct FakeService {
    delay: Duration,
    calls: Arc<AtomicUsize>,
    permit: Arc<Mutex<PermitOutcome>>,
}

impl FakeService {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            calls: Arc::new(AtomicUsize::new(0)),
            permit: Arc::new(Mutex::new(PermitOutcome::Allowed {
                permit_id: "0123456789abcdef0123456789abcdef".to_string(),
            })),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

use std::sync::Mutex;

impl AuthMailService for FakeService {
    async fn issue_permit(
        &self,
        _purpose: AuthMailPurpose,
        _recipient: NormalizedEmail,
        _remaining: Duration,
    ) -> Result<PermitOutcome, ()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        Ok(self.permit.lock().unwrap().clone())
    }

    async fn receive(&self, _message: CourierMessage, _remaining: Duration) -> Result<(), ()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        Ok(())
    }
}

#[tokio::test]
async fn auth_mail_courier_rejects_bad_requests_before_reaching_the_service() {
    let service = FakeService::new(Duration::ZERO);
    let addr = serve(service.clone(), config(loopback(), loopback())).await;
    let good = courier_body(
        "user@mail.example",
        Some("0123456789abcdef0123456789abcdef"),
    );
    assert_eq!(
        post(addr, "/courier/messages", Some(COURIER_SECRET), &good).await,
        204
    );
    assert_eq!(service.calls(), 1);

    let mut rejected: Vec<(u16, Option<&str>, Value)> = vec![
        (401, None, good.clone()),
        (
            401,
            Some("wrong-secret-0123456789abcdefghijklmnop"),
            good.clone(),
        ),
        // permit の secret では courier に入れない。
        (401, Some(PERMIT_SECRET), good.clone()),
    ];
    let mut unknown_field = good.clone();
    unknown_field["unknown"] = json!(1);
    rejected.push((400, Some(COURIER_SECRET), unknown_field));
    for code in ["12345", "1234567", "12345a", "０１２３４５", ""] {
        let mut body = good.clone();
        body["code"] = json!(code);
        rejected.push((400, Some(COURIER_SECRET), body));
    }
    let mut bad_recipient = good.clone();
    bad_recipient["recipient"] = json!("not an address");
    rejected.push((400, Some(COURIER_SECRET), bad_recipient));
    for (expected, bearer, body) in rejected {
        assert_eq!(
            post(addr, "/courier/messages", bearer, &body).await,
            expected,
            "{body}"
        );
    }
    // 8 KiB を超える body。
    let mut big = good.clone();
    big["request_url"] = json!("x".repeat(9 * 1024));
    assert_eq!(
        post(addr, "/courier/messages", Some(COURIER_SECRET), &big).await,
        400
    );
    // 無効な JSON と、Authorization が 2 つある要求。
    assert_eq!(
        post_raw(
            addr,
            "/courier/messages",
            Some(COURIER_SECRET),
            "{".to_string()
        )
        .await
        .0,
        400
    );
    let two = client()
        .post(format!("http://{addr}/courier/messages"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {COURIER_SECRET}"))
        .header("authorization", format!("Bearer {COURIER_SECRET}"))
        .body(good.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(two.status().as_u16(), 401);
    // permit_id は省略してもよい (null と同じ扱い)。
    let mut omitted = good.clone();
    omitted.as_object_mut().unwrap().remove("permit_id");
    assert_eq!(
        post(addr, "/courier/messages", Some(COURIER_SECRET), &omitted).await,
        204
    );
    // どの拒否でも service は呼ばれていない (最初の 1 件と、permit_id を省いた 1 件だけ)。
    assert_eq!(service.calls(), 2);
    assert_eq!(
        client()
            .get(format!("http://{addr}/courier/messages"))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        405
    );
    assert_eq!(post(addr, "/other", Some(COURIER_SECRET), &good).await, 404);
}

#[tokio::test]
async fn auth_mail_listener_rejects_peers_outside_the_allowlist() {
    let service = FakeService::new(Duration::ZERO);
    let other = vec![IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))];
    let addr = serve(service.clone(), config(other.clone(), other)).await;
    let body = courier_body("user@mail.example", None);
    assert_eq!(
        post(addr, "/courier/messages", Some(COURIER_SECRET), &body).await,
        403
    );
    assert_eq!(
        post(
            addr,
            "/auth-mail/permits",
            Some(PERMIT_SECRET),
            &json!({"purpose": "login", "recipient": "user@mail.example"})
        )
        .await,
        403
    );
    assert_eq!(service.calls(), 0);
}

#[tokio::test]
async fn auth_mail_permit_endpoint_validates_the_request_and_shapes_the_response() {
    let service = FakeService::new(Duration::ZERO);
    let addr = serve(service.clone(), config(loopback(), loopback())).await;
    let body = json!({"purpose": "login", "recipient": "User@Mail.example"});
    let (status, text) = post_raw(
        addr,
        "/auth-mail/permits",
        Some(PERMIT_SECRET),
        body.to_string(),
    )
    .await;
    assert_eq!(status, 200);
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        value,
        json!({"allowed": true, "permit_id": "0123456789abcdef0123456789abcdef"})
    );

    *service.permit.lock().unwrap() = PermitOutcome::Denied;
    let (_, text) = post_raw(
        addr,
        "/auth-mail/permits",
        Some(PERMIT_SECRET),
        body.to_string(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"allowed": false})
    );

    *service.permit.lock().unwrap() = PermitOutcome::Limited(PermitLimit {
        limit: SendLimit::Hourly,
        retry_at: time::Date::from_calendar_date(2026, time::Month::December, 24)
            .unwrap()
            .with_hms_milli(12, 0, 0, 200)
            .unwrap()
            .assume_utc(),
        retry_after_secs: 7,
    });
    let (_, text) = post_raw(
        addr,
        "/auth-mail/permits",
        Some(PERMIT_SECRET),
        body.to_string(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({
            "allowed": false,
            "limit": "hourly",
            "retry_at": "2026-12-24T12:00:00.2Z",
            "retry_after_secs": 7,
        })
    );

    let calls = service.calls();
    for (bearer, body) in [
        (None, body.clone()),
        (Some(COURIER_SECRET), body.clone()),
        (
            Some(PERMIT_SECRET),
            json!({"purpose": "email_change", "recipient": "u@mail.example"}),
        ),
        (
            Some(PERMIT_SECRET),
            json!({"purpose": "other", "recipient": "u@mail.example"}),
        ),
        (
            Some(PERMIT_SECRET),
            json!({"purpose": "login", "recipient": "bad"}),
        ),
        (
            Some(PERMIT_SECRET),
            json!({"purpose": "login", "recipient": "u@mail.example", "extra": 1}),
        ),
    ] {
        let status = post(addr, "/auth-mail/permits", bearer, &body).await;
        assert!(status == 401 || status == 400, "{status} {body}");
    }
    assert_eq!(service.calls(), calls);
}

#[tokio::test]
async fn auth_mail_requests_answer_503_five_seconds_after_they_were_received() {
    let service = FakeService::new(Duration::from_secs(30));
    let addr = serve(service, config(loopback(), loopback())).await;
    for (path, secret, body) in [
        (
            "/courier/messages",
            COURIER_SECRET,
            courier_body("user@mail.example", None),
        ),
        (
            "/auth-mail/permits",
            PERMIT_SECRET,
            json!({"purpose": "login", "recipient": "user@mail.example"}),
        ),
    ] {
        let started = std::time::Instant::now();
        let status = post(addr, path, Some(secret), &body).await;
        let elapsed = started.elapsed();
        assert_eq!(status, 503, "{path}");
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_millis(5500),
            "{path}: {elapsed:?}"
        );
    }
}

// ---- 実の AppModule と独立 DB (E4-2) ---------------------------------------------------------

struct Stack {
    iso: IsolatedDatabase,
    addr: SocketAddr,
    module: Arc<AppModule>,
    smtp: SmtpFixture,
}

async fn module_for(database: PostgresDatabase) -> Arc<AppModule> {
    kernel::ensure_generator_initialized();
    Arc::new(
        AppModule::new_for_test_database(
            database,
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init failed"),
    )
}

// ---- 実の SMTP adapter に繋ぐ fixture --------------------------------------------------------

const SMTP_USER: &str = "mailer";
const SMTP_PASSWORD: &str = "smtp-password-0123456789";
const SITE_HOST: &str = "emumet.example";

/// fixture の SMTP 応答 (本文を含む行)。`{lease}` は、応答する時点で DB にある lease_token に置き換える。
#[derive(Clone)]
struct SmtpReplies {
    auth: String,
    mail: String,
    rcpt: String,
    data_end: String,
    /// true なら STARTTLS を提示し、受けたら `220` の後に TLS ではない応答を返して切断する (TLS の失敗)。
    broken_starttls: bool,
}

impl Default for SmtpReplies {
    fn default() -> Self {
        Self {
            auth: "235 authenticated".to_string(),
            mail: "250 sender ok".to_string(),
            rcpt: "250 recipient ok".to_string(),
            data_end: "250 queued".to_string(),
            broken_starttls: false,
        }
    }
}

struct SmtpInner {
    replies: Mutex<SmtpReplies>,
    data_commands: AtomicUsize,
    mails: AtomicUsize,
    lease_pool: sqlx::PgPool,
    leases: Mutex<Vec<String>>,
}

impl SmtpInner {
    async fn render(&self, template: String) -> String {
        if !template.contains("{lease}") {
            return template;
        }
        let token = sqlx::query_scalar::<_, String>(
            "SELECT lease_token FROM auth_mail_outbox \
             WHERE status = 'sending' AND lease_token IS NOT NULL ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(&self.lease_pool)
        .await
        .ok()
        .flatten();
        match token {
            Some(token) => {
                self.leases.lock().unwrap().push(token.clone());
                template.replace("{lease}", &token)
            }
            None => template.replace("{lease}", "no-lease-found"),
        }
    }
}

/// 実際の TCP で話す小さな SMTP 模擬。DATA コマンドの回数を数える (fake の呼び出し回数とは別)。
struct SmtpFixture {
    port: u16,
    inner: Arc<SmtpInner>,
    task: JoinHandle<()>,
}

impl SmtpFixture {
    async fn start(replies: SmtpReplies, lease_pool: sqlx::PgPool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let inner = Arc::new(SmtpInner {
            replies: Mutex::new(replies),
            data_commands: AtomicUsize::new(0),
            mails: AtomicUsize::new(0),
            lease_pool,
            leases: Mutex::new(Vec::new()),
        });
        let shared = inner.clone();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(smtp_session(socket, shared.clone()));
            }
        });
        Self { port, inner, task }
    }

    fn set_replies(&self, replies: SmtpReplies) {
        *self.inner.replies.lock().unwrap() = replies;
    }

    fn data_commands(&self) -> usize {
        self.inner.data_commands.load(Ordering::SeqCst)
    }

    fn mails(&self) -> usize {
        self.inner.mails.load(Ordering::SeqCst)
    }

    fn leases(&self) -> Vec<String> {
        self.inner.leases.lock().unwrap().clone()
    }
}

impl Drop for SmtpFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn smtp_session(socket: tokio::net::TcpStream, inner: Arc<SmtpInner>) {
    let (read, mut write) = socket.into_split();
    let mut lines = BufReader::new(read).lines();
    if write.write_all(b"220 fixture ESMTP\r\n").await.is_err() {
        return;
    }
    let mut body: Option<String> = None;
    while let Ok(Some(line)) = lines.next_line().await {
        let replies = inner.replies.lock().unwrap().clone();
        let answer = if let Some(data) = body.as_mut() {
            if line == "." {
                body = None;
                inner.mails.fetch_add(1, Ordering::SeqCst);
                format!("{}\r\n", inner.render(replies.data_end).await)
            } else {
                data.push_str(&line);
                continue;
            }
        } else if line.starts_with("EHLO") {
            let starttls = if replies.broken_starttls {
                "250-STARTTLS\r\n"
            } else {
                ""
            };
            format!("250-fixture\r\n{starttls}250-AUTH PLAIN\r\n250 8BITMIME\r\n")
        } else if line == "STARTTLS" {
            let _ = write
                .write_all(b"220 ready to start TLS\r\nthis is not a TLS handshake\r\n")
                .await;
            break;
        } else if line.starts_with("AUTH") {
            format!("{}\r\n", inner.render(replies.auth).await)
        } else if line.starts_with("MAIL FROM") {
            format!("{}\r\n", inner.render(replies.mail).await)
        } else if line.starts_with("RCPT TO") {
            format!("{}\r\n", inner.render(replies.rcpt).await)
        } else if line == "DATA" {
            inner.data_commands.fetch_add(1, Ordering::SeqCst);
            body = Some(String::new());
            "354 send data\r\n".to_string()
        } else if line == "QUIT" {
            let _ = write.write_all(b"221 bye\r\n").await;
            break;
        } else {
            "250 ok\r\n".to_string()
        };
        if write.write_all(answer.as_bytes()).await.is_err() {
            break;
        }
    }
}

/// 実の `AppModule` に、fixture の SMTP と `AUTH_MAIL_SITE_HOST` を設定した実の adapter を繋ぐ。
async fn module_with_smtp(database: PostgresDatabase, port: u16, tls: &str) -> Arc<AppModule> {
    kernel::ensure_generator_initialized();
    let source = EnvSource::new()
        .with("REGISTRATION_SMTP_HOST", "127.0.0.1")
        .with("REGISTRATION_SMTP_PORT", &port.to_string())
        .with("REGISTRATION_SMTP_TLS", tls)
        .with("REGISTRATION_SMTP_USERNAME", SMTP_USER)
        .with("REGISTRATION_SMTP_PASSWORD", SMTP_PASSWORD)
        .with("REGISTRATION_EMAIL_FROM", "Emumet <no-reply@example.com>")
        .with("REGISTRATION_EMAIL_CANARY_ADDRESS", "canary@example.com")
        .with("AUTH_MAIL_SITE_HOST", SITE_HOST);
    Arc::new(
        AppModule::new_for_test_database(
            database,
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init failed")
        .with_registration_fixture(&source, "http://localhost:65535"),
    )
}

impl Stack {
    async fn start() -> Self {
        Self::start_with(SmtpReplies::default(), "plaintext").await
    }

    /// 独立 DB・実の listener・実の SMTP adapter (fixture の SMTP に接続)。
    async fn start_with(replies: SmtpReplies, tls: &str) -> Self {
        let iso = IsolatedDatabase::create().await;
        let smtp = SmtpFixture::start(replies, iso.pool.clone()).await;
        let module = module_with_smtp(iso.database.clone(), smtp.port, tls).await;
        let addr = serve(AuthMailApi(module.clone()), config(loopback(), loopback())).await;
        Self {
            iso,
            addr,
            module,
            smtp,
        }
    }

    /// worker と同じ `poll_once` を、`pending`・`sending` の行がなくなるまで回す。
    async fn deliver_all(&self) {
        let slots = Arc::new(Semaphore::new(super::worker::MAX_IN_FLIGHT));
        let give_up = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            super::worker::poll_once(&self.module, &slots).await;
            let open = self
                .count(
                    "SELECT count(*) FROM auth_mail_outbox WHERE status IN ('pending', 'sending')",
                )
                .await;
            if open == 0 {
                return;
            }
            assert!(
                tokio::time::Instant::now() < give_up,
                "delivery did not finish"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(&self.iso.pool)
            .await
            .unwrap()
    }

    async fn permit(&self, purpose: &str, recipient: &str) -> (u16, Value) {
        let (status, text) = post_raw(
            self.addr,
            "/auth-mail/permits",
            Some(PERMIT_SECRET),
            json!({"purpose": purpose, "recipient": recipient}).to_string(),
        )
        .await;
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    async fn courier(&self, recipient: &str, permit_id: Option<&str>) -> u16 {
        post(
            self.addr,
            "/courier/messages",
            Some(COURIER_SECRET),
            &courier_body(recipient, permit_id),
        )
        .await
    }
}

fn hash_of(recipient: &str) -> String {
    recipient_hash(&NormalizedEmail::parse(recipient).unwrap())
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_then_courier_stores_exactly_one_pending_row() {
    let stack = Stack::start().await;
    let (status, value) = stack.permit("login", "user@mail.example").await;
    assert_eq!(status, 200);
    let permit_id = value["permit_id"].as_str().unwrap().to_string();
    assert_eq!(permit_id.len(), 32);
    // 60 秒の間隔は同じ宛先の 2 回目に効く。
    let (_, second) = stack.permit("reauth", "user@mail.example").await;
    assert_eq!(second["allowed"], json!(false));
    assert_eq!(second["limit"], json!("interval"));
    assert!(second["retry_after_secs"].as_i64().unwrap() >= 1);
    assert!(second["retry_at"].as_str().unwrap().ends_with('Z'));
    assert!(second.get("permit_id").is_none());
    // 同じ到着だけを 9 回入れても、行は 1 つで permit の消費も 1 つ。
    for _ in 0..9 {
        assert_eq!(
            stack.courier("user@mail.example", Some(&permit_id)).await,
            204
        );
    }
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'pending'")
            .await,
        1
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );
    // 実際の adapter で worker を回しても、fixture が数えた SMTP の DATA は 1 回だけ。
    stack.deliver_all().await;
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'sent'")
            .await,
        1
    );
    assert_eq!(stack.smtp.data_commands(), 1);
    assert_eq!(stack.smtp.mails(), 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_reserved_address_and_closed_gate_never_get_a_permit() {
    let stack = Stack::start().await;
    let (status, value) = stack
        .permit("login", "probe@registration-canary.invalid")
        .await;
    assert_eq!((status, value), (200, json!({"allowed": false})));
    let (status, value) = stack.permit("registration", "user@mail.example").await;
    assert_eq!((status, value), (200, json!({"allowed": false})));
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_permits").await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_permit_answers_503_when_the_recipient_lock_is_held_for_six_seconds() {
    let stack = Stack::start().await;
    let hash = hash_of("locked@mail.example");
    let mut holder = stack.iso.pool.acquire().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_lock(hashtextextended('emumet/auth-mail/recipient:' || $1, 0))",
    )
    .bind(&hash)
    .execute(&mut *holder)
    .await
    .unwrap();
    let started = std::time::Instant::now();
    let (status, _) = stack.permit("login", "locked@mail.example").await;
    let elapsed = started.elapsed();
    assert_eq!(status, 503);
    assert!(
        elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_millis(5500),
        "{elapsed:?}"
    );
    sqlx::query("SELECT pg_advisory_unlock_all()")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_permits").await,
        0
    );
    // lock が外れた後は許可される。
    assert_eq!(stack.permit("login", "locked@mail.example").await.0, 200);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_courier_answers_503_when_the_permit_row_is_locked_and_succeeds_after_release() {
    let stack = Stack::start().await;
    let (_, value) = stack.permit("login", "row@mail.example").await;
    let permit_id = value["permit_id"].as_str().unwrap().to_string();
    let mut holder = stack.iso.pool.begin().await.unwrap();
    sqlx::query("SELECT permit_id FROM auth_mail_permits WHERE permit_id = $1 FOR UPDATE")
        .bind(&permit_id)
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    // lock を持ったまま 5 回届いても 503 で、行は 0。
    for _ in 0..5 {
        let started = std::time::Instant::now();
        assert_eq!(
            stack.courier("row@mail.example", Some(&permit_id)).await,
            503
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_millis(5600),
            "{elapsed:?}"
        );
    }
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        0
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NULL")
            .await,
        1
    );
    holder.rollback().await.unwrap();
    assert_eq!(
        stack.courier("row@mail.example", Some(&permit_id)).await,
        204
    );
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        1
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_endpoints_answer_503_when_the_only_pool_connection_is_busy() {
    let iso = IsolatedDatabase::create().await;
    let options = iso.pool.connect_options().as_ref().clone();
    let small = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(30))
        .connect_with(options)
        .await
        .unwrap();
    let module = module_for(PostgresDatabase::from_pool(small.clone())).await;
    let addr = serve(AuthMailApi(module), config(loopback(), loopback())).await;
    let _busy = small.acquire().await.unwrap();
    for (path, secret, body) in [
        (
            "/courier/messages",
            COURIER_SECRET,
            courier_body(
                "pool@mail.example",
                Some("0123456789abcdef0123456789abcdef"),
            ),
        ),
        (
            "/auth-mail/permits",
            PERMIT_SECRET,
            json!({"purpose": "login", "recipient": "pool@mail.example"}),
        ),
    ] {
        let started = std::time::Instant::now();
        assert_eq!(post(addr, path, Some(secret), &body).await, 503, "{path}");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_millis(5500),
            "{path}: {elapsed:?}"
        );
    }
}

/// 上流 (実 listener) の応答を受けた後、下流には返さずに接続を切る TCP proxy。
async fn lossy_proxy(upstream: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let read = client.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&buffer[..read]);
                    let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if request.len() >= head_end + 4 + length {
                        break;
                    }
                }
                let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await else {
                    return;
                };
                server.write_all(&request).await.unwrap();
                let mut response = Vec::new();
                loop {
                    let read = server.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    response.extend_from_slice(&buffer[..read]);
                    if response.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                // 応答を受けたが、下流には返さずに切る。
                drop(server);
                drop(client);
            });
        }
    });
    addr
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_response_lost_after_commit_is_absorbed_by_the_retry() {
    let stack = Stack::start().await;
    let (_, value) = stack.permit("login", "lost@mail.example").await;
    let permit_id = value["permit_id"].as_str().unwrap().to_string();
    let proxy = lossy_proxy(stack.addr).await;
    let lost = client()
        .post(format!("http://{proxy}/courier/messages"))
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {COURIER_SECRET}"))
        .body(courier_body("lost@mail.example", Some(&permit_id)).to_string())
        .send()
        .await;
    assert!(lost.is_err(), "the sender must see a failure");
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        1
    );
    // 再到達は重複として 204 で、行も消費も増えない。
    assert_eq!(
        stack.courier("lost@mail.example", Some(&permit_id)).await,
        204
    );
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        1
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );
    stack.deliver_all().await;
    assert_eq!(stack.smtp.data_commands(), 1);
    assert_eq!(stack.smtp.mails(), 1);
}

// ---- commit が受信から 5 秒より後に終わる (deferred trigger。E4-2) ------------------------------

/// outbox の INSERT を commit まで遅らせる deferred trigger を仕掛ける。`committed` が真なら、
/// 要求側の `statement_timeout` (残り時間) による取消しを関数の中で受け止めるので、commit は期限の後に成立する。
/// 偽なら、遅延の後に必ず失敗させるので、commit は取り消される。
async fn install_slow_commit(stack: &Stack, committed: bool) {
    let tail = if committed {
        ""
    } else {
        "RAISE EXCEPTION 'e4 deferred commit aborted';"
    };
    let function = format!(
        "CREATE FUNCTION e4_slow_commit() RETURNS trigger LANGUAGE plpgsql AS $body$ \
         BEGIN \
           BEGIN PERFORM pg_sleep(8); EXCEPTION WHEN query_canceled THEN NULL; END; \
           {tail} \
           RETURN NULL; \
         END $body$"
    );
    sqlx::query(&function)
        .execute(&stack.iso.pool)
        .await
        .unwrap();
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER e4_slow_commit AFTER INSERT ON auth_mail_outbox \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION e4_slow_commit()",
    )
    .execute(&stack.iso.pool)
    .await
    .unwrap();
}

/// trigger を無効にする。実行中の commit が持つ表の lock を待つので、その commit の終了を待つ barrier にもなる。
async fn wait_for_slow_commit(stack: &Stack) {
    tokio::time::timeout(
        Duration::from_secs(20),
        sqlx::query("ALTER TABLE auth_mail_outbox DISABLE TRIGGER e4_slow_commit")
            .execute(&stack.iso.pool),
    )
    .await
    .expect("the deferred commit did not finish")
    .unwrap();
}

async fn deferred_commit_case(committed: bool) {
    let stack = Stack::start().await;
    let (status, value) = stack.permit("login", "deferred@mail.example").await;
    assert_eq!(status, 200);
    let permit_id = value["permit_id"].as_str().unwrap().to_string();
    install_slow_commit(&stack, committed).await;

    let started = std::time::Instant::now();
    assert_eq!(
        stack
            .courier("deferred@mail.example", Some(&permit_id))
            .await,
        503
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(4500) && elapsed <= Duration::from_millis(5500),
        "{elapsed:?}"
    );

    wait_for_slow_commit(&stack).await;
    let (rows, consumed) = if committed { (1, 1) } else { (0, 0) };
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        rows
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        consumed
    );

    // 再到達は、commit が成立していたなら重複として、取り消されていたなら新規として、204 で 1 行・消費 1 に収束する。
    assert_eq!(
        stack
            .courier("deferred@mail.example", Some(&permit_id))
            .await,
        204
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'pending'")
            .await,
        1
    );
    assert_eq!(
        stack.count("SELECT count(*) FROM auth_mail_outbox").await,
        1
    );
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_permits WHERE consumed_at IS NOT NULL")
            .await,
        1
    );

    // 実際の SMTP adapter と fixture で、DATA は 1 回だけ。
    stack.deliver_all().await;
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'sent'")
            .await,
        1
    );
    assert_eq!(stack.smtp.data_commands(), 1);
    assert_eq!(stack.smtp.mails(), 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_commit_finishing_after_the_deadline_answers_503_and_converges_on_retry() {
    deferred_commit_case(true).await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_commit_aborted_after_the_deadline_answers_503_and_converges_on_retry() {
    deferred_commit_case(false).await;
}

// ---- 製品ログの非露出 (E4-6・E4-OBS) ---------------------------------------------------------

const REPLY_MARKER: &str = "smtp-reply-marker-7c1d2e";
const REQUEST_URL: &str =
    "https://kratos.example/self-service/login?flow=leak-flow-id-5a9b&refresh=true";
const WRONG_BEARER: &str = "wrong-bearer-token-0123456789abcdefghij";

impl Stack {
    async fn courier_with_url(&self, recipient: &str, permit_id: Option<&str>) -> u16 {
        let mut body = courier_body(recipient, permit_id);
        body["request_url"] = json!(REQUEST_URL);
        post(self.addr, "/courier/messages", Some(COURIER_SECRET), &body).await
    }

    /// 用途が reauth の permit を取って、同じ宛先に届ける (`REQUEST_URL` の `refresh=true` は reauth になる)。
    async fn arrive_with_permit(&self, recipient: &str) -> String {
        let (status, value) = self.permit("reauth", recipient).await;
        assert_eq!(status, 200);
        let permit_id = value["permit_id"].as_str().unwrap().to_string();
        assert_eq!(
            self.courier_with_url(recipient, Some(&permit_id)).await,
            204
        );
        permit_id
    }
}

fn echoing(parts: &[&str]) -> String {
    format!("{REPLY_MARKER} {}", parts.join(" "))
}

/// コードは 6 桁の数字しか受け付けないので、時刻の小数部が検査値と偶然一致することがある。
/// 行頭の時刻の欄 (subscriber が書くもので、アプリの値は入らない) だけを除く。
fn without_line_timestamps(logs: &str) -> String {
    logs.split_inclusive('\n')
        .map(without_line_timestamp)
        .collect()
}

/// 行が tracing の「時刻 レベル」で始まるときだけ、時刻を除いた残りを返す。
fn without_line_timestamp(line: &str) -> &str {
    const SHAPE: &[u8] = b"0000-00-00T00:00:00.000000Z";
    let Some((timestamp, rest)) = line.split_at_checked(SHAPE.len()) else {
        return line;
    };
    let is_timestamp = timestamp.bytes().zip(SHAPE).all(|(byte, &shape)| {
        if shape == b'0' {
            byte.is_ascii_digit()
        } else {
            byte == shape
        }
    });
    let level = rest.trim_start_matches(' ');
    let has_level = rest.starts_with(' ')
        && ["TRACE ", "DEBUG ", "INFO ", "WARN ", "ERROR "]
            .iter()
            .any(|name| level.starts_with(name));
    if is_timestamp && has_level {
        rest
    } else {
        line
    }
}

fn assert_code_absent(capture: &LogCapture) {
    let logs = capture.text();
    assert!(
        !without_line_timestamps(&logs).contains(CODE),
        "`code` leaked into the tracing output:\n{logs}"
    );
}

#[test]
fn auth_mail_code_leak_check_skips_only_the_leading_log_timestamp() {
    let found = |logs: &str| without_line_timestamps(logs).contains(CODE);

    // 実際の subscriber が書く行の時刻が除かれる。
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    let stripped = without_line_timestamps(&capture.text());
    assert!(stripped.starts_with("  INFO "), "{stripped}");

    for level in ["TRACE", "DEBUG", " INFO", " WARN", "ERROR"] {
        let line = format!("2026-01-01T17:29:12.{CODE}Z {level} connecting\n");
        assert!(!found(&format!("{line}{line}")), "{line}");
    }
    for leaked in [
        format!("2026-01-01T17:29:12.{CODE}Z  WARN code={CODE}\n"),
        format!("2026-01-01T17:29:12.000000Z  INFO at=2026-01-01T17:29:12.{CODE}Z\n"),
        format!("first line\nat 17:29:12.{CODE}\n"),
        format!("first line\n2026-01-01T17:29:12.{CODE}Z\n"),
        format!("outbox_id=71{CODE}"),
        format!("url=%20{CODE}"),
        format!("elapsed_secs=0.000{CODE}5"),
    ] {
        assert!(found(&leaked), "{leaked}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_listener_and_real_adapter_never_log_values_codes_or_leases() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");

    let stack = Stack::start().await;
    let mut recipients: Vec<String> = Vec::new();
    let mut permits: Vec<String> = Vec::new();

    // 値を含む SMTP 応答 (宛先・コード・SMTP の password・実際の lease_token を echo する)。
    let reply = |status: &str, recipient: &str| {
        format!(
            "{status} {}",
            echoing(&[recipient, CODE, SMTP_PASSWORD, "{lease}", REQUEST_URL])
        )
    };

    // 成功 (応答本文が値を echo しても出ない)。
    stack.smtp.set_replies(SmtpReplies {
        data_end: reply("250", "leak-ok@mail.example"),
        ..SmtpReplies::default()
    });
    recipients.push("leak-ok@mail.example".to_string());
    permits.push(stack.arrive_with_permit("leak-ok@mail.example").await);
    stack.deliver_all().await;

    // 本文の後の 5xx (permanent)、MAIL FROM への 451 (temporary)、AUTH への 535 (設定不正)、RCPT への 550。
    let failures = [
        (
            "leak-permanent@mail.example",
            SmtpReplies {
                data_end: reply("554", "leak-permanent@mail.example"),
                ..SmtpReplies::default()
            },
        ),
        (
            "leak-temporary@mail.example",
            SmtpReplies {
                mail: reply("451", "leak-temporary@mail.example"),
                ..SmtpReplies::default()
            },
        ),
        (
            "leak-auth@mail.example",
            SmtpReplies {
                auth: reply("535", "leak-auth@mail.example"),
                ..SmtpReplies::default()
            },
        ),
        (
            "leak-rcpt@mail.example",
            SmtpReplies {
                rcpt: reply("550", "leak-rcpt@mail.example"),
                ..SmtpReplies::default()
            },
        ),
    ];
    for (recipient, replies) in failures {
        stack.smtp.set_replies(replies);
        recipients.push(recipient.to_string());
        permits.push(stack.arrive_with_permit(recipient).await);
        stack.deliver_all().await;
    }

    // 到着の抑止 (unknown template・permit なし・宛先違い)、境界の拒否 (認証・形式)。
    let mut unknown_template = courier_body("leak-unknown@mail.example", None);
    unknown_template["template_type"] = json!("verification_code_valid");
    unknown_template["request_url"] = json!(REQUEST_URL);
    assert_eq!(
        post(
            stack.addr,
            "/courier/messages",
            Some(COURIER_SECRET),
            &unknown_template
        )
        .await,
        204
    );
    assert_eq!(
        stack
            .courier_with_url("leak-missing@mail.example", None)
            .await,
        204
    );
    let (_, other) = stack.permit("login", "leak-owner@mail.example").await;
    let other_permit = other["permit_id"].as_str().unwrap().to_string();
    assert_eq!(
        stack
            .courier_with_url("leak-mismatch@mail.example", Some(&other_permit))
            .await,
        204
    );
    let mut bad_code = courier_body("leak-badcode@mail.example", None);
    bad_code["code"] = json!("12ab56");
    bad_code["request_url"] = json!(REQUEST_URL);
    assert_eq!(
        post(
            stack.addr,
            "/courier/messages",
            Some(COURIER_SECRET),
            &bad_code
        )
        .await,
        400
    );
    assert_eq!(
        post(
            stack.addr,
            "/courier/messages",
            Some(WRONG_BEARER),
            &courier_body("leak-unauth@mail.example", None)
        )
        .await,
        401
    );
    assert_eq!(
        post(
            stack.addr,
            "/auth-mail/permits",
            Some(WRONG_BEARER),
            &json!({"purpose": "login", "recipient": "leak-unauth@mail.example"})
        )
        .await,
        401
    );
    assert_eq!(
        post(
            stack.addr,
            "/auth-mail/permits",
            Some(COURIER_SECRET),
            &json!({"purpose": "login", "recipient": "leak-unauth@mail.example"})
        )
        .await,
        401
    );
    for recipient in [
        "leak-unknown@mail.example",
        "leak-missing@mail.example",
        "leak-owner@mail.example",
        "leak-mismatch@mail.example",
        "leak-badcode@mail.example",
        "leak-unauth@mail.example",
    ] {
        recipients.push(recipient.to_string());
    }
    permits.push(other_permit);

    // 自己点検: 製品のログを実際に捕まえている (失敗した試行 4 件と抑止の warn)。
    let logs = capture.text();
    let failed_attempts = logs
        .lines()
        .filter(|line| line.contains("auth mail delivery attempt failed"))
        .count();
    assert_eq!(failed_attempts, 4, "{logs}");
    capture.assert_sees("auth mail suppressed");
    let leases = stack.smtp.leases();
    assert!(
        leases.len() >= 5 && leases.iter().all(|lease| !lease.is_empty()),
        "{leases:?}"
    );

    let mut forbidden: Vec<(String, String)> = Vec::new();
    for recipient in &recipients {
        forbidden.push(("recipient".to_string(), recipient.clone()));
        let local = recipient.split('@').next().unwrap().to_string();
        forbidden.push(("local part".to_string(), local));
        forbidden.push(("recipient hash".to_string(), hash_of(recipient)));
    }
    for permit in &permits {
        forbidden.push(("permit_id".to_string(), permit.clone()));
    }
    for lease in &leases {
        forbidden.push(("lease_token".to_string(), lease.clone()));
    }
    for (label, value) in [
        ("domain", "mail.example"),
        ("request_url", REQUEST_URL),
        ("request flow id", "leak-flow-id-5a9b"),
        ("courier secret", COURIER_SECRET),
        ("permit secret", PERMIT_SECRET),
        ("wrong bearer", WRONG_BEARER),
        ("smtp password", SMTP_PASSWORD),
        ("smtp reply body", REPLY_MARKER),
        ("site host", SITE_HOST),
    ] {
        forbidden.push((label.to_string(), value.to_string()));
    }
    let forbidden: Vec<(&str, &str)> = forbidden
        .iter()
        .map(|(label, value)| (label.as_str(), value.as_str()))
        .collect();
    capture.assert_absent(&forbidden);
    assert_code_absent(&capture);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_starttls_handshake_failure_through_the_real_adapter_logs_only_id_reason_and_stage(
) {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");

    // STARTTLS を受けた fixture が handshake をせずに切るので、実の adapter の TLS 段階で失敗する。
    let replies = SmtpReplies {
        broken_starttls: true,
        ..SmtpReplies::default()
    };
    let stack = Stack::start_with(replies, "starttls").await;
    let recipient = "leak-tls@mail.example";
    let permit_id = stack.arrive_with_permit(recipient).await;
    stack.deliver_all().await;
    assert_eq!(stack.smtp.data_commands(), 0);
    assert_eq!(
        stack
            .count("SELECT count(*) FROM auth_mail_outbox WHERE status = 'sent'")
            .await,
        0
    );
    let id: i64 = sqlx::query_scalar("SELECT id FROM auth_mail_outbox")
        .fetch_one(&stack.iso.pool)
        .await
        .unwrap();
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
    // lettre は handshake の失敗を接続の失敗として返す (`is_tls` は証明書の検査などの経路だけ)。
    assert!(lines[0].contains("reason=ConnectFailed"), "{}", lines[0]);
    assert!(lines[0].contains("stage=StartTls"), "{}", lines[0]);
    capture.assert_absent(&[
        ("recipient", recipient),
        ("local part", "leak-tls"),
        ("permit_id", permit_id.as_str()),
        ("request_url", REQUEST_URL),
        ("smtp password", SMTP_PASSWORD),
        ("site host", SITE_HOST),
    ]);
    assert_code_absent(&capture);
}
