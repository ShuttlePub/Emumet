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
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

impl Stack {
    async fn start() -> Self {
        let iso = IsolatedDatabase::create().await;
        let module = module_for(iso.database.clone()).await;
        let addr = serve(AuthMailApi(module), config(loopback(), loopback())).await;
        Self { iso, addr }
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
}
