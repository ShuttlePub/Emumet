//! E5 が内部 listener に足す登録の経路の試験。本番と同じ組み立て (`listener_app`) を TCP で呼び、
//! 独立 DB の実の `AppModule` で確かめる。

use super::*;
use crate::handler::AppModule;
use application::service::auth_mail::run_auth_mail_cleanup;
use driver::database::isolated_db::IsolatedDatabase;
use driver::database::PostgresDatabase;
use serde_json::{json, Value};
use std::net::Ipv4Addr;

const COURIER_SECRET: &str = "courier-secret-0123456789abcdefghijklmnop";
const PERMIT_SECRET: &str = "permit-secret-0123456789abcdefghijklmnopqr";
const SOURCES: &str = "/auth-mail/registration-sources";

struct Stack {
    iso: IsolatedDatabase,
    addr: SocketAddr,
    module: Arc<AppModule>,
}

async fn stack() -> Stack {
    kernel::ensure_generator_initialized();
    let iso = IsolatedDatabase::create().await;
    let database: PostgresDatabase = iso.database.clone();
    let module = Arc::new(
        AppModule::new_for_test_database(
            database,
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init failed"),
    );
    let config = AuthMailConfig {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        courier_secret: COURIER_SECRET.to_string(),
        permit_secret: PERMIT_SECRET.to_string(),
        courier_peers: vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
        permit_peers: vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = listener_app(config, AuthMailApi(module.clone()));
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Stack { iso, addr, module }
}

async fn post(addr: SocketAddr, path: &str, bearer: Option<&str>, body: &Value) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .body(body.to_string());
    if let Some(bearer) = bearer {
        request = request.header("authorization", format!("Bearer {bearer}"));
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

impl Stack {
    async fn pass(&self, source_hash: &str) -> (u16, Value) {
        let body = json!({ "source_hash": source_hash });
        post(self.addr, SOURCES, Some(PERMIT_SECRET), &body).await
    }

    /// `count` 行を `age` 秒前に通したことにする。
    async fn seed(&self, source_hash: &str, count: i32, age: i32) {
        sqlx::query(
            "INSERT INTO auth_registration_sources (source_hash, passed_at) \
             SELECT $1, clock_timestamp() - make_interval(secs => $3) FROM generate_series(1, $2)",
        )
        .bind(source_hash)
        .bind(count)
        .bind(f64::from(age))
        .execute(&self.iso.pool)
        .await
        .unwrap();
    }

    async fn rows(&self, source_hash: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM auth_registration_sources WHERE source_hash = $1")
            .bind(source_hash)
            .fetch_one(&self.iso.pool)
            .await
            .unwrap()
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread")]
async fn auth_mail_registration_sources_pass_twenty_an_hour_even_at_once() {
    let stack = stack().await;
    stack.seed("a", 19, 3_500).await;
    stack.seed("a", 3, 3_700).await;

    let (first, second) = tokio::join!(stack.pass("a"), stack.pass("a"));
    let mut allowed = [first, second].map(|(status, body)| {
        assert_eq!(status, 200, "{body}");
        body["allowed"].as_bool().unwrap()
    });
    allowed.sort();
    assert_eq!(allowed, [false, true]);
    assert_eq!(stack.rows("a").await, 23);

    assert_eq!(stack.pass("a").await, (200, json!({ "allowed": false })));
    assert_eq!(stack.rows("a").await, 23, "a refusal is not recorded");
    assert_eq!(stack.pass("b").await, (200, json!({ "allowed": true })));
    assert_eq!(stack.rows("b").await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_registration_sources_are_purged_after_two_hours() {
    let stack = stack().await;
    stack.seed("old", 2, 7_300).await;
    stack.seed("kept", 2, 7_100).await;

    run_auth_mail_cleanup(&*stack.module, || false)
        .await
        .unwrap();

    assert_eq!(stack.rows("old").await, 0);
    assert_eq!(stack.rows("kept").await, 2);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_registration_sources_take_only_the_permit_credentials() {
    let stack = stack().await;
    let body = json!({ "source_hash": "a" });

    for bearer in [None, Some(COURIER_SECRET), Some("wrong")] {
        assert_eq!(post(stack.addr, SOURCES, bearer, &body).await.0, 401);
    }
    for body in [
        json!({}),
        json!({ "source_hash": "" }),
        json!({ "source_hash": "a b" }),
        json!({ "source_hash": "a".repeat(129) }),
        json!({ "source_hash": "a", "extra": 1 }),
    ] {
        let status = post(stack.addr, SOURCES, Some(PERMIT_SECRET), &body)
            .await
            .0;
        assert_eq!(status, 400, "{body}");
    }
    assert_eq!(stack.rows("a").await, 0);
    let unknown = post(stack.addr, "/auth-mail/unknown", Some(PERMIT_SECRET), &body).await;
    assert_eq!(unknown.0, 404);
}

#[test]
fn auth_mail_registration_paths_are_not_part_of_the_public_router() {
    assert!(!crate::openapi::generate_openapi_json().contains("/auth-mail/"));
}
