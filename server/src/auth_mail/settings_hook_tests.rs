//! SP-4 and SS-4a: the settings hooks on the production listener composition, over TCP, against a
//! fake Kratos and a fake Keto. The admin role is judged by the production `IdentityAdminJudge` on
//! an isolated database.

use super::config::{
    AuthMailConfig, ENV_COURIER_SECRET, ENV_PERMIT_SECRET, ENV_SETTINGS_HOOK_PEERS,
    ENV_SETTINGS_HOOK_SECRET, ENV_SETTINGS_HOOK_SECRET_FILE,
};
use super::*;
use crate::api::resolve_auth_account_id;
use crate::auth::OidcAuthInfo;
use crate::handler::AppModule;
use driver::database::isolated_db::IsolatedDatabase;
use driver::registration_protection::EnvSource;
use kernel::test_utils::LogCapture;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use wiremock::matchers::{header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const COURIER_SECRET: &str = "courier-secret-0123456789abcdefghijklmnop";
const PERMIT_SECRET: &str = "permit-secret-0123456789abcdefghijklmnopqr";
const GUARD_SECRET: &str = "guard-secret-0123456789abcdefghijklmnopqrs";
const SETTINGS_SECRET: &str = "settings-secret-0123456789abcdefghijklmnop";
const COOKIE: &str = "MTczNTc0fixture-session-cookie-value";
const ISSUER: &str = "https://issuer.settings-hook.example";
const ROUTE: &str = "/auth-settings/hook";
const PERSISTED: &str = "/auth-settings/hook/persisted";
const FLOW: &str = "flow-1";

struct Stack {
    iso: IsolatedDatabase,
    module: Arc<AppModule>,
    kratos: MockServer,
    keto: MockServer,
    addr: SocketAddr,
    identity: String,
}

async fn stack_with(settings_secret: Option<&str>, peer: Ipv4Addr) -> Stack {
    kernel::ensure_generator_initialized();
    let iso = IsolatedDatabase::create().await;
    let kratos = MockServer::start().await;
    let keto = MockServer::start().await;
    let module = Arc::new(
        AppModule::new_for_test_database(
            iso.database.clone(),
            "http://localhost:65535".to_string(),
            kratos.uri(),
            keto.uri(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init failed")
        .with_token_issuer(ISSUER),
    );
    let config = AuthMailConfig {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        courier_secret: COURIER_SECRET.to_string(),
        permit_secret: PERMIT_SECRET.to_string(),
        courier_peers: vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
        permit_peers: vec![IpAddr::from(Ipv4Addr::LOCALHOST)],
        settings_hook_secret: settings_secret.map(str::to_string),
        settings_hook_peers: vec![IpAddr::from(peer)],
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
    Stack {
        iso,
        module,
        kratos,
        keto,
        addr,
        identity: uuid::Uuid::new_v4().to_string(),
    }
}

async fn stack() -> Stack {
    stack_with(Some(SETTINGS_SECRET), Ipv4Addr::LOCALHOST).await
}

impl Stack {
    fn body(&self) -> Value {
        json!({"method": "passkey", "identity_id": self.identity, "session_cookie": COOKIE,
            "flow_id": FLOW})
    }

    /// The identity session of [`COOKIE`], authenticated `age` ago by `methods`, of an identity
    /// without any credential.
    async fn session(&self, identity_id: &str, methods: &[&str], age: Duration) {
        self.session_with(identity_id, methods, age, json!({}))
            .await;
    }

    async fn session_with(
        &self,
        identity_id: &str,
        methods: &[&str],
        age: Duration,
        credentials: Value,
    ) {
        let authenticated_at = OffsetDateTime::now_utc() - age;
        let history: Vec<Value> = methods
            .iter()
            .map(|method| {
                let completed_at = authenticated_at.format(&Rfc3339).unwrap();
                json!({ "method": method, "completed_at": completed_at })
            })
            .collect();
        self.answers(
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "session-1",
                "active": true,
                "authenticated_at": authenticated_at.format(&Rfc3339).unwrap(),
                "authentication_methods": history,
                "identity": { "id": identity_id, "traits": {} }
            })),
            ResponseTemplate::new(200).set_body_json(json!({ "credentials": credentials })),
        )
        .await;
    }

    async fn answers(&self, whoami: ResponseTemplate, credentials: ResponseTemplate) {
        self.kratos.reset().await;
        Mock::given(method("GET"))
            .and(path("/sessions/whoami"))
            .and(header(
                "cookie",
                format!("ory_kratos_session={COOKIE}").as_str(),
            ))
            .respond_with(whoami)
            .mount(&self.kratos)
            .await;
        Mock::given(method("GET"))
            .and(path_regex("^/admin/identities/[^/]+$"))
            .respond_with(credentials)
            .mount(&self.kratos)
            .await;
    }

    async fn keto_answers(&self, answer: ResponseTemplate) {
        self.keto.reset().await;
        Mock::given(method("POST"))
            .and(path("/relation-tuples/check"))
            .respond_with(answer)
            .mount(&self.keto)
            .await;
    }

    async fn keto_admin(&self, admin: bool) {
        self.keto_answers(ResponseTemplate::new(200).set_body_json(json!({ "allowed": admin })))
            .await;
    }

    /// The auth host and account an access token of this identity resolves to.
    async fn use_the_api(&self) {
        resolve_auth_account_id(
            &self.module,
            OidcAuthInfo {
                issuer: ISSUER.to_string(),
                subject: self.identity.clone(),
            },
        )
        .await
        .unwrap();
    }

    async fn auth_rows(&self) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM auth_hosts), (SELECT count(*) FROM auth_accounts)",
        )
        .fetch_one(&self.iso.pool)
        .await
        .unwrap()
    }

    /// `(session, flow, method, as_admin, state)` of the first registrations of the identity.
    async fn registrations(&self) -> Vec<(String, String, String, bool, String)> {
        sqlx::query_as(
            "SELECT kratos_session_id, flow_id, method, as_admin, state \
             FROM auth_first_registrations WHERE identity_id = $1 ORDER BY 1, 2",
        )
        .bind(&self.identity)
        .fetch_all(&self.iso.pool)
        .await
        .unwrap()
    }

    async fn sql(&self, sql: &str) {
        sqlx::query(sql).execute(&self.iso.pool).await.unwrap();
    }

    /// An identity that used the API and is an instance admin.
    async fn make_admin(&self) {
        self.use_the_api().await;
        self.keto_admin(true).await;
    }

    async fn post(&self, bearers: &[&str], body: &str) -> (u16, String) {
        self.post_to(ROUTE, bearers, body).await
    }

    /// The answer of the hook after persisting: 204 whatever becomes of the record.
    async fn report(&self, body: &str) {
        let answer = self.post_to(PERSISTED, &[SETTINGS_SECRET], body).await;
        assert_eq!(answer, (204, String::new()), "{body}");
    }

    async fn post_to(&self, route: &str, bearers: &[&str], body: &str) -> (u16, String) {
        let mut request = reqwest::Client::new()
            .post(format!("http://{}{route}", self.addr))
            .header("content-type", "application/json")
            .body(body.to_string());
        for bearer in bearers {
            request = request.header("authorization", format!("Bearer {bearer}"));
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    /// `204`, or the message id of a refusal.
    async fn judge(&self, body: &str) -> u64 {
        let (status, text) = self.post(&[SETTINGS_SECRET], body).await;
        assert!(!text.contains(COOKIE) && !text.contains(SETTINGS_SECRET));
        if status == 204 {
            return 204;
        }
        assert_eq!(status, 403, "{text}");
        let answer: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(answer["messages"][0]["instance_ptr"], "#/");
        assert_eq!(answer["messages"][0]["messages"][0]["type"], "error");
        answer["messages"][0]["messages"][0]["id"].as_u64().unwrap()
    }
}

const REAUTH: u64 = 4_000_101;
const OTHER: u64 = 4_000_199;

fn a_passkey() -> Value {
    json!({"passkey": {"config": {"credentials": [{"id": "a2V5"}]}}})
}

fn registration(state: &str) -> (String, String, String, bool, String) {
    (
        "session-1".into(),
        FLOW.into(),
        "passkey".into(),
        true,
        state.into(),
    )
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_hook_needs_its_own_bearer_from_an_allowed_peer() {
    let stack = stack().await;
    let body = stack.body().to_string();
    for bearers in [
        &[][..],
        &[PERMIT_SECRET],
        &[COURIER_SECRET],
        &[SETTINGS_SECRET, SETTINGS_SECRET],
    ] {
        for route in [ROUTE, PERSISTED] {
            let status = stack.post_to(route, bearers, &body).await.0;
            assert_eq!(status, 401, "{route} {bearers:?}");
        }
    }
    let elsewhere = stack_with(Some(SETTINGS_SECRET), Ipv4Addr::new(192, 0, 2, 1)).await;
    // Without a secret there is no route, so Kratos cannot persist the change.
    let absent = stack_with(None, Ipv4Addr::LOCALHOST).await;
    for route in [ROUTE, PERSISTED] {
        let refused = elsewhere.post_to(route, &[SETTINGS_SECRET], &body).await;
        assert_eq!(refused.0, 403, "{route}");
        let missing = absent.post_to(route, &[SETTINGS_SECRET], &body).await;
        assert_eq!(missing.0, 404, "{route}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_hook_allows_only_a_recently_verified_session_of_the_identity() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");
    let stack = stack().await;
    let body = stack.body().to_string();
    let second = Duration::seconds(1);

    stack.session(&stack.identity, &["code"], second).await;
    assert_eq!(stack.judge(&body).await, 204);
    stack
        .session(&stack.identity, &["code"], Duration::minutes(16))
        .await;
    assert_eq!(stack.judge(&body).await, REAUTH);

    stack.session(&stack.identity, &["code"], second).await;
    let without_cookie = json!({"method": "passkey", "identity_id": stack.identity,
        "session_cookie": null, "flow_id": FLOW});
    let extra = json!({"method": "passkey", "identity_id": stack.identity,
        "session_cookie": COOKIE, "flow_id": FLOW, "extra": "x"});
    let other_method = json!({"method": "totp", "identity_id": stack.identity,
        "session_cookie": COOKIE, "flow_id": FLOW});
    let no_identity = json!({"method": "passkey", "session_cookie": COOKIE, "flow_id": FLOW});
    let no_flow =
        json!({"method": "passkey", "identity_id": stack.identity, "session_cookie": COOKIE});
    for refused in [
        without_cookie.to_string(),
        extra.to_string(),
        other_method.to_string(),
        no_identity.to_string(),
        no_flow.to_string(),
        "not json".to_string(),
        format!(
            "{{\"method\":\"passkey\",\"pad\":\"{}\"}}",
            "x".repeat(20_000)
        ),
    ] {
        assert_eq!(stack.judge(&refused).await, OTHER, "{refused:.80}");
    }

    stack.session("another-identity", &["code"], second).await;
    assert_eq!(stack.judge(&body).await, OTHER, "identity mismatch");
    stack.session(&stack.identity, &["totp"], second).await;
    assert_eq!(stack.judge(&body).await, OTHER, "cannot be judged");
    stack
        .answers(ResponseTemplate::new(401), ResponseTemplate::new(200))
        .await;
    assert_eq!(stack.judge(&body).await, OTHER, "unknown session");
    stack.session(&stack.identity, &["code"], second).await;
    Mock::given(method("GET"))
        .and(path_regex("^/admin/identities/[^/]+$"))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .mount(&stack.kratos)
        .await;
    assert_eq!(stack.judge(&body).await, OTHER, "admin API");

    let logs = capture.text();
    assert!(!logs.contains(COOKIE), "{logs}");
    assert!(!logs.contains(SETTINGS_SECRET), "{logs}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_production_judge_finds_an_admin_without_creating_anything() {
    let stack = stack().await;
    let body = stack.body().to_string();
    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;
    stack.keto_admin(true).await;

    // Neither the host nor the account exists, then only the account is missing: a general
    // identity, whatever Keto would say.
    assert_eq!(stack.auth_rows().await, (0, 0));
    assert_eq!(stack.judge(&body).await, 204);
    assert_eq!(stack.auth_rows().await, (0, 0));
    let other = Stack {
        identity: uuid::Uuid::new_v4().to_string(),
        ..stack
    };
    other.use_the_api().await;
    let stack = Stack {
        identity: uuid::Uuid::new_v4().to_string(),
        ..other
    };
    let body = stack.body().to_string();
    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;
    assert_eq!(stack.judge(&body).await, 204);
    assert_eq!(stack.auth_rows().await, (1, 1));

    // The account an access token of this identity uses: an admin needs more than a code.
    stack.use_the_api().await;
    stack
        .session_with(
            &stack.identity,
            &["code"],
            Duration::seconds(1),
            a_passkey(),
        )
        .await;
    assert_eq!(stack.judge(&body).await, REAUTH);
    assert!(stack.registrations().await.is_empty());

    // Without any credential this is the first registration of the admin.
    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;
    assert_eq!(stack.judge(&body).await, 204);
    assert_eq!(stack.registrations().await, [registration("pending")]);
    stack.keto_admin(false).await;
    assert_eq!(stack.judge(&body).await, 204);
    assert_eq!(stack.auth_rows().await, (1, 2));

    stack.keto_answers(ResponseTemplate::new(500)).await;
    assert_eq!(stack.judge(&body).await, OTHER, "Keto");
    stack.keto_admin(false).await;
    sqlx::query("ALTER TABLE auth_hosts RENAME TO auth_hosts_gone")
        .execute(&stack.iso.pool)
        .await
        .unwrap();
    assert_eq!(stack.judge(&body).await, OTHER, "database");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_first_passkey_of_an_admin_is_stored_as_pending_until_the_window_ends() {
    let stack = stack().await;
    stack.make_admin().await;
    let body = stack.body().to_string();

    stack
        .session(&stack.identity, &["code"], Duration::minutes(16))
        .await;
    assert_eq!(stack.judge(&body).await, REAUTH, "neither");
    assert!(stack.registrations().await.is_empty());

    stack
        .session(&stack.identity, &["code"], Duration::minutes(1))
        .await;
    let before = OffsetDateTime::now_utc();
    assert_eq!(stack.judge(&body).await, 204);
    assert_eq!(stack.registrations().await, [registration("pending")]);
    let expires_at: OffsetDateTime =
        sqlx::query_scalar("SELECT expires_at FROM auth_first_registrations")
            .fetch_one(&stack.iso.pool)
            .await
            .unwrap();
    // Fourteen minutes are left of the window of the authentication a minute ago.
    assert!(expires_at - before <= Duration::minutes(14), "{expires_at}");
    assert!(expires_at - before > Duration::minutes(13), "{expires_at}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_frozen_identity_or_an_unreadable_record_stops_the_change() {
    let stack = stack().await;
    stack.make_admin().await;
    let body = stack.body().to_string();
    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;

    sqlx::query(
        "INSERT INTO auth_security_freezes (identity_id, frozen_until) \
         VALUES ($1, now() + interval '1 hour')",
    )
    .bind(&stack.identity)
    .execute(&stack.iso.pool)
    .await
    .unwrap();
    assert_eq!(stack.judge(&body).await, OTHER, "frozen");
    assert!(stack.registrations().await.is_empty());
    stack
        .sql("UPDATE auth_security_freezes SET frozen_until = now() - interval '1 second'")
        .await;
    assert_eq!(stack.judge(&body).await, 204, "the freeze is over");

    stack
        .sql("ALTER TABLE auth_first_registrations RENAME TO auth_first_registrations_gone")
        .await;
    assert_eq!(
        stack.judge(&body).await,
        OTHER,
        "the record cannot be written"
    );
    stack
        .sql("ALTER TABLE auth_first_registrations_gone RENAME TO auth_first_registrations")
        .await;
    stack
        .sql("ALTER TABLE auth_security_freezes RENAME TO auth_security_freezes_gone")
        .await;
    assert_eq!(stack.judge(&body).await, OTHER, "the freeze cannot be read");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_persisted_hook_registers_exactly_the_matching_pending_row() {
    let capture = LogCapture::start();
    tracing::info!("capture self-check");
    capture.assert_sees("capture self-check");
    let stack = stack().await;
    stack.make_admin().await;
    let body = stack.body();
    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;

    // Nothing is pending.
    stack.report(&body.to_string()).await;
    assert!(stack.registrations().await.is_empty());

    assert_eq!(stack.judge(&body.to_string()).await, 204);
    let pending = [registration("pending")];
    let mut another_flow = body.clone();
    another_flow["flow_id"] = json!("flow-2");
    stack.report(&another_flow.to_string()).await;
    assert_eq!(stack.registrations().await, pending, "another flow");
    let mut another_identity = body.clone();
    another_identity["identity_id"] = json!("another-identity");
    stack.report(&another_identity.to_string()).await;
    assert_eq!(stack.registrations().await, pending, "another identity");
    stack.report("not json").await;
    stack
        .answers(ResponseTemplate::new(503), ResponseTemplate::new(200))
        .await;
    stack.report(&body.to_string()).await;
    assert_eq!(stack.registrations().await, pending, "whoami");
    capture.assert_sees("The session of a persisted settings change cannot be read");

    stack
        .session(&stack.identity, &["code"], Duration::seconds(1))
        .await;
    stack
        .sql("UPDATE auth_first_registrations SET method = 'totp'")
        .await;
    stack.report(&body.to_string()).await;
    let rows = stack.registrations().await;
    assert_eq!(rows[0].4, "pending", "another method");
    stack
        .sql("UPDATE auth_first_registrations SET method = 'passkey'")
        .await;

    stack.report(&body.to_string()).await;
    assert_eq!(stack.registrations().await, [registration("registered")]);

    stack
        .sql("ALTER TABLE auth_first_registrations RENAME TO auth_first_registrations_gone")
        .await;
    stack.report(&body.to_string()).await;
    capture.assert_sees("Recording the first registration failed");

    let logs = capture.text();
    assert!(!logs.contains(COOKIE), "{logs}");
    assert!(!logs.contains(SETTINGS_SECRET), "{logs}");
}

#[test]
fn the_settings_hook_secret_is_optional_and_shared_with_no_other_hook() {
    let mail = || {
        EnvSource::new()
            .with(ENV_COURIER_SECRET, COURIER_SECRET)
            .with(ENV_PERMIT_SECRET, PERMIT_SECRET)
            .with("REGISTRATION_HOOK_SECRET", GUARD_SECRET)
    };
    let absent = AuthMailConfig::from_source(&mail()).unwrap().unwrap();
    assert!(absent.settings_hook_secret.is_none());

    let config =
        AuthMailConfig::from_source(&mail().with(ENV_SETTINGS_HOOK_SECRET, SETTINGS_SECRET))
            .unwrap()
            .unwrap();
    assert_eq!(
        config.settings_hook_secret.as_deref(),
        Some(SETTINGS_SECRET)
    );
    assert_eq!(
        config.settings_hook_peers,
        ["127.0.0.1", "::1"].map(|peer| peer.parse::<IpAddr>().unwrap())
    );

    for (name, refused) in [
        (
            "courier",
            mail().with(ENV_SETTINGS_HOOK_SECRET, COURIER_SECRET),
        ),
        (
            "permit",
            mail().with(ENV_SETTINGS_HOOK_SECRET, PERMIT_SECRET),
        ),
        ("guard", mail().with(ENV_SETTINGS_HOOK_SECRET, GUARD_SECRET)),
        ("short", mail().with(ENV_SETTINGS_HOOK_SECRET, "short")),
        (
            "two sources",
            mail()
                .with(ENV_SETTINGS_HOOK_SECRET, SETTINGS_SECRET)
                .with(ENV_SETTINGS_HOOK_SECRET_FILE, "/nonexistent"),
        ),
        (
            "unreadable file",
            mail().with(ENV_SETTINGS_HOOK_SECRET_FILE, "/nonexistent"),
        ),
        (
            "peers",
            mail()
                .with(ENV_SETTINGS_HOOK_SECRET, SETTINGS_SECRET)
                .with(ENV_SETTINGS_HOOK_PEERS, "nonsense"),
        ),
        (
            "without the mail secrets",
            EnvSource::new().with(ENV_SETTINGS_HOOK_SECRET, SETTINGS_SECRET),
        ),
    ] {
        assert!(AuthMailConfig::from_source(&refused).is_err(), "{name}");
    }
}
