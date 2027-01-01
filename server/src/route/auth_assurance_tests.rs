//! EA-2 and EA-4: the assurance routes and the admin guard against a fake Kratos and Keto.

use crate::auth::{
    auth_middleware, encode_test_jwt, generate_test_keys, AuthClaims, JwksCache, OidcConfig,
};
use crate::auth_assurance_guard::{require_admin_assurance, AdminAssurance};
use crate::handler::AppModule;
use crate::route::build_test_router_with_auth;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AUDIENCE: &str = "emumet";
const SESSION: &str = "ory_kratos_session=tok";

struct Stack {
    module: AppModule,
    oidc: Arc<OidcConfig>,
    jwks: Arc<JwksCache>,
    token: String,
    subject: String,
    kratos: MockServer,
    _keto: MockServer,
}

async fn stack(admin: bool) -> Stack {
    kernel::ensure_generator_initialized();
    let issuer = format!("https://issuer.example/{}", uuid::Uuid::new_v4());
    let subject = uuid::Uuid::new_v4().to_string();
    let kratos = MockServer::start().await;
    let keto = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/relation-tuples/check"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "allowed": admin })))
        .mount(&keto)
        .await;
    let module = AppModule::new_for_test_urls(
        "http://localhost:65535".to_string(),
        kratos.uri(),
        keto.uri(),
        "http://localhost:65535".to_string(),
    )
    .await
    .expect("AppModule init failed (is DATABASE_URL set?)");

    let keys = generate_test_keys();
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let claims = AuthClaims {
        iss: issuer.clone(),
        sub: subject.clone(),
        aud: crate::auth::OneOrMany::One(AUDIENCE.to_string()),
        exp,
    };
    Stack {
        module,
        token: encode_test_jwt(&claims, &keys.encoding_key, &keys.kid),
        oidc: Arc::new(OidcConfig {
            issuer_url: issuer.clone(),
            expected_audience: AUDIENCE.to_string(),
            jwks_refetch_interval_secs: 0,
        }),
        jwks: Arc::new(JwksCache::new_with_jwks(issuer, keys.jwk_set)),
        subject,
        kratos,
        _keto: keto,
    }
}

/// A whoami body authenticated `age` ago by `methods`, one second apart.
fn whoami(identity_id: &str, methods: &[&str], age: Duration) -> Value {
    let authenticated_at = OffsetDateTime::now_utc() - age;
    let history: Vec<Value> = methods
        .iter()
        .enumerate()
        .map(|(index, method)| {
            let before = Duration::seconds((methods.len() - 1 - index) as i64);
            let completed_at = (authenticated_at - before).format(&Rfc3339).unwrap();
            json!({ "method": method, "completed_at": completed_at })
        })
        .collect();
    json!({
        "id": "session-1",
        "active": true,
        "authenticated_at": authenticated_at.format(&Rfc3339).unwrap(),
        "authentication_methods": history,
        "identity": { "id": identity_id, "traits": {} }
    })
}

impl Stack {
    async fn kratos_answers(&self, whoami: ResponseTemplate, credentials: ResponseTemplate) {
        self.kratos.reset().await;
        Mock::given(method("GET"))
            .and(path("/sessions/whoami"))
            .respond_with(whoami)
            .mount(&self.kratos)
            .await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex("^/admin/identities/[^/]+$"))
            .respond_with(credentials)
            .mount(&self.kratos)
            .await;
    }

    async fn signed_in(&self, methods: &[&str], age: Duration, credentials: Value) {
        self.kratos_answers(
            ResponseTemplate::new(200).set_body_json(whoami(&self.subject, methods, age)),
            ResponseTemplate::new(200).set_body_json(json!({ "credentials": credentials })),
        )
        .await;
    }

    async fn get(&self, uri: &str, token: bool, cookies: &[&str]) -> (StatusCode, Value) {
        let router =
            build_test_router_with_auth(self.module.clone(), self.oidc.clone(), self.jwks.clone());
        self.send(router, uri, token, cookies).await
    }

    async fn guarded(&self, level: AdminAssurance) -> (StatusCode, Value) {
        let router = axum::Router::new()
            .route("/probe", axum::routing::get(|| async { "{}" }))
            .route_layer(axum::middleware::from_fn_with_state(
                (self.module.clone(), level),
                require_admin_assurance,
            ))
            .layer(axum::middleware::from_fn_with_state(
                (self.oidc.clone(), self.jwks.clone()),
                auth_middleware,
            ));
        self.send(router, "/probe", true, &[SESSION]).await
    }

    async fn send(
        &self,
        router: axum::Router,
        uri: &str,
        token: bool,
        cookies: &[&str],
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().uri(uri);
        if token {
            request = request.header("authorization", format!("Bearer {}", self.token));
        }
        for cookie in cookies {
            request = request.header("cookie", *cookie);
        }
        let response = router
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn login_assurance_answers_from_the_session_cookie_alone() {
    let stack = stack(false).await;
    let route = "/auth/login-assurance";

    stack
        .signed_in(&["code"], Duration::ZERO, json!({ "code": {} }))
        .await;
    let (status, body) = stack.get(route, false, &[SESSION]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({ "next": "authorize", "second_step_methods": [], "recovery_codes_left": null })
    );

    stack
        .signed_in(
            &["code"],
            Duration::ZERO,
            json!({ "totp": {}, "lookup_secret": { "config": { "recovery_codes": [{}, {}] } } }),
        )
        .await;
    let (status, body) = stack.get(route, false, &[SESSION]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({
            "next": "second_step",
            "second_step_methods": ["totp", "lookup_secret"],
            "recovery_codes_left": 2
        })
    );

    for cookies in [
        &[][..],
        &["a=b"],
        &["ory_kratos_session=one; ory_kratos_session=two"],
        &["ory_kratos_session=one", "ory_kratos_session=two"],
    ] {
        let (status, _) = stack.get(route, false, cookies).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{cookies:?}");
    }

    for (name, whoami_answer, credentials, expected) in [
        (
            "unknown session",
            ResponseTemplate::new(401),
            ResponseTemplate::new(200),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "inactive",
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "s", "active": false, "identity": { "id": stack.subject }
            })),
            ResponseTemplate::new(200),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "whoami unavailable",
            ResponseTemplate::new(503),
            ResponseTemplate::new(200),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "admin unavailable",
            ResponseTemplate::new(200).set_body_json(whoami(
                &stack.subject,
                &["code"],
                Duration::ZERO,
            )),
            ResponseTemplate::new(500),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            "cannot be judged",
            ResponseTemplate::new(200).set_body_json(whoami(
                &stack.subject,
                &["totp"],
                Duration::ZERO,
            )),
            ResponseTemplate::new(200).set_body_json(json!({ "credentials": { "totp": {} } })),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        stack.kratos_answers(whoami_answer, credentials).await;
        let (status, _) = stack.get(route, false, &[SESSION]).await;
        assert_eq!(status, expected, "{name}");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_assurance_of_a_token_holder_needs_its_own_session() {
    let stack = stack(false).await;
    let route = "/api/v1/auth/assurance";
    stack
        .signed_in(&["passkey"], Duration::ZERO, json!({ "passkey": {} }))
        .await;

    let (status, body) = stack.get(route, true, &[SESSION]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kratos_session_id"], "session-1");
    assert_eq!(body["has_passkey"], true);
    assert!(body.get("strong_satisfied").is_none(), "{body}");
    assert_eq!(body["second_step_configured"], false);
    assert_eq!(body["second_step_pending"], false);
    assert_eq!(body["reauth_methods"], json!(["passkey", "code"]));
    assert_eq!(body["admin_entry"], Value::Null);
    assert_eq!(body["recovery_codes_left"], Value::Null);
    let until = OffsetDateTime::parse(body["verified_until"].as_str().unwrap(), &Rfc3339).unwrap();
    assert!(until > OffsetDateTime::now_utc() + Duration::seconds(890));

    let (status, _) = stack.get(route, false, &[SESSION]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no token");
    for cookies in [&[][..], &["ory_kratos_session=one; ory_kratos_session=two"]] {
        let (status, body) = stack.get(route, true, cookies).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{cookies:?}");
        assert_eq!(body["code"], "identity_session_missing");
    }

    stack
        .kratos_answers(
            ResponseTemplate::new(200).set_body_json(whoami(
                "another-identity",
                &["passkey"],
                Duration::ZERO,
            )),
            ResponseTemplate::new(200).set_body_json(json!({ "credentials": {} })),
        )
        .await;
    let (status, body) = stack.get(route, true, &[SESSION]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "subject_mismatch");

    stack
        .kratos_answers(ResponseTemplate::new(503), ResponseTemplate::new(200))
        .await;
    let (status, body) = stack.get(route, true, &[SESSION]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "assurance_unavailable");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_assurance_response_never_exposes_strong_satisfied() {
    let general = stack(false).await;
    for (methods, credentials, expected, has_verified_until) in [
        (
            &["passkey"][..],
            json!({ "passkey": {} }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": false,
                "second_step_methods": [],
                "has_passkey": true,
                "second_step_pending": false,
                "reauth_methods": ["passkey", "code"],
                "recovery_codes_left": null,
                "admin_entry": null
            }),
            true,
        ),
        (
            &["code"][..],
            json!({ "code": {} }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": false,
                "second_step_methods": [],
                "has_passkey": false,
                "second_step_pending": false,
                "reauth_methods": ["code"],
                "recovery_codes_left": null,
                "admin_entry": null
            }),
            true,
        ),
        (
            &["code"][..],
            json!({ "totp": {} }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": true,
                "second_step_methods": ["totp"],
                "has_passkey": false,
                "second_step_pending": true,
                "reauth_methods": ["code_second_step"],
                "recovery_codes_left": null,
                "admin_entry": null
            }),
            false,
        ),
        (
            &["code", "totp"][..],
            json!({ "lookup_secret": { "config": { "recovery_codes": [{}, {}] } } }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": true,
                "second_step_methods": ["lookup_secret"],
                "has_passkey": false,
                "second_step_pending": false,
                "reauth_methods": ["code_second_step"],
                "recovery_codes_left": 2,
                "admin_entry": null
            }),
            true,
        ),
    ] {
        general
            .signed_in(methods, Duration::ZERO, credentials)
            .await;
        let (status, body) = general
            .get("/api/v1/auth/assurance", true, &[SESSION])
            .await;
        assert_eq!(status, StatusCode::OK, "{methods:?}: {body}");
        assert!(
            body.get("strong_satisfied").is_none(),
            "{methods:?}: {body}"
        );
        assert_assurance_response_fields(body, expected, has_verified_until);
    }

    let admin = stack(true).await;
    for (methods, credentials, expected, has_verified_until) in [
        (
            &["passkey"][..],
            json!({ "passkey": {} }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": false,
                "second_step_methods": [],
                "has_passkey": true,
                "second_step_pending": false,
                "reauth_methods": ["passkey"],
                "recovery_codes_left": null,
                "admin_entry": "enter"
            }),
            true,
        ),
        (
            &["code"][..],
            json!({}),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": false,
                "second_step_methods": [],
                "has_passkey": false,
                "second_step_pending": false,
                "reauth_methods": [],
                "recovery_codes_left": null,
                "admin_entry": "setup"
            }),
            false,
        ),
        (
            &["code"][..],
            json!({ "totp": {} }),
            json!({
                "kratos_session_id": "session-1",
                "second_step_configured": true,
                "second_step_methods": ["totp"],
                "has_passkey": false,
                "second_step_pending": true,
                "reauth_methods": ["code_second_step"],
                "recovery_codes_left": null,
                "admin_entry": "reauth"
            }),
            false,
        ),
    ] {
        admin.signed_in(methods, Duration::ZERO, credentials).await;
        let (status, body) = admin.get("/api/v1/auth/assurance", true, &[SESSION]).await;
        assert_eq!(status, StatusCode::OK, "{methods:?}: {body}");
        assert!(
            body.get("strong_satisfied").is_none(),
            "{methods:?}: {body}"
        );
        assert_assurance_response_fields(body, expected, has_verified_until);
    }
}

fn assert_assurance_response_fields(
    mut body: Value,
    expected_without_verified_until: Value,
    has_verified_until: bool,
) {
    let verified_until = body
        .as_object_mut()
        .expect("assurance response is a JSON object")
        .remove("verified_until")
        .expect("assurance response contains verified_until");
    assert_eq!(verified_until.is_string(), has_verified_until);
    assert_eq!(body, expected_without_verified_until);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_admin_guard_asks_for_the_second_step_and_a_recent_verification() {
    use AdminAssurance::{Entry, Fresh};
    let admin = stack(true).await;
    let totp = json!({ "totp": {} });
    let stale = Duration::minutes(16);
    let cases = [
        (&["code", "totp"][..], Duration::ZERO, Entry, None),
        (&["code", "totp"], Duration::ZERO, Fresh, None),
        (&["code", "totp"], stale, Entry, None),
        (&["code", "totp"], stale, Fresh, Some("reauth_required")),
        (
            &["code"],
            Duration::ZERO,
            Entry,
            Some("second_step_required"),
        ),
        (&["code"], Duration::ZERO, Fresh, Some("reauth_required")),
    ];
    for (methods, age, level, refused) in cases {
        admin.signed_in(methods, age, totp.clone()).await;
        let (status, body) = admin.guarded(level).await;
        match refused {
            None => assert_eq!(status, StatusCode::OK, "{methods:?} {level:?} {body}"),
            Some(code) => {
                assert_eq!(status, StatusCode::FORBIDDEN, "{methods:?} {level:?}");
                assert_eq!(body["code"], code, "{methods:?} {level:?}");
            }
        }
    }

    let general = stack(false).await;
    general
        .signed_in(&["code", "totp"], Duration::ZERO, totp)
        .await;
    for level in [Entry, Fresh] {
        let (status, body) = general.guarded(level).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "permission_denied");
    }
}
