//! SP-1 (authorize), SP-2 (the name stored before the submission) and SP-3 (the list) against a fake
//! Kratos, a fake Keto and the real database.

use crate::auth::{encode_test_jwt, generate_test_keys, AuthClaims, JwksCache, OidcConfig};
use crate::handler::AppModule;
use crate::route::build_test_router_with_auth;
use axum::body::Body;
use axum::http::Request;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::BodyExt;
use kernel::interfaces::auth_settings::{
    DependOnPasskeyNameRepository, PasskeyCredentialId, PasskeyName, PasskeyNameRepository,
};
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AUDIENCE: &str = "emumet";
const SESSION: &str = "ory_kratos_session=tok";
const AUTHORIZE: &str = "/api/v1/auth/settings/authorize";
const SECURITY: &str = "/api/v1/auth/security";
const IDENTITY: &str = "^/admin/identities/[^/]+$";

struct Stack {
    module: AppModule,
    oidc: Arc<OidcConfig>,
    jwks: Arc<JwksCache>,
    token: String,
    subject: String,
    kratos: MockServer,
    keto: MockServer,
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
    let claims = AuthClaims {
        iss: issuer.clone(),
        sub: subject.clone(),
        aud: crate::auth::OneOrMany::One(AUDIENCE.to_string()),
        exp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600,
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
        keto,
    }
}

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

/// A passkey as the Kratos admin API describes it: the id is padded standard base64.
fn passkey(id: &[u8], display_name: &str, added_at: &str) -> Value {
    json!({"id": STANDARD.encode(id), "display_name": display_name, "added_at": added_at})
}

fn with_passkeys(passkeys: &[Value]) -> Value {
    json!({ "passkey": { "config": { "credentials": passkeys } } })
}

/// The base64url form of `rawId`, which the browser sends.
fn raw_id(id: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(id)
}

fn add(name: &str, credential_id: &str) -> Value {
    json!({"op": "passkey_add", "passkey": {"credential_id": credential_id, "name": name}})
}

fn options_check() -> Value {
    json!({"op": "passkey_add"})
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
            .and(path_regex(IDENTITY))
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

    async fn send(&self, uri: &str, body: Option<&str>, cookie: Option<&str>) -> (u16, Value) {
        let router =
            build_test_router_with_auth(self.module.clone(), self.oidc.clone(), self.jwks.clone());
        let mut request = Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {}", self.token));
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let request = match body {
            Some(body) => request
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        };
        let response = router.oneshot(request.unwrap()).await.unwrap();
        let status = response.status().as_u16();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn authorize(&self, body: Value) -> (u16, Value) {
        self.send(AUTHORIZE, Some(&body.to_string()), Some(SESSION))
            .await
    }

    async fn security(&self) -> (u16, Value) {
        self.send(SECURITY, None, Some(SESSION)).await
    }

    async fn names(&self, identity_id: &str) -> Vec<(String, String)> {
        let mut executor = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        let mut names = self
            .module
            .passkey_name_repository()
            .find_by_identity(&mut executor, identity_id)
            .await
            .unwrap();
        names.sort();
        names
    }

    async fn store_name(&self, identity_id: &str, credential_id: &[u8], name: &str) {
        let mut executor = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        self.module
            .passkey_name_repository()
            .upsert(
                &mut executor,
                identity_id,
                &PasskeyCredentialId::from_bytes(credential_id).unwrap(),
                &PasskeyName::parse(name).unwrap(),
            )
            .await
            .unwrap();
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_passkey_may_be_added_only_after_a_recent_verification() {
    let totp = || json!({ "totp": {} });
    let one_second = Duration::seconds(1);
    let general = stack(false).await;
    let admin = stack(true).await;
    for (name, stack, methods, age, credentials, allowed) in [
        (
            "general, code",
            &general,
            &["code"][..],
            one_second,
            json!({}),
            true,
        ),
        (
            "general, code, window over",
            &general,
            &["code"],
            Duration::minutes(16),
            json!({}),
            false,
        ),
        (
            "general with a second step, code only",
            &general,
            &["code"],
            one_second,
            totp(),
            false,
        ),
        (
            "general with a second step, both",
            &general,
            &["code", "totp"],
            one_second,
            totp(),
            true,
        ),
        (
            "admin, passkey",
            &admin,
            &["passkey"],
            one_second,
            with_passkeys(&[passkey(b"k", "", "2027-01-01T00:00:00Z")]),
            true,
        ),
        (
            "admin, code and totp",
            &admin,
            &["code", "totp"],
            one_second,
            totp(),
            true,
        ),
        (
            "admin with only a passkey, code",
            &admin,
            &["code"],
            one_second,
            with_passkeys(&[passkey(b"k", "", "2027-01-01T00:00:00Z")]),
            false,
        ),
        (
            "admin setup",
            &admin,
            &["code"],
            one_second,
            json!({}),
            false,
        ),
    ] {
        stack.signed_in(methods, age, credentials).await;
        let (status, body) = stack.authorize(options_check()).await;
        if allowed {
            assert_eq!((status, body), (200, json!({})), "{name}");
        } else {
            assert_eq!(status, 403, "{name}: {body}");
            assert_eq!(body["code"], "reauth_required", "{name}");
            let (status, body) = stack.authorize(add("Phone", &raw_id(b"new"))).await;
            assert_eq!((status, &body["code"]), (403, &json!("reauth_required")));
        }
    }
    assert!(general.names(&general.subject).await.is_empty());
    assert!(admin.names(&admin.subject).await.is_empty());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn authorize_refuses_what_it_cannot_attribute_or_judge() {
    let stack = stack(false).await;
    stack
        .signed_in(&["code"], Duration::seconds(1), json!({}))
        .await;

    for body in [
        r#"{"op": "passkey_remove"}"#,
        r#"{"op": "passkey_add", "other": 1}"#,
        r#"{"op": "passkey_add", "passkey": {"name": "Phone"}}"#,
        r#"{}"#,
        "not json",
    ] {
        let (status, answer) = stack.send(AUTHORIZE, Some(body), Some(SESSION)).await;
        assert_eq!(
            (status, &answer["code"]),
            (422, &json!("invalid_op")),
            "{body}"
        );
    }

    let check = options_check().to_string();
    for cookie in [None, Some("ory_kratos_session=a; ory_kratos_session=b")] {
        let (status, body) = stack.send(AUTHORIZE, Some(&check), cookie).await;
        assert_eq!(
            (status, &body["code"]),
            (403, &json!("identity_session_missing")),
            "{cookie:?}"
        );
    }

    stack
        .kratos_answers(
            ResponseTemplate::new(200).set_body_json(whoami(
                "another-identity",
                &["code"],
                Duration::ZERO,
            )),
            ResponseTemplate::new(200).set_body_json(json!({ "credentials": {} })),
        )
        .await;
    let (status, body) = stack.authorize(options_check()).await;
    assert_eq!((status, &body["code"]), (403, &json!("subject_mismatch")));

    let session = || {
        ResponseTemplate::new(200).set_body_json(whoami(&stack.subject, &["code"], Duration::ZERO))
    };
    for (name, whoami_answer, credentials) in [
        (
            "whoami",
            ResponseTemplate::new(503),
            ResponseTemplate::new(200),
        ),
        ("admin API", session(), ResponseTemplate::new(500)),
    ] {
        stack.kratos_answers(whoami_answer, credentials).await;
        let (status, body) = stack.authorize(options_check()).await;
        assert_eq!(status, 503, "{name}: {body}");
        assert_eq!(stack.security().await.0, 503, "{name}");
    }

    stack
        .signed_in(&["code"], Duration::seconds(1), json!({}))
        .await;
    stack.keto.reset().await;
    assert_eq!(stack.authorize(options_check()).await.0, 503, "Keto");
    assert_eq!(stack.security().await.0, 503, "Keto");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_name_is_stored_for_a_credential_the_identity_does_not_have_yet() {
    let stack = stack(false).await;
    let existing = b"existing-credential";
    stack
        .store_name(&stack.subject, existing, "Old phone")
        .await;
    stack
        .signed_in(
            &["code"],
            Duration::seconds(1),
            with_passkeys(&[passkey(existing, "", "2027-01-01T00:00:00Z")]),
        )
        .await;
    let stored = |id: &[u8], name: &str| (raw_id(id), name.to_string());
    let old = stored(existing, "Old phone");

    let new = b"\xfb\xff-new-credential";
    for _ in 0..2 {
        assert_eq!(
            stack.authorize(add("  Laptop ", &raw_id(new))).await,
            (200, json!({}))
        );
        let mut expected = vec![old.clone(), stored(new, "Laptop")];
        expected.sort();
        assert_eq!(stack.names(&stack.subject).await, expected);
    }

    // A credential the identity has keeps its name, whatever the request calls it.
    let (status, body) = stack.authorize(add("Renamed", &raw_id(existing))).await;
    assert_eq!((status, &body["code"]), (409, &json!("credential_exists")));
    let (status, body) = stack.security().await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["passkeys"][0]["name"], "Old phone");

    // A leftover of an earlier failure is overwritten.
    assert_eq!(stack.authorize(add("Tablet", &raw_id(new))).await.0, 200);
    let padded = format!("{}=", raw_id(b"ab"));
    assert_eq!(stack.authorize(add(&"あ".repeat(64), &padded)).await.0, 200);

    let mut expected = vec![old, stored(new, "Tablet"), stored(b"ab", &"あ".repeat(64))];
    expected.sort();
    assert_eq!(stack.names(&stack.subject).await, expected);

    let long = "a".repeat(65);
    for name in ["", "   ", long.as_str(), "a\u{0}b", "a\nb"] {
        let (status, body) = stack.authorize(add(name, &raw_id(b"other"))).await;
        assert_eq!(
            (status, &body["code"]),
            (422, &json!("invalid_name")),
            "{name:?}"
        );
    }
    let too_long = raw_id(&[7; 1024]);
    for credential_id in ["", "+/8=", "not base64!", too_long.as_str()] {
        let (status, body) = stack.authorize(add("Phone", credential_id)).await;
        assert_eq!(
            (status, &body["code"]),
            (422, &json!("invalid_op")),
            "{credential_id}"
        );
    }
    assert_eq!(stack.names(&stack.subject).await, expected);

    // Only the passkeys cannot be read (the judgement still can): nothing is stored.
    stack.kratos.reset().await;
    Mock::given(method("GET"))
        .and(path("/sessions/whoami"))
        .respond_with(ResponseTemplate::new(200).set_body_json(whoami(
            &stack.subject,
            &["code"],
            Duration::seconds(1),
        )))
        .mount(&stack.kratos)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(IDENTITY))
        .and(query_param("include_credential", "lookup_secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "credentials": {} })))
        .with_priority(1)
        .mount(&stack.kratos)
        .await;
    Mock::given(method("GET"))
        .and(path_regex(IDENTITY))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(2)
        .mount(&stack.kratos)
        .await;
    assert_eq!(
        stack.authorize(add("Phone", &raw_id(b"other"))).await.0,
        503
    );
    assert_eq!(stack.names(&stack.subject).await, expected);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_list_shows_the_current_passkeys_with_their_names() {
    let stack = stack(false).await;
    let (named, unnamed, provider_named) = (b"named", b"unnamed", b"provider-named");
    stack.store_name(&stack.subject, named, "Phone").await;
    stack.store_name(&stack.subject, b"removed", "Orphan").await;
    stack
        .store_name("another-identity", provider_named, "Not mine")
        .await;
    let mut credentials = with_passkeys(&[
        passkey(unnamed, "", "2027-01-01T10:00:00Z"),
        passkey(provider_named, "Security key", "2027-01-01T11:00:00Z"),
        passkey(named, "ignored", "2027-01-01T09:00:00Z"),
    ]);
    credentials["totp"] = json!({});
    credentials["lookup_secret"] =
        json!({ "config": { "recovery_codes": [{}, {"used_at": "2027-01-01T00:00:00Z"}] } });
    // The list needs no recent verification: a code alone, long ago, with a second step configured.
    stack
        .signed_in(&["code"], Duration::hours(2), credentials)
        .await;

    let (status, body) = stack.security().await;
    assert_eq!(status, 200, "{body}");
    let entry = |id: &[u8], name: &str, added_at: &str| json!({"credential_id": raw_id(id), "name": name, "added_at": added_at});
    assert_eq!(
        body,
        json!({
            "is_admin": false,
            "passkeys": [
                entry(named, "Phone", "2027-01-01T09:00:00Z"),
                entry(unnamed, "passkey", "2027-01-01T10:00:00Z"),
                entry(provider_named, "Security key", "2027-01-01T11:00:00Z"),
            ],
            "has_totp": true,
            "recovery_codes_left": 1,
        })
    );

    let (status, body) = stack.send(SECURITY, None, None).await;
    assert_eq!(
        (status, &body["code"]),
        (403, &json!("identity_session_missing"))
    );

    let admin = self::stack(true).await;
    admin
        .signed_in(&["code"], Duration::seconds(1), json!({}))
        .await;
    assert_eq!(
        admin.security().await,
        (
            200,
            json!({"is_admin": true, "passkeys": [], "has_totp": false, "recovery_codes_left": null})
        )
    );
}
