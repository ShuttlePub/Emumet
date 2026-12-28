//! 登録保護の HTTP 契約テスト (実 DB: DATABASE_URL)。provider が未設定の本番構成 (外部へ接続しない) で、
//! 認証・認可・入力検証・応答の秘匿・廃止した登録者向け endpoint がないことを固定する。provider 経路の
//! 振る舞い (実検証・分類) は driver / application の実 DB テストが担う。

use crate::route::registration_gate::test_support::{request, response_json, GateTestApp};
use axum::http::{Method, StatusCode};
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use tower::ServiceExt;
use wiremock::MockServer;

async fn app(keto: &MockServer) -> GateTestApp {
    let app = GateTestApp::new(keto).await;
    let mut executor = app
        .module
        .database_connection()
        .connection()
        .await
        .expect("database executor");
    sqlx::query("TRUNCATE registration_protection_readiness")
        .execute(&mut *executor)
        .await
        .expect("reset registration protection");
    app
}

const LIST: &str = "/api/v1/admin/registration-gate/protections";
const RETIRED: &str = "/api/v1/registration/email-challenges";

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn admin_endpoints_require_authentication_and_the_admin_permission() {
    let _guard = crate::route::registration_gate::test_support::GATE_ROUTE_TEST_LOCK
        .lock()
        .await;
    let keto = MockServer::start().await;
    let app = app(&keto).await;

    for (method, uri, body) in [
        (Method::GET, LIST.to_string(), None),
        (
            Method::POST,
            format!("{LIST}/bot/verify"),
            Some(serde_json::json!({})),
        ),
        (
            Method::POST,
            format!("{LIST}/email/verify"),
            Some(serde_json::json!({})),
        ),
    ] {
        let response = app
            .router
            .clone()
            .oneshot(request(None, method.clone(), &uri, body.clone()))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{uri} without a token"
        );
        let response = app
            .router
            .clone()
            .oneshot(request(Some(&app.outsider), method, &uri, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "{uri} for a non-admin"
        );
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn unconfigured_providers_are_configuration_invalid_and_responses_carry_no_secrets() {
    let _guard = crate::route::registration_gate::test_support::GATE_ROUTE_TEST_LOCK
        .lock()
        .await;
    let keto = MockServer::start().await;
    let app = app(&keto).await;

    let response = app
        .router
        .clone()
        .oneshot(request(Some(&app.admin_a), Method::GET, LIST, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    let protections = json["protections"].as_array().unwrap();
    assert_eq!(protections.len(), 2);
    assert_eq!(protections[0]["protection"], "email");
    assert_eq!(protections[0]["provider"], "smtp");
    assert_eq!(protections[1]["protection"], "bot");
    assert_eq!(protections[1]["provider"], "turnstile");
    for protection in protections {
        assert_eq!(protection["enabled"], false);
        assert_eq!(protection["status"], "configuration_invalid");
        assert_eq!(protection["reason"], "not_configured");
        assert!(protection["generation"].as_str().unwrap().len() >= 16);
        assert!(protection["last_check"].is_null());
    }
    let text = json.to_string();
    for forbidden in ["secret", "password", "token", "proof", "@"] {
        assert!(
            !text.contains(forbidden),
            "{forbidden} must not appear: {text}"
        );
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn verify_runs_a_real_check_records_both_business_result_and_transport_and_validates_input() {
    let _guard = crate::route::registration_gate::test_support::GATE_ROUTE_TEST_LOCK
        .lock()
        .await;
    let keto = MockServer::start().await;
    let app = app(&keto).await;

    // 未設定のまま検証しても operational にはならない: configuration_invalid が記録される。
    let response = app
        .router
        .clone()
        .oneshot(request(
            Some(&app.admin_a),
            Method::POST,
            &format!("{LIST}/bot/verify"),
            Some(serde_json::json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["result"]["outcome"], "configuration_invalid");
    assert_eq!(json["result"]["reason"], "not_configured");
    assert_eq!(json["result"]["transport"], "none");
    assert_eq!(json["recorded"], true);
    assert_eq!(json["disposition"], "completed");
    assert_eq!(json["readiness"]["status"], "configuration_invalid");
    assert_eq!(
        json["readiness"]["last_check"]["outcome"],
        "configuration_invalid"
    );

    let response = app
        .router
        .clone()
        .oneshot(request(
            Some(&app.admin_a),
            Method::POST,
            &format!("{LIST}/email/verify"),
            Some(serde_json::json!({})),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = response_json(response).await;
    assert_eq!(json["result"]["outcome"], "configuration_invalid");
    assert_eq!(json["disposition"], "completed");

    // 入力検証: 廃止された入力 (token / challenge_id / code) は未知のフィールドとして 400、未知の protection は 404。
    for (protection, body, expected) in [
        (
            "bot",
            serde_json::json!({"code": "1"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "bot",
            serde_json::json!({"token": "  "}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "email",
            serde_json::json!({"token": "t"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "email",
            serde_json::json!({"challenge_id": "x"}),
            StatusCode::BAD_REQUEST,
        ),
        ("sms", serde_json::json!({}), StatusCode::NOT_FOUND),
    ] {
        let response = app
            .router
            .clone()
            .oneshot(request(
                Some(&app.admin_a),
                Method::POST,
                &format!("{LIST}/{protection}/verify"),
                Some(body.clone()),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{protection} {body}");
    }
    let response = app
        .router
        .clone()
        .oneshot(request(
            Some(&app.admin_a),
            Method::POST,
            &format!("{LIST}/bot/verify"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // 記録された検証結果は一覧に反映される。
    let response = app
        .router
        .clone()
        .oneshot(request(Some(&app.admin_a), Method::GET, LIST, None))
        .await
        .unwrap();
    let json = response_json(response).await;
    assert_eq!(
        json["protections"][1]["last_check"]["outcome"],
        "configuration_invalid"
    );
    assert_eq!(json["protections"][1]["last_check"]["transport"], "none");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_email_challenge_endpoints_are_gone() {
    let _guard = crate::route::registration_gate::test_support::GATE_ROUTE_TEST_LOCK
        .lock()
        .await;
    let keto = MockServer::start().await;
    let app = app(&keto).await;
    for (uri, body) in [
        (
            RETIRED.to_string(),
            serde_json::json!({"email": "a@example.com", "flow_id": "flow-1"}),
        ),
        (
            format!("{RETIRED}/0123456789abcdef0123456789abcdef/confirm"),
            serde_json::json!({"code": "12345678"}),
        ),
    ] {
        for token in [None, Some(&app.admin_a)] {
            let response = app
                .router
                .clone()
                .oneshot(request(token, Method::POST, &uri, Some(body.clone())))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn proof_verification_and_consumption_are_not_exposed_over_http() {
    let _guard = crate::route::registration_gate::test_support::GATE_ROUTE_TEST_LOCK
        .lock()
        .await;
    let keto = MockServer::start().await;
    let app = app(&keto).await;
    for uri in [
        "/api/v1/registration/email-proofs",
        "/api/v1/registration/email-proofs/verify",
        "/api/v1/registration/email-proofs/consume",
        "/api/v1/registration/email-challenges/abc/verify",
        "/api/v1/registration/email-challenges/abc/consume",
        "/internal/v1/registration/email-proofs/verify",
    ] {
        for token in [None, Some(&app.admin_a)] {
            let response = app
                .router
                .clone()
                .oneshot(request(
                    token,
                    Method::POST,
                    uri,
                    Some(serde_json::json!({"proof": "x"})),
                ))
                .await
                .unwrap();
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND
                        | StatusCode::METHOD_NOT_ALLOWED
                        | StatusCode::UNAUTHORIZED
                ),
                "{uri} must not be a write entry: {}",
                response.status()
            );
            assert_ne!(response.status(), StatusCode::OK, "{uri}");
        }
    }
}

#[test]
fn openapi_documents_the_admin_registration_protection_endpoints() {
    let spec: serde_json::Value =
        serde_json::from_str(&crate::openapi::generate_openapi_json()).unwrap();
    for (path, method, secured) in [
        ("/api/v1/admin/registration-gate/protections", "get", true),
        (
            "/api/v1/admin/registration-gate/protections/{protection}/verify",
            "post",
            true,
        ),
    ] {
        let operation = &spec["paths"][path][method];
        assert!(operation.is_object(), "{method} {path} must be registered");
        assert_eq!(
            operation.get("security").is_some(),
            secured,
            "{method} {path} security"
        );
    }
    let paths = spec["paths"].as_object().unwrap();
    assert!(
        !paths
            .keys()
            .any(|p| p.contains("email-proof") || p.contains("email-challenges")),
        "registrants are verified by Kratos, not by an Emumet endpoint"
    );
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    for name in ["ProtectionReadinessResponse", "VerifyProtectionResponse"] {
        assert!(schemas.contains_key(name), "{name}");
    }
    for name in [
        "CreateEmailChallengeRequest",
        "EmailChallengeResponse",
        "ConfirmEmailChallengeRequest",
        "EmailProofResponse",
    ] {
        assert!(!schemas.contains_key(name), "{name}");
    }
    // 検証は入力なし (d15-q05): 要求の本文に token / challenge_id / code は存在しない。
    assert!(
        schemas["VerifyProtectionRequest"]
            .get("properties")
            .and_then(|p| p.as_object())
            .is_none_or(|p| p.is_empty()),
        "the verification request takes no input"
    );
    // 管理者の応答に secret・token・メールアドレスを持つフィールドはない。
    for name in [
        "ProtectionReadinessResponse",
        "VerifyProtectionResponse",
        "LastCheckResponse",
    ] {
        let properties = schemas[name]["properties"].as_object().unwrap();
        for forbidden in [
            "secret",
            "password",
            "token",
            "proof",
            "email_address",
            "email",
        ] {
            assert!(
                !properties.keys().any(|key| key == forbidden),
                "{name} must not expose {forbidden}"
            );
        }
    }
}
