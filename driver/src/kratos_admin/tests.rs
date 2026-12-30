use super::*;
use serde_json::{json, Value};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ADDRESS: &str = "person@example.com";

async fn credentials(body: Value) -> Result<IdentityCredentials, UpstreamError> {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/admin/identities/identity-1"))
        .and(query_param("include_credential", "lookup_secret"))
        .and(query_param("include_credential", "passkey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    KratosAdminClient::new(format!("{}/", server.uri()))
        .read_credentials("identity-1")
        .await
}

#[tokio::test]
async fn credential_kinds_and_unused_recovery_codes_are_read() {
    let only_code = credentials(json!({"credentials": {"code": {"type": "code"}}}))
        .await
        .unwrap();
    assert_eq!(only_code, IdentityCredentials::default());

    let all = credentials(json!({"credentials": {
        "code": {},
        "totp": {},
        "passkey": {"config": {"credentials": [{"id": "key"}]}},
        "lookup_secret": {"config": {"recovery_codes": [
            {"code": "a"},
            {"code": "b", "used_at": null},
            {"code": "c", "used_at": "2026-12-29T17:01:17.583896Z"}
        ]}}
    }}))
    .await
    .unwrap();
    assert_eq!(
        all,
        IdentityCredentials {
            has_passkey: true,
            has_totp: true,
            unused_lookup_codes: Some(2),
        }
    );

    let used_up = credentials(json!({"credentials": {
        "passkey": {"config": {"credentials": []}},
        "lookup_secret": {"config": {"recovery_codes": [
            {"code": "a", "used_at": "2026-12-29T17:01:17Z"}
        ]}}
    }}))
    .await
    .unwrap();
    assert_eq!(
        used_up,
        IdentityCredentials {
            has_passkey: false,
            has_totp: false,
            unused_lookup_codes: Some(0),
        }
    );
}

#[tokio::test]
async fn recovery_codes_that_cannot_be_counted_are_an_invalid_response() {
    let error = credentials(json!({"credentials": {"lookup_secret": {}}}))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), UpstreamErrorKind::InvalidResponse);
}

#[tokio::test]
async fn an_address_is_registered_when_an_identity_has_it_as_identifier() {
    for (found, expected) in [(json!([{"id": "identity-1"}]), true), (json!([]), false)] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/identities"))
            .and(query_param("credentials_identifier", ADDRESS))
            .respond_with(ResponseTemplate::new(200).set_body_json(found))
            .expect(1)
            .mount(&server)
            .await;
        let registered = KratosAdminClient::new(server.uri())
            .is_registered(ADDRESS)
            .await
            .unwrap();
        assert_eq!(registered, expected);
    }
}

#[tokio::test]
async fn failures_are_reported_without_the_address() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let failed = KratosAdminClient::new(server.uri())
        .is_registered(ADDRESS)
        .await
        .unwrap_err();
    assert_eq!(failed.kind(), UpstreamErrorKind::Status(500));
    assert!(!failed.detail().contains("person"), "{}", failed.detail());

    let unreachable = KratosAdminClient::new("http://127.0.0.1:1".to_string())
        .is_registered(ADDRESS)
        .await
        .unwrap_err();
    assert_eq!(unreachable.kind(), UpstreamErrorKind::Unreachable);
    assert!(
        !unreachable.detail().contains("person"),
        "{}",
        unreachable.detail()
    );
}

#[tokio::test]
async fn an_answer_after_the_deadline_is_unreachable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([]))
                .set_delay(REQUEST_DEADLINE + Duration::from_millis(500)),
        )
        .mount(&server)
        .await;
    let error = KratosAdminClient::new(server.uri())
        .is_registered(ADDRESS)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), UpstreamErrorKind::Unreachable);
}
