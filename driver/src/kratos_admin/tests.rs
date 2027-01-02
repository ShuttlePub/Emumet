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

async fn passkeys(body: Value) -> Result<Vec<PasskeyCredential>, UpstreamError> {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/admin/identities/identity-1"))
        .and(query_param("include_credential", "passkey"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    KratosAdminClient::new(server.uri())
        .read_passkeys("identity-1")
        .await
}

#[tokio::test]
async fn passkeys_are_read_with_ids_in_the_browser_form() {
    // The id is standard base64 with padding, as observed from Kratos v1.3.1 (S0-5).
    let read = passkeys(json!({"credentials": {"passkey": {"config": {"credentials": [
        {"id": "+/8y3dOxbi9kLCugAm3Xkw==", "display_name": "", "added_at": "2027-01-01T08:50:23Z"},
        {"id": "AQ=="}
    ]}}}}))
    .await
    .unwrap();
    assert_eq!(
        read,
        [
            PasskeyCredential {
                id: PasskeyCredentialId::parse("-_8y3dOxbi9kLCugAm3Xkw").unwrap(),
                display_name: Some(String::new()),
                added_at: Some(time::macros::datetime!(2027-01-01 08:50:23 UTC)),
            },
            PasskeyCredential {
                id: PasskeyCredentialId::parse("AQ").unwrap(),
                display_name: None,
                added_at: None,
            },
        ]
    );
}

#[tokio::test]
async fn an_identity_without_a_passkey_has_none_and_an_unreadable_one_is_an_error() {
    for none in [
        json!({"credentials": {"code": {}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": []}}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": null}}}}),
    ] {
        assert_eq!(passkeys(none.clone()).await.unwrap(), [], "{none}");
    }
    for unreadable in [
        json!({"credentials": {"passkey": {}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": [{"id": "-_8y"}]}}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": [{"id": ""}]}}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": [{}]}}}}),
        json!({"credentials": {"passkey": {"config": {"credentials": [
            {"id": "AQ==", "added_at": "yesterday"}
        ]}}}}),
    ] {
        let error = passkeys(unreadable.clone()).await.unwrap_err();
        assert_eq!(
            error.kind(),
            UpstreamErrorKind::InvalidResponse,
            "{unreadable}"
        );
    }
}

#[tokio::test]
async fn the_registration_date_of_the_app_is_read_without_its_secret() {
    for (credentials, expected) in [
        (
            json!({"totp": {
                "type": "totp",
                "created_at": "2027-01-02T05:22:38.774203Z",
                "updated_at": "2027-01-02T05:22:38.800907Z"
            }}),
            Some(time::macros::datetime!(2027-01-02 05:22:38.774203 UTC)),
        ),
        (json!({"totp": {"type": "totp"}}), None),
        (json!({"code": {}}), None),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/admin/identities/identity-1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({ "credentials": credentials })),
            )
            .mount(&server)
            .await;
        let read = KratosAdminClient::new(server.uri())
            .totp_registered_at("identity-1")
            .await
            .unwrap();
        assert_eq!(read, expected, "{credentials}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].url.query(), None);
    }
}

async fn removed(
    credential: SecondStepCredential,
    answer: ResponseTemplate,
) -> Result<(), UpstreamError> {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/admin/identities/identity-1/credentials/{}",
            credential.as_str()
        )))
        .respond_with(answer)
        .expect(1)
        .mount(&server)
        .await;
    KratosAdminClient::new(server.uri())
        .remove_second_step("identity-1", credential)
        .await
}

/// The 404 bodies as observed from Kratos v1.3.1 (S0-10).
#[tokio::test]
async fn only_a_credential_that_is_not_set_up_counts_as_removed() {
    use SecondStepCredential::{LookupSecret, Totp};
    let not_found = |reason: Option<&str>, message: &str| {
        let mut error = json!({"code": 404, "status": "Not Found", "message": message});
        if let Some(reason) = reason {
            error["reason"] = json!(reason);
        }
        ResponseTemplate::new(404).set_body_json(json!({ "error": error }))
    };
    let not_set_up = |kind: &str| {
        not_found(
            Some(&format!(
                "You tried to remove a {kind} but this user have no {kind} set up."
            )),
            "The requested resource could not be found",
        )
    };
    for credential in [LookupSecret, Totp] {
        let kind = credential.as_str();
        for done in [ResponseTemplate::new(204), not_set_up(kind)] {
            removed(credential, done).await.unwrap();
        }
    }
    for (answer, status) in [
        // An unknown identity.
        (not_found(None, "Unable to locate the resource"), 404),
        (not_set_up("totp"), 404),
        (not_found(Some("something else"), "x"), 404),
        (ResponseTemplate::new(404), 404),
        (ResponseTemplate::new(500), 500),
    ] {
        let error = removed(LookupSecret, answer).await.unwrap_err();
        assert_eq!(error.kind(), UpstreamErrorKind::Status(status));
        assert!(!error.detail().contains("identity-1"), "{}", error.detail());
    }
}
