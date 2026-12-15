use super::status_of;
use crate::api::OAuth2Api;
use crate::schema::oauth2::{ConsentDecision, ConsentQuery, OAuth2Response};
use application::service::login_consent::{ConsentDecision as Decision, LoginConsentError};
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kernel::interfaces::login_consent::ConsentChallenge;

// ---------------------------------------------------------------------------
// GET /oauth2/consent
// ---------------------------------------------------------------------------

#[utoipa::path(
    get,
    path = "/oauth2/consent",
    description = "Retrieve consent request details or auto-accept if skip is configured. A request whose scope contains `emumet:*` is a link consent (contract link-consent-api): it is never auto-accepted and needs the user's Kratos session cookie, which must match the Hydra subject (403 `not_permitted` otherwise, before anything is sent to Hydra).",
    params(("consent_challenge" = String, Query, description = "Hydra consent challenge")),
    responses(
        (status = 200, description = "Consent details for user approval (`show_consent`), or for a link consent `show_link_consent` {client, requested, groups} or `link_consent_committed` {profile_name, include_private, resume_token}", body = OAuth2Response),
        (status = 302, description = "Redirect (auto-accepted or skipped; never for a link consent)"),
        (status = 400, description = "Link consent that cannot be granted (problem+json code invalid_scope / invalid_request; redirect_to is present once Hydra rejected it)"),
        (status = 403, description = "Link consent: no valid session or another subject (problem+json code not_permitted)"),
        (status = 410, description = "Link consent: the challenge expired (code consent_expired, return_origin)"),
        (status = 502, description = "Bad gateway (Hydra error)"),
    ),
    tag = "OAuth2",
)]
pub(crate) async fn get_consent(
    State(api): State<OAuth2Api>,
    Query(ConsentQuery { consent_challenge }): Query<ConsentQuery>,
    headers: HeaderMap,
) -> Response {
    match api
        .begin_link_consent(
            &ConsentChallenge::new(consent_challenge),
            super::link_consent::cookie_of(&headers),
        )
        .await
    {
        Ok(begin) => super::link_consent::begin_response(begin),
        Err(error) => super::link_consent::error_response(error),
    }
}

// ---------------------------------------------------------------------------
// POST /oauth2/consent
// ---------------------------------------------------------------------------

#[utoipa::path(
    post,
    path = "/oauth2/consent",
    description = "Submit consent decision (accept or reject).",
    request_body = ConsentDecision,
    responses(
        (status = 302, description = "Redirect after consent decision"),
        (status = 400, description = "Invalid scope requested"),
        (status = 502, description = "Bad gateway (Hydra error)"),
    ),
    tag = "OAuth2",
)]
#[allow(clippy::result_large_err)]
pub(crate) async fn post_consent(
    State(api): State<OAuth2Api>,
    Json(decision): Json<ConsentDecision>,
) -> Result<Response, Response> {
    let redirect = api
        .decide_consent(Decision {
            challenge: ConsentChallenge::new(decision.consent_challenge),
            accept: decision.accept,
            grant_scope: decision.grant_scope,
        })
        .await
        .map_err(|error| match error {
            LoginConsentError::LinkConsentRequired => super::link_consent::link_consent_required(),
            other => status_of(other).into_response(),
        })?;

    Ok(OAuth2Response::Redirect {
        redirect_to: redirect.into_string(),
    }
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{assert_redirect, build_app, response_json};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // -----------------------------------------------------------------------
    // GET /oauth2/consent
    // -----------------------------------------------------------------------

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_skip_returns_redirect() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", "consent-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "consent-1",
                "skip": true,
                "subject": "user-uuid",
                "client": null,
                "requested_scope": ["openid"],
                "requested_access_token_audience": ["account"]
            })))
            .mount(&hydra_mock)
            .await;

        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/accept"))
            .and(query_param("consent_challenge", "consent-1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "redirect_to": "http://example.com/token"
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::get("/oauth2/consent?consent_challenge=consent-1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_redirect(&resp, "http://example.com/token");
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_client_skip_consent_returns_redirect() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", "consent-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "consent-2",
                "skip": false,
                "subject": "user-uuid",
                "client": {
                    "client_id": "my-app",
                    "client_name": "My App",
                    "skip_consent": true
                },
                "requested_scope": ["openid", "offline"],
                "requested_access_token_audience": ["account"]
            })))
            .mount(&hydra_mock)
            .await;

        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/accept"))
            .and(query_param("consent_challenge", "consent-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "redirect_to": "http://example.com/token2"
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::get("/oauth2/consent?consent_challenge=consent-2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_redirect(&resp, "http://example.com/token2");
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_no_skip_returns_show_consent() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", "consent-3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "consent-3",
                "skip": false,
                "subject": "user-uuid",
                "client": {
                    "client_id": "my-app",
                    "client_name": "My App",
                    "skip_consent": false
                },
                "requested_scope": ["openid", "profile"],
                "requested_access_token_audience": ["account"]
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::get("/oauth2/consent?consent_challenge=consent-3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let json = response_json(resp).await;
        assert_eq!(json["action"], "show_consent");
        assert_eq!(json["consent_challenge"], "consent-3");
        assert_eq!(json["client_name"], "My App");
        assert_eq!(
            json["requested_scope"],
            serde_json::json!(["openid", "profile"])
        );
    }

    // -----------------------------------------------------------------------
    // POST /oauth2/consent
    // -----------------------------------------------------------------------

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_accept_valid_scopes_returns_redirect() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", "consent-4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "consent-4",
                "skip": false,
                "subject": "user-uuid",
                "client": null,
                "requested_scope": ["openid", "profile"],
                "requested_access_token_audience": ["account"]
            })))
            .mount(&hydra_mock)
            .await;

        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/accept"))
            .and(query_param("consent_challenge", "consent-4"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "redirect_to": "http://example.com/done"
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::post("/oauth2/consent")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&serde_json::json!({
                            "consent_challenge": "consent-4",
                            "accept": true,
                            "grant_scope": ["openid"]
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_redirect(&resp, "http://example.com/done");
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_accept_invalid_scope_returns_400() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", "consent-5"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "challenge": "consent-5",
                "skip": false,
                "subject": "user-uuid",
                "client": null,
                "requested_scope": ["openid"],
                "requested_access_token_audience": ["account"]
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::post("/oauth2/consent")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&serde_json::json!({
                            "consent_challenge": "consent-5",
                            "accept": true,
                            "grant_scope": ["openid", "admin"]
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn consent_reject_returns_redirect() {
        let hydra_mock = MockServer::start().await;
        let kratos_mock = MockServer::start().await;

        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/reject"))
            .and(query_param("consent_challenge", "consent-6"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "redirect_to": "http://example.com/denied"
            })))
            .mount(&hydra_mock)
            .await;

        let app = build_app(&hydra_mock.uri(), &kratos_mock.uri()).await;

        let resp = app
            .oneshot(
                Request::post("/oauth2/consent")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_string(&serde_json::json!({
                            "consent_challenge": "consent-6",
                            "accept": false,
                            "grant_scope": null
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_redirect(&resp, "http://example.com/denied");
    }
}
