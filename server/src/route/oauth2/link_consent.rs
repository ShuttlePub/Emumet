//! HTTP conversion of the link consent flow (host contract `link-consent-api`).
use super::status_of;
use crate::api::OAuth2Api;
use crate::problem::Problem;
use crate::schema::oauth2::{
    LinkConsentPostBody, LinkConsentSwitchRedeemBody, LinkConsentSwitchTicketBody, OAuth2Response,
};
use application::service::link_consent::{
    AcceptedConsent, CommittedView, LinkConsentBegin, LinkConsentError, LinkSelection, PageGroup,
    PageProfile,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use kernel::interfaces::link_consent::{role_str, CollectionHolder, REQUIRED_SCOPES};
use kernel::interfaces::login_consent::ConsentChallenge;
use serde_json::{json, Value};

pub(super) fn cookie_of(headers: &HeaderMap) -> &str {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn profile_json(profile: PageProfile) -> Value {
    json!({
        "profile_id": profile.profile_id,
        "display_name": profile.display_name,
        "username": profile.username,
        "icon_url": profile.icon_url,
        "selectable": profile.selectable,
        "reason": profile.reason,
        "mode": profile.mode.map(|m| m.as_str()),
        "same_client_link_id": profile.same_client_link_id,
        "collection": profile.collection.map(|c| match c {
            CollectionHolder::None => json!({"holder": "none"}),
            CollectionHolder::SameClient => json!({"holder": "same_client"}),
            CollectionHolder::Other { host } => json!({"holder": "other", "host": host}),
        }),
        "private_initial": profile.private_initial,
        "selection_token": profile.selection_token,
    })
}

fn group_json(group: PageGroup) -> Value {
    match group {
        PageGroup::Personal { profiles } => json!({
            "kind": "personal",
            "profiles": profiles.into_iter().map(profile_json).collect::<Vec<_>>(),
        }),
        PageGroup::Organization {
            org_name,
            role,
            profiles,
        } => json!({
            "kind": "organization",
            "org_name": org_name,
            "role": role_str(role),
            "profiles": profiles.into_iter().map(profile_json).collect::<Vec<_>>(),
        }),
    }
}

fn committed_json(view: CommittedView) -> Value {
    json!({
        "type": "link_consent_committed",
        "profile_name": view.profile_name,
        "include_private": view.include_private,
        "resume_token": view.resume_token,
    })
}

pub(super) fn begin_response(begin: LinkConsentBegin) -> Response {
    match begin {
        LinkConsentBegin::Generic(outcome) => OAuth2Response::from(outcome).into_response(),
        LinkConsentBegin::Committed(view) => Json(committed_json(view)).into_response(),
        LinkConsentBegin::Page(page) => {
            let page = *page;
            Json(json!({
                "type": "show_link_consent",
                "client": {
                    "client_id": page.client.client_id,
                    "name": page.client.name,
                    "logo_uri": page.client.logo_uri,
                    "origin": page.client.origin,
                    "official": page.client.official,
                },
                "requested": {
                    "required": REQUIRED_SCOPES,
                    "private": page.requests_private,
                },
                "groups": page.groups.into_iter().map(group_json).collect::<Vec<_>>(),
            }))
            .into_response()
        }
    }
}

pub(super) fn error_response(error: LinkConsentError) -> Response {
    match error {
        LinkConsentError::NotPermitted => {
            Problem::new(StatusCode::FORBIDDEN, "not_permitted").into_response()
        }
        LinkConsentError::Rejected {
            code,
            description,
            redirect_to,
        } => {
            let mut problem =
                Problem::new(StatusCode::BAD_REQUEST, code).with("detail", description);
            if let Some(redirect_to) = redirect_to {
                problem = problem.with("redirect_to", redirect_to);
            }
            problem.into_response()
        }
        LinkConsentError::CollectionMoved { profile_name } => {
            Problem::new(StatusCode::CONFLICT, "collection_moved")
                .with("profile_name", profile_name)
                .into_response()
        }
        LinkConsentError::SelectionStale => {
            Problem::new(StatusCode::CONFLICT, "selection_stale").into_response()
        }
        LinkConsentError::ProfileUnavailable => {
            Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "profile_unavailable").into_response()
        }
        LinkConsentError::SubmissionMismatch => {
            Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "submission_mismatch").into_response()
        }
        LinkConsentError::ConsentCommitted(view) => {
            Problem::new(StatusCode::CONFLICT, "consent_committed")
                .with("profile_name", view.profile_name)
                .with("include_private", view.include_private)
                .with("resume_token", view.resume_token)
                .into_response()
        }
        LinkConsentError::ConsentInProgress => {
            Problem::new(StatusCode::CONFLICT, "consent_in_progress").into_response()
        }
        LinkConsentError::Expired { return_origin } => {
            Problem::new(StatusCode::GONE, "consent_expired")
                .with("return_origin", return_origin)
                .into_response()
        }
        LinkConsentError::RestartRequired { return_origin } => {
            Problem::new(StatusCode::GONE, "consent_restart_required")
                .with("return_origin", return_origin)
                .into_response()
        }
        LinkConsentError::SwitchUnavailable => {
            Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "switch_unavailable").into_response()
        }
        LinkConsentError::SwitchTicketInvalid => {
            Problem::new(StatusCode::CONFLICT, "switch_ticket_invalid").into_response()
        }
        LinkConsentError::Unavailable(_) => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable").into_response()
        }
        LinkConsentError::Login(error) => match error {
            application::service::login_consent::LoginConsentError::LinkConsentRequired => {
                link_consent_required()
            }
            other => {
                let status = status_of(other);
                Problem::new(
                    status,
                    if status == StatusCode::BAD_GATEWAY {
                        "upstream_unavailable"
                    } else {
                        "invalid_request"
                    },
                )
                .into_response()
            }
        },
    }
}

pub(super) fn link_consent_required() -> Response {
    Problem::new(StatusCode::BAD_REQUEST, "link_consent_required").into_response()
}

fn success_response(accepted: AcceptedConsent) -> Response {
    Json(json!({
        "redirect_to": accepted.redirect_to,
        "mode": accepted.mode.as_str(),
    }))
    .into_response()
}

#[utoipa::path(
    post,
    path = "/oauth2/consent/link",
    description = "Accept a link consent: a Profile selection, or a resume with a resume_token.",
    request_body = LinkConsentPostBody,
    responses(
        (status = 200, description = "{redirect_to, mode}"),
        (status = 400, description = "invalid_scope / invalid_request"),
        (status = 403, description = "not_permitted"),
        (status = 409, description = "collection_moved / selection_stale / consent_committed / consent_in_progress"),
        (status = 410, description = "consent_expired / consent_restart_required"),
        (status = 422, description = "profile_unavailable / submission_mismatch"),
        (status = 503, description = "temporarily unavailable"),
    ),
    tag = "OAuth2",
)]
pub(crate) async fn post_link_consent(
    State(api): State<OAuth2Api>,
    headers: HeaderMap,
    body: Result<Json<LinkConsentPostBody>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Problem::new(StatusCode::BAD_REQUEST, "invalid_request").into_response();
    };
    let cookie = cookie_of(&headers);
    let result = match body {
        LinkConsentPostBody::Resume {
            consent_challenge,
            resume_token,
        } => {
            api.resume_link_consent(
                ConsentChallenge::new(consent_challenge),
                resume_token,
                cookie,
            )
            .await
        }
        LinkConsentPostBody::Select {
            consent_challenge,
            submission_id,
            profile_id,
            selection_token,
            include_private,
        } => {
            if submission_id.is_empty() || submission_id.len() > 256 {
                return Problem::new(StatusCode::BAD_REQUEST, "invalid_request").into_response();
            }
            api.select_link_consent(
                LinkSelection {
                    consent_challenge,
                    submission_id,
                    profile_id,
                    selection_token,
                    include_private,
                },
                cookie,
            )
            .await
        }
    };
    match result {
        Ok(accepted) => success_response(accepted),
        Err(error) => error_response(error),
    }
}

#[utoipa::path(
    post,
    path = "/oauth2/consent/link/switch/ticket",
    description = "Issue the one-time ticket that lets another account continue this link consent (D121).",
    request_body = LinkConsentSwitchTicketBody,
    responses(
        (status = 200, description = "{type: link_consent_switch_ticket, switch_ticket}"),
        (status = 400, description = "invalid_request"),
        (status = 403, description = "not_permitted"),
        (status = 409, description = "consent_in_progress"),
        (status = 410, description = "consent_expired"),
        (status = 422, description = "switch_unavailable"),
        (status = 502, description = "upstream_unavailable (Hydra or Kratos error)"),
        (status = 503, description = "temporarily unavailable"),
    ),
    tag = "OAuth2",
)]
pub(crate) async fn post_link_consent_switch_ticket(
    State(api): State<OAuth2Api>,
    headers: HeaderMap,
    body: Result<Json<LinkConsentSwitchTicketBody>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Problem::new(StatusCode::BAD_REQUEST, "invalid_request").into_response();
    };
    match api
        .issue_link_consent_switch_ticket(
            ConsentChallenge::new(body.consent_challenge),
            cookie_of(&headers),
        )
        .await
    {
        Ok(switch_ticket) => Json(json!({
            "type": "link_consent_switch_ticket",
            "switch_ticket": switch_ticket,
        }))
        .into_response(),
        Err(error) => error_response(error),
    }
}

#[utoipa::path(
    post,
    path = "/oauth2/consent/link/switch/redeem",
    description = "Redeem the switch ticket with another account's session; returns the URL that continues the client's authorization request (D121).",
    request_body = LinkConsentSwitchRedeemBody,
    responses(
        (status = 200, description = "{redirect_to}"),
        (status = 400, description = "invalid_request"),
        (status = 403, description = "not_permitted"),
        (status = 409, description = "switch_ticket_invalid / consent_in_progress"),
        (status = 410, description = "consent_expired"),
        (status = 422, description = "switch_unavailable"),
        (status = 502, description = "upstream_unavailable (Hydra or Kratos error)"),
        (status = 503, description = "temporarily unavailable"),
    ),
    tag = "OAuth2",
)]
pub(crate) async fn post_link_consent_switch_redeem(
    State(api): State<OAuth2Api>,
    headers: HeaderMap,
    body: Result<Json<LinkConsentSwitchRedeemBody>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else {
        return Problem::new(StatusCode::BAD_REQUEST, "invalid_request").into_response();
    };
    match api
        .redeem_link_consent_switch_ticket(
            ConsentChallenge::new(body.consent_challenge),
            body.switch_ticket,
            cookie_of(&headers),
        )
        .await
    {
        Ok(redirect_to) => Json(json!({ "redirect_to": redirect_to })).into_response(),
        Err(error) => error_response(error),
    }
}

#[cfg(test)]
#[path = "link_consent_tests.rs"]
mod tests;
