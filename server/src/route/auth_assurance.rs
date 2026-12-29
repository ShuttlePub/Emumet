//! The two assurance routes read by the BFF. The contract is `docs/auth-assurance.md`.

use crate::api::AuthAssuranceApi;
use crate::auth::AuthClaims;
use crate::handler::AppModule;
use crate::problem::Problem;
use crate::schema::auth_assurance::{AssuranceResponse, LoginAssuranceResponse};
use application::service::auth_assurance::{Assurance, AssuranceError};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Extension, Json, Router};
use time::format_description::well_known::Rfc3339;

/// Every `Cookie` header of the request as one, so that a second session cookie cannot hide in a
/// second header.
pub(crate) fn cookie_header(headers: &HeaderMap) -> String {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The answer of an access token holder's assurance that could not be given.
pub(crate) fn refusal(error: AssuranceError) -> Problem {
    match error {
        AssuranceError::NoSession => {
            Problem::new(StatusCode::FORBIDDEN, "identity_session_missing")
        }
        AssuranceError::SubjectMismatch => Problem::new(StatusCode::FORBIDDEN, "subject_mismatch"),
        AssuranceError::Unavailable => {
            Problem::new(StatusCode::SERVICE_UNAVAILABLE, "assurance_unavailable")
        }
    }
}

fn second_step_methods(assurance: &Assurance) -> Vec<&'static str> {
    assurance
        .second_step_methods
        .iter()
        .map(|method| method.as_str())
        .collect()
}

#[utoipa::path(
    get,
    path = "/auth/login-assurance",
    description = "Where a login goes after its first step, judged from the `ory_kratos_session` cookie alone.",
    responses(
        (status = 200, body = LoginAssuranceResponse),
        (status = 401, description = "No single, known and active identity session"),
        (status = 503, description = "The session cannot be judged or an upstream failed"),
    ),
    tag = "Auth",
)]
pub(crate) async fn get_login_assurance(
    State(api): State<AuthAssuranceApi>,
    headers: HeaderMap,
) -> Result<Json<LoginAssuranceResponse>, Problem> {
    let assurance = api
        .login_assurance(&cookie_header(&headers))
        .await
        .map_err(|error| match error {
            AssuranceError::NoSession => {
                Problem::new(StatusCode::UNAUTHORIZED, "identity_session_missing")
            }
            other => refusal(other),
        })?;
    Ok(Json(LoginAssuranceResponse {
        next: assurance.login_next().as_str(),
        second_step_methods: second_step_methods(&assurance),
        recovery_codes_left: assurance.recovery_codes_left,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/assurance",
    description = "The assurance of the caller. The `ory_kratos_session` cookie must belong to the identity of the access token.",
    responses(
        (status = 200, body = AssuranceResponse),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "`identity_session_missing` or `subject_mismatch`"),
        (status = 503, description = "The session cannot be judged or an upstream failed"),
    ),
    security(("bearer_auth" = [])),
    tag = "Auth",
)]
pub(crate) async fn get_assurance(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<AuthAssuranceApi>,
    headers: HeaderMap,
) -> Result<Json<AssuranceResponse>, Problem> {
    let (session, assurance) = api
        .identity_assurance(claims, &cookie_header(&headers))
        .await
        .map_err(refusal)?;
    let verified_until = assurance
        .verified_until
        .map(|until| until.format(&Rfc3339))
        .transpose()
        .map_err(|_| refusal(AssuranceError::Unavailable))?;
    Ok(Json(AssuranceResponse {
        kratos_session_id: session.session_id,
        second_step_configured: assurance.second_step_configured,
        second_step_methods: second_step_methods(&assurance),
        has_passkey: assurance.has_passkey,
        strong_satisfied: assurance.strong_satisfied,
        second_step_pending: assurance.second_step_pending,
        verified_until,
        reauth_methods: assurance
            .reauth_methods
            .iter()
            .map(|method| method.as_str())
            .collect(),
        recovery_codes_left: assurance.recovery_codes_left,
        admin_entry: assurance.admin_entry.map(|entry| entry.as_str()),
    }))
}

pub trait LoginAssuranceRouter {
    fn route_login_assurance(self) -> Self;
}

impl LoginAssuranceRouter for Router<AppModule> {
    fn route_login_assurance(self) -> Self {
        self.route("/auth/login-assurance", get(get_login_assurance))
    }
}

pub trait AuthAssuranceRouter {
    fn route_auth_assurance(self) -> Self;
}

impl AuthAssuranceRouter for Router<AppModule> {
    fn route_auth_assurance(self) -> Self {
        self.route("/auth/assurance", get(get_assurance))
    }
}

#[cfg(test)]
#[path = "auth_assurance_tests.rs"]
mod tests;
