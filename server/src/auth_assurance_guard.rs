//! Guard of the admin APIs that need the assurance of E5. No existing route carries it: the admin
//! screens of a later unit mount it on their own routes. The contract is `docs/auth-assurance.md`.

// Mounted by the units that add those routes.
#![cfg_attr(not(test), allow(dead_code))]

use crate::api::AuthAssuranceApi;
use crate::auth::AuthClaims;
use crate::handler::AppModule;
use crate::problem::Problem;
use crate::route::auth_assurance::{cookie_header, refusal};
use application::service::auth_assurance::AdminEntry;
use axum::body::Body;
use axum::extract::{FromRef, State};
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminAssurance {
    /// The admin screens may be entered.
    Entry,
    /// The identity was verified recently, for the important operations.
    Fresh,
}

/// Use with `middleware::from_fn_with_state((module, level), ...)` behind the JWT middleware.
pub(crate) async fn require_admin_assurance(
    State((module, level)): State<(AppModule, AdminAssurance)>,
    Extension(claims): Extension<AuthClaims>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let api = AuthAssuranceApi::from_ref(&module);
    let cookies = cookie_header(request.headers());
    let assurance = match api.identity_assurance(claims, &cookies).await {
        Ok((_, assurance)) => assurance,
        Err(error) => return refusal(error).into_response(),
    };
    let Some(entry) = assurance.admin_entry else {
        return Problem::new(StatusCode::FORBIDDEN, "permission_denied").into_response();
    };
    let refused = match level {
        AdminAssurance::Entry if entry != AdminEntry::Enter => Some("second_step_required"),
        AdminAssurance::Fresh if !assurance.verified_at(OffsetDateTime::now_utc()) => {
            Some("reauth_required")
        }
        _ => None,
    };
    match refused {
        Some(code) => Problem::new(StatusCode::FORBIDDEN, code).into_response(),
        None => next.run(request).await,
    }
}
