//! The authentication settings routes used by the BFF. The contract is `docs/auth-settings.md`.

use crate::api::{AuthSettingsApi, SecurityError, SettingsAuthorizeError};
use crate::auth::AuthClaims;
use crate::handler::AppModule;
use crate::problem::Problem;
use crate::route::auth_assurance::{cookie_header, refusal};
use crate::schema::auth_settings::{
    AuthSettingsAuthorizeRequest, AuthSettingsAuthorizeResponse, AuthSettingsOperation,
    PasskeyResponse, SecurityResponse,
};
use application::service::auth_assurance::AssuranceError;
use application::service::auth_settings::{ProposedPasskey, SettingsChangeError};
use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use kernel::interfaces::auth_settings::PasskeyCredentialId;
use time::format_description::well_known::Rfc3339;

fn invalid_op() -> Problem {
    Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_op")
}

fn change_refusal(error: SettingsChangeError) -> Problem {
    match error {
        SettingsChangeError::Frozen => Problem::new(StatusCode::CONFLICT, "frozen"),
        SettingsChangeError::ReauthRequired => {
            Problem::new(StatusCode::FORBIDDEN, "reauth_required")
        }
        SettingsChangeError::ReloginRequired => {
            Problem::new(StatusCode::FORBIDDEN, "relogin_required")
        }
        SettingsChangeError::StateChanged => Problem::new(StatusCode::CONFLICT, "state_changed"),
        SettingsChangeError::AdminSecondStepRequired => {
            Problem::new(StatusCode::CONFLICT, "admin_second_step_required")
        }
        SettingsChangeError::InvalidName => {
            Problem::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid_name")
        }
        SettingsChangeError::InvalidCredentialId => invalid_op(),
        SettingsChangeError::CredentialExists => {
            Problem::new(StatusCode::CONFLICT, "credential_exists")
        }
        SettingsChangeError::Unavailable => refusal(AssuranceError::Unavailable),
    }
}

fn authorize_refusal(error: SettingsAuthorizeError) -> Problem {
    match error {
        SettingsAuthorizeError::Assurance(error) => refusal(error),
        SettingsAuthorizeError::Change(error) => change_refusal(error),
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/settings/authorize",
    description = "Whether the caller may change its authentication settings now. The `ory_kratos_session` cookie must belong to the identity of the access token. With `passkey`, the name is stored for the credential that is about to be submitted.",
    request_body = AuthSettingsAuthorizeRequest,
    responses(
        (status = 200, body = AuthSettingsAuthorizeResponse),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "`reauth_required`, `relogin_required`, `identity_session_missing` or `subject_mismatch`"),
        (status = 409, description = "`frozen`, `state_changed` or `credential_exists`"),
        (status = 422, description = "`invalid_op` or `invalid_name`"),
        (status = 503, description = "Nothing can be judged or an upstream failed"),
    ),
    security(("bearer_auth" = [])),
    tag = "Auth",
)]
pub(crate) async fn post_settings_authorize(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<AuthSettingsApi>,
    headers: HeaderMap,
    body: Result<Json<AuthSettingsAuthorizeRequest>, JsonRejection>,
) -> Result<Json<AuthSettingsAuthorizeResponse>, Problem> {
    let Ok(Json(AuthSettingsAuthorizeRequest {
        op,
        passkey,
        passkey_remove,
    })) = body
    else {
        return Err(invalid_op());
    };
    let cookie = cookie_header(&headers);
    match (op, passkey, passkey_remove) {
        (AuthSettingsOperation::PasskeyAdd, passkey, None) => {
            let proposed = passkey.map(|passkey| ProposedPasskey {
                credential_id: passkey.credential_id,
                name: passkey.name,
            });
            api.authorize_passkey_add(claims, &cookie, proposed.as_ref())
                .await
        }
        (AuthSettingsOperation::PasskeyRemove, None, Some(remove)) => {
            let credential_id =
                PasskeyCredentialId::parse(&remove.credential_id).ok_or_else(invalid_op)?;
            api.authorize_passkey_remove(claims, &cookie, &credential_id)
                .await
        }
        (AuthSettingsOperation::TotpAdd, None, None) => {
            api.authorize_totp_add(claims, &cookie).await
        }
        (AuthSettingsOperation::RecoveryCodes, None, None) => {
            api.authorize_recovery_codes(claims, &cookie).await
        }
        _ => return Err(invalid_op()),
    }
    .map_err(authorize_refusal)?;
    Ok(Json(AuthSettingsAuthorizeResponse {}))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/settings/second-step/delete",
    description = "Removes the caller's recovery codes and authenticator app. The `ory_kratos_session` cookie must belong to the identity of the access token. After a 503 the same request removes what is left.",
    responses(
        (status = 204, description = "Neither is set up any more"),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "`reauth_required`, `identity_session_missing` or `subject_mismatch`"),
        (status = 409, description = "`frozen`, `admin_second_step_required` or `state_changed`"),
        (status = 503, description = "Nothing can be judged or an upstream failed"),
    ),
    security(("bearer_auth" = [])),
    tag = "Auth",
)]
pub(crate) async fn post_second_step_delete(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<AuthSettingsApi>,
    headers: HeaderMap,
) -> Result<StatusCode, Problem> {
    api.remove_second_step(claims, &cookie_header(&headers))
        .await
        .map_err(authorize_refusal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/security",
    description = "The credentials of the caller. The `ory_kratos_session` cookie must belong to the identity of the access token; no recent verification is needed.",
    responses(
        (status = 200, body = SecurityResponse),
        (status = 401, description = "Missing or invalid access token"),
        (status = 403, description = "`identity_session_missing` or `subject_mismatch`"),
        (status = 503, description = "Nothing can be judged or an upstream failed"),
    ),
    security(("bearer_auth" = [])),
    tag = "Auth",
)]
pub(crate) async fn get_security(
    Extension(claims): Extension<AuthClaims>,
    State(api): State<AuthSettingsApi>,
    headers: HeaderMap,
) -> Result<Json<SecurityResponse>, Problem> {
    let security = api
        .security(claims, &cookie_header(&headers))
        .await
        .map_err(|error| match error {
            SecurityError::Assurance(error) => refusal(error),
            SecurityError::Credentials(_) => refusal(AssuranceError::Unavailable),
        })?;
    let passkeys = security
        .passkeys
        .into_iter()
        .map(|passkey| {
            Ok(PasskeyResponse {
                credential_id: passkey.credential_id.as_str().to_string(),
                name: passkey.name,
                added_at: passkey
                    .added_at
                    .map(|at| at.format(&Rfc3339))
                    .transpose()
                    .map_err(|_| refusal(AssuranceError::Unavailable))?,
            })
        })
        .collect::<Result<_, Problem>>()?;
    Ok(Json(SecurityResponse {
        is_admin: security.is_admin,
        passkeys,
        has_totp: security.has_totp,
        totp_registered_at: security
            .totp_registered_at
            .map(|at| at.format(&Rfc3339))
            .transpose()
            .map_err(|_| refusal(AssuranceError::Unavailable))?,
        recovery_codes_left: security.recovery_codes_left,
    }))
}

pub trait AuthSettingsRouter {
    fn route_auth_settings(self) -> Self;
}

impl AuthSettingsRouter for Router<AppModule> {
    fn route_auth_settings(self) -> Self {
        self.route("/auth/settings/authorize", post(post_settings_authorize))
            .route(
                "/auth/settings/second-step/delete",
                post(post_second_step_delete),
            )
            .route("/auth/security", get(get_security))
    }
}

#[cfg(test)]
#[path = "auth_settings_tests.rs"]
mod tests;
