//! `POST /auth-settings/hook` and `POST /auth-settings/hook/persisted` (Kratos → E6a). Kratos calls
//! the first before it persists a credential change of a settings flow (anything but 204 stops the
//! change) and the second after it has persisted a passkey or an authenticator app. The contract is
//! `docs/auth-settings.md`.
//!
//! Neither the session cookie nor the bearer secret is logged or answered.

use super::{authorize, deadline_from, EndpointConfig};
use application::service::auth_settings::{SettingsChangeVerdict, SettingsMethod};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::time::Instant;

const MAX_BODY: usize = 16 * 1024;

pub(crate) const REAUTH_MESSAGE_ID: u32 = 4_000_101;
pub(crate) const OTHER_MESSAGE_ID: u32 = 4_000_199;

/// What both routes are told about a submission.
pub(crate) struct HookedSubmission {
    pub method: SettingsMethod,
    pub identity_id: String,
    pub session_cookie: String,
    pub flow_id: String,
}

pub(crate) trait SettingsHookService: Clone + Send + Sync + 'static {
    fn judge(
        &self,
        submission: HookedSubmission,
    ) -> impl Future<Output = SettingsChangeVerdict> + Send;

    fn persisted(&self, submission: HookedSubmission) -> impl Future<Output = ()> + Send;
}

#[derive(Clone)]
struct SettingsHookState<S> {
    endpoint: Arc<EndpointConfig>,
    service: S,
}

/// The allow list of the `settings-hook-*.jsonnet` bodies.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    method: HookMethod,
    identity_id: String,
    /// `null` when the request carried no identity session cookie.
    session_cookie: Option<String>,
    flow_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum HookMethod {
    Passkey,
    Totp,
    LookupSecret,
}

impl From<HookMethod> for SettingsMethod {
    fn from(method: HookMethod) -> Self {
        match method {
            HookMethod::Passkey => Self::Passkey,
            HookMethod::Totp => Self::Totp,
            HookMethod::LookupSecret => Self::LookupSecret,
        }
    }
}

/// `None` for a body that is too large or not the allow list, or without a session cookie.
async fn submission(request: Request) -> Option<HookedSubmission> {
    let bytes = to_bytes(request.into_body(), MAX_BODY).await.ok()?;
    let body = serde_json::from_slice::<Body>(&bytes).ok()?;
    Some(HookedSubmission {
        method: body.method.into(),
        identity_id: body.identity_id,
        session_cookie: body.session_cookie?,
        flow_id: body.flow_id,
    })
}

/// The fallback belongs to the router this one is merged into.
pub(crate) fn settings_hook_router<S: SettingsHookService>(
    endpoint: EndpointConfig,
    service: S,
) -> Router {
    Router::new()
        .route("/auth-settings/hook", post(handle::<S>))
        .route("/auth-settings/hook/persisted", post(handle_persisted::<S>))
        .with_state(SettingsHookState {
            endpoint: Arc::new(endpoint),
            service,
        })
}

/// The shape Kratos turns into messages of the settings flow.
fn denied(verdict: SettingsChangeVerdict) -> Response {
    let (id, text) = match verdict {
        SettingsChangeVerdict::Reauth => (
            REAUTH_MESSAGE_ID,
            "Verify your identity again to change your sign-in methods.",
        ),
        SettingsChangeVerdict::Allow | SettingsChangeVerdict::Other => (
            OTHER_MESSAGE_ID,
            "Your sign-in methods could not be changed. Please try again later.",
        ),
    };
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "messages": [{ "instance_ptr": "#/", "messages": [{
                "id": id, "text": text, "type": "error"
            }] }]
        })),
    )
        .into_response()
}

async fn handle<S: SettingsHookService>(
    State(state): State<SettingsHookState<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let deadline = deadline_from(Instant::now());
    match tokio::time::timeout_at(deadline, run(&state, peer, request)).await {
        Ok(response) => response,
        Err(_) => denied(SettingsChangeVerdict::Other),
    }
}

async fn run<S: SettingsHookService>(
    state: &SettingsHookState<S>,
    peer: SocketAddr,
    request: Request,
) -> Response {
    if let Err(code) = authorize(&state.endpoint, peer, &request) {
        return code.into_response();
    }
    let Some(submission) = submission(request).await else {
        return denied(SettingsChangeVerdict::Other);
    };
    match state.service.judge(submission).await {
        SettingsChangeVerdict::Allow => StatusCode::NO_CONTENT.into_response(),
        verdict => denied(verdict),
    }
}

/// Kratos has already persisted the change and fails the submission on anything but success, so an
/// authenticated call is always answered with 204.
async fn handle_persisted<S: SettingsHookService>(
    State(state): State<SettingsHookState<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let deadline = deadline_from(Instant::now());
    if let Err(code) = authorize(&state.endpoint, peer, &request) {
        return code.into_response();
    }
    let record = async {
        match submission(request).await {
            Some(submission) => state.service.persisted(submission).await,
            None => tracing::warn!("A persisted settings change cannot be read"),
        }
    };
    if tokio::time::timeout_at(deadline, record).await.is_err() {
        tracing::warn!("Recording a persisted settings change timed out");
    }
    StatusCode::NO_CONTENT.into_response()
}
