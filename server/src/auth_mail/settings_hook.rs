//! `POST /auth-settings/hook` (Kratos → E6a). Kratos calls it before it persists a passkey change of
//! a settings flow; anything but 204 stops the change. The contract is `docs/auth-settings.md`.
//!
//! Neither the session cookie nor the bearer secret is logged or answered.

use super::{authorize, deadline_from, EndpointConfig};
use application::service::auth_settings::PasskeyChangeVerdict;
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

pub(crate) trait SettingsHookService: Clone + Send + Sync + 'static {
    fn judge(
        &self,
        identity_id: String,
        session_cookie: String,
    ) -> impl Future<Output = PasskeyChangeVerdict> + Send;
}

#[derive(Clone)]
struct SettingsHookState<S> {
    endpoint: Arc<EndpointConfig>,
    service: S,
}

/// The allow list of `settings-hook-passkey.jsonnet`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(rename = "method")]
    _method: HookMethod,
    identity_id: String,
    /// `null` when the request carried no identity session cookie.
    session_cookie: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum HookMethod {
    Passkey,
}

/// The fallback belongs to the router this one is merged into.
pub(crate) fn settings_hook_router<S: SettingsHookService>(
    endpoint: EndpointConfig,
    service: S,
) -> Router {
    Router::new()
        .route("/auth-settings/hook", post(handle::<S>))
        .with_state(SettingsHookState {
            endpoint: Arc::new(endpoint),
            service,
        })
}

/// The shape Kratos turns into messages of the settings flow.
fn denied(verdict: PasskeyChangeVerdict) -> Response {
    let (id, text) = match verdict {
        PasskeyChangeVerdict::Reauth => (
            REAUTH_MESSAGE_ID,
            "Verify your identity again to change your passkeys.",
        ),
        PasskeyChangeVerdict::Allow | PasskeyChangeVerdict::Other => (
            OTHER_MESSAGE_ID,
            "Your passkeys could not be changed. Please try again later.",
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
        Err(_) => denied(PasskeyChangeVerdict::Other),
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
    let Ok(bytes) = to_bytes(request.into_body(), MAX_BODY).await else {
        return denied(PasskeyChangeVerdict::Other);
    };
    let Ok(Body {
        identity_id,
        session_cookie: Some(session_cookie),
        ..
    }) = serde_json::from_slice::<Body>(&bytes)
    else {
        return denied(PasskeyChangeVerdict::Other);
    };
    match state.service.judge(identity_id, session_cookie).await {
        PasskeyChangeVerdict::Allow => StatusCode::NO_CONTENT.into_response(),
        verdict => denied(verdict),
    }
}
