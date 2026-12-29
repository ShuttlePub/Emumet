//! `POST /auth-mail/registration-notices` (BFF → E5)。登録の permit の後に呼び、宛先が登録済みなら
//! コードの代わりの案内を積む。認証と接続元は permit と同じ。503 は積んだかどうかを保証しない。

use super::{authorize, deadline_from, RegistrationMailService, RegistrationMailState};
use application::service::auth_mail::registration::NoticeOutcome;
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use kernel::prelude::entity::NormalizedEmail;
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use tokio::time::Instant;

const MAX_BODY: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    permit_id: String,
    recipient: String,
}

pub(super) async fn handle<S: RegistrationMailService>(
    State(state): State<RegistrationMailState<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let deadline = deadline_from(Instant::now());
    match tokio::time::timeout_at(deadline, run(&state, peer, request, deadline)).await {
        Ok(response) => response,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn run<S: RegistrationMailService>(
    state: &RegistrationMailState<S>,
    peer: SocketAddr,
    request: Request,
    deadline: Instant,
) -> Response {
    if let Err(code) = authorize(&state.endpoint, peer, &request) {
        return code.into_response();
    }
    let Ok(bytes) = to_bytes(request.into_body(), MAX_BODY).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(body) = serde_json::from_slice::<Body>(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(recipient) = NormalizedEmail::parse(&body.recipient) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match state
        .service
        .notify(body.permit_id, recipient, remaining)
        .await
    {
        Ok(NoticeOutcome::Notified) => Json(json!({ "notified": true })).into_response(),
        Ok(NoticeOutcome::NotRegistered) => Json(json!({ "notified": false })).into_response(),
        Ok(NoticeOutcome::PermitRejected) => StatusCode::CONFLICT.into_response(),
        Err(()) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
