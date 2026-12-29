//! `POST /auth-mail/registration-sources` (BFF → E5)。登録の最初の送信の前に、送信元の件数を数える。
//! 認証と接続元は permit と同じ。503 は数えたかどうかを保証しない。

use super::{authorize, deadline_from, RegistrationMailService, RegistrationMailState};
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use tokio::time::Instant;

const MAX_BODY: usize = 8 * 1024;
const MAX_SOURCE_HASH: usize = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    source_hash: String,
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
    let Ok(Body { source_hash }) = serde_json::from_slice::<Body>(&bytes) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if source_hash.is_empty()
        || source_hash.len() > MAX_SOURCE_HASH
        || !source_hash.bytes().all(|b| b.is_ascii_graphic())
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    match state.service.pass_source(source_hash, remaining).await {
        Ok(allowed) => Json(json!({ "allowed": allowed })).into_response(),
        Err(()) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
