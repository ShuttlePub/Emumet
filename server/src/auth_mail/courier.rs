//! `POST /courier/messages` (Kratos の courier → E4)。204 は保存済み・重複・抑止・captured のどれか
//! (区別しない)。503 は保存の成否を保証しない (Kratos が再送し、重複は permit で吸収される)。

use super::{authorize, deadline_from, AuthMailService, AuthMailState};
use application::service::auth_mail::CourierMessage;
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kernel::prelude::entity::{is_six_digit_code, NormalizedEmail};
use serde::Deserialize;
use std::net::SocketAddr;
use tokio::time::Instant;

const MAX_BODY: usize = 8 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    template_type: String,
    recipient: String,
    code: String,
    #[serde(default)]
    request_url: Option<String>,
    #[serde(default)]
    permit_id: Option<String>,
}

pub(super) async fn handle<S: AuthMailService>(
    State(state): State<AuthMailState<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let received = Instant::now();
    let deadline = deadline_from(received);
    // 認証・body の読み込み・検証・pool の取得・lock 待ち・commit まで、すべて外側の期限に含める。
    match tokio::time::timeout_at(deadline, run(&state, peer, request, deadline)).await {
        Ok(response) => response,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn run<S: AuthMailService>(
    state: &AuthMailState<S>,
    peer: SocketAddr,
    request: Request,
    deadline: Instant,
) -> Response {
    if let Err(code) = authorize(&state.courier, peer, &request) {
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
    if !is_six_digit_code(&body.code) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let message = CourierMessage {
        template_type: body.template_type,
        recipient,
        code: body.code,
        request_url: body.request_url,
        permit_id: body.permit_id,
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match state.service.receive(message, remaining).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(()) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
