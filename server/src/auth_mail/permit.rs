//! `POST /auth-mail/permits` (BFF → E4)。送信の前に取る許可。応答には登録の有無を出さない。
//! 503 は permit ができたかどうかを保証しない (できていれば上限の数に入る)。BFF は不許可として扱う。

use super::{authorize, deadline_from, AuthMailService, AuthMailState};
use application::service::auth_mail::PermitOutcome;
use axum::{
    body::to_bytes,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use kernel::prelude::entity::{AuthMailPurpose, NormalizedEmail};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use tokio::time::Instant;

const MAX_BODY: usize = 8 * 1024;

/// `email_change` は含めない (E6b が `enqueue_auth_code` で許可と保存を同じ transaction で行う)。
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    Login,
    Reauth,
    Registration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    purpose: Purpose,
    recipient: String,
}

pub(super) async fn handle<S: AuthMailService>(
    State(state): State<AuthMailState<S>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    let received = Instant::now();
    let deadline = deadline_from(received);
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
    if let Err(code) = authorize(&state.permit, peer, &request) {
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
    let purpose = match body.purpose {
        Purpose::Login => AuthMailPurpose::Login,
        Purpose::Reauth => AuthMailPurpose::Reauth,
        Purpose::Registration => AuthMailPurpose::Registration,
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    match state
        .service
        .issue_permit(purpose, recipient, remaining)
        .await
    {
        Ok(PermitOutcome::Allowed { permit_id }) => {
            Json(json!({ "allowed": true, "permit_id": permit_id })).into_response()
        }
        Ok(PermitOutcome::Denied) => Json(json!({ "allowed": false })).into_response(),
        Ok(PermitOutcome::Limited(limit)) => Json(json!({
            "allowed": false,
            "limit": limit.limit.as_str(),
            "retry_at": limit.retry_at_rfc3339(),
            "retry_after_secs": limit.retry_after_secs,
        }))
        .into_response(),
        Err(()) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
