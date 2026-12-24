use crate::error::ErrorStatus;
use application::service::activitypub::inject_test_remote_actor;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use driver::http_signing::inject_test_actor_key;
use driver::profile_delivery::inject_test_resolved_actor;
use serde::Deserialize;

use crate::handler::AppModule;
use application::key_ops::reencrypt::{
    preview_reencrypt, start_reencrypt, ReencryptRefusal, ReencryptStart, StartReencrypt, Zeroizing,
};
use application::key_ops::rotation::bulk::{
    preview_bulk, start_bulk, BulkPreview, BulkRequest, BulkStartRequest,
};
use application::key_ops::rotation::{
    preview_rotation, rotation_result, rotation_status, start_rotation, RotationConfig,
    RotationRequest, RotationTarget, StartOutcome, StartRequest,
};
use application::key_ops::signing::{
    select_signing_key, unavailable, SigningOwner, SigningUnavailable, SCHEME,
};
use axum::extract::{Path, State};
use kernel::interfaces::crypto::{DependOnPreparedSignerFactory, PreparedSignerFactory};
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::prelude::entity::{Initiator, OperationMode, ProfileId};
use std::sync::Arc;

async fn get_pool() -> Result<sqlx::PgPool, ErrorStatus> {
    let url = std::env::var("DATABASE_URL").map_err(|_| {
        ErrorStatus::from((
            StatusCode::INTERNAL_SERVER_ERROR,
            "DATABASE_URL is not set".to_string(),
        ))
    })?;
    sqlx::PgPool::connect(&url).await.map_err(|e| {
        ErrorStatus::from((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to connect to database: {e}"),
        ))
    })
}

fn verify_token(headers: &HeaderMap) -> Result<(), ErrorStatus> {
    let token = headers
        .get("x-emumet-test-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ErrorStatus::from((
                StatusCode::UNAUTHORIZED,
                "Missing X-Emumet-Test-Token header".to_string(),
            ))
        })?;
    let expected = std::env::var("EMUMET_TEST_MODE_TOKEN").map_err(|_| {
        ErrorStatus::from((
            StatusCode::INTERNAL_SERVER_ERROR,
            "EMUMET_TEST_MODE_TOKEN is not set".to_string(),
        ))
    })?;
    if token != expected {
        return Err(ErrorStatus::from((
            StatusCode::UNAUTHORIZED,
            "Invalid token".to_string(),
        )));
    }
    Ok(())
}

pub trait TestModeRouter {
    fn route_test_mode(self) -> Self;
}

impl TestModeRouter for Router<crate::handler::AppModule> {
    fn route_test_mode(self) -> Self {
        self.route("/__test__/health", get(health))
            .route("/__test__/reset", post(reset))
            .route("/__test__/cache-actor-key", post(cache_actor_key))
            .route("/__test__/cache-remote-actor", post(cache_remote_actor))
            .route("/__test__/keys/preview", post(keys_preview))
            .route("/__test__/keys/start", post(keys_start))
            .route("/__test__/keys/status", get(keys_status))
            .route("/__test__/keys/result/{operation_id}", get(keys_result))
            .route("/__test__/keys/sign", post(keys_sign))
            .route("/__test__/keys/bulk/preview", post(keys_bulk_preview))
            .route("/__test__/keys/bulk/start", post(keys_bulk_start))
            .route(
                "/__test__/keys/reencrypt/preview",
                post(keys_reencrypt_preview),
            )
            .route("/__test__/keys/reencrypt/start", post(keys_reencrypt_start))
    }
}

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn reset(headers: HeaderMap) -> Result<StatusCode, ErrorStatus> {
    verify_token(&headers)?;
    let pool = get_pool().await?;

    sqlx::query(
        "TRUNCATE accounts, account_events, auth_accounts, auth_emumet_accounts, \
         profiles, profile_events, metadatas, metadata_events, projection_checkpoints, \
         auth_hosts, follows, remote_accounts, images, signing_keys, outbox_activities, \
         profile_signing_keys, profile_follows, profile_blocks, profile_mutes, \
         profile_inbound_activities, profile_delivery_jobs, profile_delivery_attempts \
         CASCADE",
    )
    .execute(&pool)
    .await
    .map_err(|e| {
        ErrorStatus::from((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to truncate tables: {e}"),
        ))
    })?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CacheActorKeyRequest {
    key_id: String,
    public_key_pem: String,
    /// Optional ActivityPub actor ID that owns this key. When omitted or empty,
    /// the owner is derived from the key_id URL by stripping the fragment.
    owner: Option<String>,
}

/// Inject an actor public key into the global test cache so that the HTTP
/// Signature verifier returns it without making a remote fetch.
///
/// This is needed for E2E tests against instances (e.g. Iceshrimp) whose
/// ActivityPub actor endpoints require authentication.
#[cfg(feature = "test-mode")]
async fn cache_actor_key(
    headers: HeaderMap,
    Json(body): Json<CacheActorKeyRequest>,
) -> Result<StatusCode, ErrorStatus> {
    verify_token(&headers)?;
    inject_test_actor_key(
        &body.key_id,
        body.public_key_pem,
        body.owner.as_deref().unwrap_or(""),
    );
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct CacheRemoteActorRequest {
    actor_url: String,
    inbox_url: String,
}

/// Inject a remote actor's inbox into the test global caches so that actor resolution (inbound
/// follower lookup and outbound Follow target lookup) returns it without making a remote fetch.
///
/// This is needed for E2E tests against instances whose ActivityPub actor
/// endpoints require authentication (e.g. Iceshrimp).
#[cfg(feature = "test-mode")]
async fn cache_remote_actor(
    headers: HeaderMap,
    Json(body): Json<CacheRemoteActorRequest>,
) -> Result<StatusCode, ErrorStatus> {
    verify_token(&headers)?;
    inject_test_remote_actor(&body.actor_url, &body.inbox_url);
    inject_test_resolved_actor(&body.actor_url, &body.inbox_url);
    Ok(StatusCode::NO_CONTENT)
}

fn bad_request(message: &str) -> ErrorStatus {
    ErrorStatus::from((StatusCode::BAD_REQUEST, message.to_string()))
}

fn internal(report: impl std::fmt::Debug) -> ErrorStatus {
    ErrorStatus::from((StatusCode::INTERNAL_SERVER_ERROR, format!("{report:?}")))
}

/// `instance` or `profile:<profile id>`.
fn parse_owner(text: &str) -> Result<SigningOwner, ErrorStatus> {
    if text == "instance" {
        return Ok(SigningOwner::Instance);
    }
    text.strip_prefix("profile:")
        .and_then(|id| id.parse::<i64>().ok())
        .map(|id| SigningOwner::Profile(ProfileId::new(id)))
        .ok_or_else(|| bad_request("owner must be `instance` or `profile:<id>`"))
}

fn parse_target(text: &str) -> Result<RotationTarget, ErrorStatus> {
    Ok(match parse_owner(text)? {
        SigningOwner::Instance => RotationTarget::Instance,
        SigningOwner::Profile(id) => RotationTarget::Profile(id),
    })
}

fn parse_mode(text: &str) -> Result<OperationMode, ErrorStatus> {
    match text {
        "normal" => Ok(OperationMode::Normal),
        "immediate" => Ok(OperationMode::Immediate),
        _ => Err(bad_request("mode must be `normal` or `immediate`")),
    }
}

#[derive(Deserialize)]
struct KeysPreviewRequest {
    target: String,
    mode: String,
}

fn rotation_request(
    target: &str,
    mode: &str,
    reason: &str,
) -> Result<RotationRequest, ErrorStatus> {
    Ok(RotationRequest {
        target: parse_target(target)?,
        mode: parse_mode(mode)?,
        initiator: Initiator::Test,
        reason: reason.to_string(),
    })
}

/// I-3: what the confirmation of a single rotation shows and the digest the start must carry.
async fn keys_preview(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysPreviewRequest>,
) -> Result<Json<application::key_ops::rotation::RotationPreview>, ErrorStatus> {
    verify_token(&headers)?;
    let request = rotation_request(&body.target, &body.mode, "test")?;
    preview_rotation(&app, &request, &RotationConfig::default())
        .await
        .map(Json)
        .map_err(internal)
}

#[derive(Deserialize)]
struct KeysStartRequest {
    target: String,
    mode: String,
    planned_opaque: String,
    expected_digest: String,
    #[serde(default)]
    reason: String,
}

/// I-3: starts the rotation that `preview` described (`initiator` is always `test`).
async fn keys_start(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysStartRequest>,
) -> Result<Json<serde_json::Value>, ErrorStatus> {
    verify_token(&headers)?;
    let request = StartRequest {
        rotation: rotation_request(&body.target, &body.mode, &body.reason)?,
        planned_opaque: body.planned_opaque,
        expected_digest: body.expected_digest,
    };
    let outcome = start_rotation(&app, &request).await.map_err(internal)?;
    Ok(Json(start_outcome_json(outcome)))
}

fn start_outcome_json(outcome: StartOutcome) -> serde_json::Value {
    match outcome {
        StartOutcome::Started { operation_id } => {
            serde_json::json!({ "outcome": "started", "operation_id": operation_id })
        }
        StartOutcome::Requested {
            operation_id,
            request_ids,
        } => serde_json::json!({
            "outcome": "requested",
            "operation_id": operation_id,
            "request_ids": request_ids,
        }),
        StartOutcome::StateChanged => serde_json::json!({ "outcome": "state_changed" }),
        StartOutcome::PreconditionFailed(_) => {
            serde_json::json!({ "outcome": "precondition_failed" })
        }
        StartOutcome::VersionUnavailable => serde_json::json!({ "outcome": "version_unavailable" }),
        StartOutcome::Busy(info) => serde_json::json!({
            "outcome": "busy",
            "holder": info.holder,
            "target": info.target,
            "retry_after": info.retry_after,
            "takeover_waiting": info.takeover_waiting,
        }),
    }
}

#[derive(Deserialize)]
struct KeysBulkRequest {
    mode: String,
    #[serde(default)]
    expected_digest: String,
    #[serde(default)]
    reason: String,
}

fn bulk_request(mode: &str, reason: &str) -> Result<BulkRequest, ErrorStatus> {
    Ok(BulkRequest {
        mode: parse_mode(mode)?,
        initiator: Initiator::Test,
        reason: reason.to_string(),
    })
}

/// I-6: what the confirmation of a bulk rotation shows (every Profile key and the instance key)
/// and the digest the start must carry.
async fn keys_bulk_preview(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysBulkRequest>,
) -> Result<Json<BulkPreview>, ErrorStatus> {
    verify_token(&headers)?;
    let request = bulk_request(&body.mode, "test")?;
    preview_bulk(&app, &request, &RotationConfig::default())
        .await
        .map(Json)
        .map_err(internal)
}

/// I-6: starts the bulk rotation that `preview` described (`initiator` is always `test`). Progress
/// and the result come from the `status` and `result` entrances of I-3.
async fn keys_bulk_start(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysBulkRequest>,
) -> Result<Json<serde_json::Value>, ErrorStatus> {
    verify_token(&headers)?;
    let request = BulkStartRequest {
        request: bulk_request(&body.mode, &body.reason)?,
        expected_digest: body.expected_digest,
    };
    let outcome = start_bulk(&app, &request, &RotationConfig::default())
        .await
        .map_err(internal)?;
    Ok(Json(start_outcome_json(outcome)))
}

async fn keys_status(
    State(app): State<AppModule>,
    headers: HeaderMap,
) -> Result<Json<Vec<application::key_ops::rotation::OperationSummary>>, ErrorStatus> {
    verify_token(&headers)?;
    rotation_status(&app).await.map(Json).map_err(internal)
}

async fn keys_result(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Path(operation_id): Path<i64>,
) -> Result<Json<application::key_ops::rotation::RotationResult>, ErrorStatus> {
    verify_token(&headers)?;
    match rotation_result(&app, operation_id)
        .await
        .map_err(internal)?
    {
        Some(result) => Ok(Json(result)),
        None => Err(ErrorStatus::from((
            StatusCode::NOT_FOUND,
            "no such operation".to_string(),
        ))),
    }
}

#[derive(Deserialize)]
struct KeysSignRequest {
    owner: String,
}

fn unavailable_name(reason: SigningUnavailable) -> &'static str {
    match reason {
        SigningUnavailable::NoActiveKey => "no_active_key",
        SigningUnavailable::Degraded => "degraded",
        SigningUnavailable::Locked => "locked",
        SigningUnavailable::Undecryptable => "undecryptable",
        SigningUnavailable::VersionUnavailable => "version_unavailable",
    }
}

/// I-3: chooses the signing key of the owner the way delivery does and signs a fixed payload with
/// it. Only the `keyId` and the kind of result come back; the signature never does.
async fn keys_sign(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysSignRequest>,
) -> Result<Json<serde_json::Value>, ErrorStatus> {
    verify_token(&headers)?;
    let owner = parse_owner(&body.owner)?;
    let mut conn = app
        .database_connection()
        .connection()
        .await
        .map_err(internal)?;
    let selection = match select_signing_key(&app, &mut conn, &owner, SCHEME).await {
        Ok(selection) => selection,
        Err(report) => {
            return Ok(Json(match unavailable(&report) {
                Some(reason) => serde_json::json!({ "result": unavailable_name(reason) }),
                None => serde_json::json!({ "result": "error" }),
            }))
        }
    };
    drop(conn);
    let signer = match selection.material.prepared() {
        Some(signer) => signer.clone(),
        None => {
            let signer: Arc<dyn kernel::interfaces::crypto::PreparedSigner> = Arc::from(
                app.prepared_signer_factory()
                    .prepare(selection.material.pem(), selection.algorithm)
                    .map_err(internal)?,
            );
            selection.material.attach_prepared(signer).clone()
        }
    };
    let signed = signer.sign(b"key-ops-test-payload").is_ok();
    Ok(Json(serde_json::json!({
        "result": if signed { "signed" } else { "sign_failed" },
        "key_id": selection.key_id_uri,
    })))
}

#[derive(Deserialize)]
struct KeysReencryptRequest {
    /// The new master key password, made by the test. It is checked against the `next` slot of
    /// this process and never comes back in a response.
    password: String,
    #[serde(default)]
    expected_digest: String,
    #[serde(default)]
    reason: String,
}

fn refusal_json(refusal: ReencryptRefusal) -> serde_json::Value {
    match refusal {
        ReencryptRefusal::PasswordMismatch => serde_json::json!({ "outcome": "password_mismatch" }),
        ReencryptRefusal::PreconditionFailed(reason) => {
            serde_json::json!({ "outcome": "precondition_failed", "reason": reason })
        }
    }
}

/// I-5: what the confirmation of C-21 shows and the digest the start must carry.
async fn keys_reencrypt_preview(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysReencryptRequest>,
) -> Result<Json<serde_json::Value>, ErrorStatus> {
    verify_token(&headers)?;
    let password = Zeroizing::new(body.password.into_bytes());
    match preview_reencrypt(&app, &password).await.map_err(internal)? {
        Ok(preview) => Ok(Json(serde_json::json!({
            "outcome": "preview",
            "digest": preview.digest,
            "rows": preview.rows,
            "marked_rows": preview.marked_rows,
            "versions": preview.versions,
        }))),
        Err(refusal) => Ok(Json(refusal_json(refusal))),
    }
}

/// I-5: starts the re-encryption that `preview` described (`initiator` is always `test`).
async fn keys_reencrypt_start(
    State(app): State<AppModule>,
    headers: HeaderMap,
    Json(body): Json<KeysReencryptRequest>,
) -> Result<Json<serde_json::Value>, ErrorStatus> {
    verify_token(&headers)?;
    let request = StartReencrypt {
        password: Zeroizing::new(body.password.into_bytes()),
        expected_digest: body.expected_digest,
        initiator: Initiator::Test,
        reason: body.reason,
    };
    let outcome = start_reencrypt(&app, &request).await.map_err(internal)?;
    Ok(Json(match outcome {
        ReencryptStart::Started {
            operation_id,
            version,
        } => serde_json::json!({
            "outcome": "started",
            "operation_id": operation_id,
            "version": version,
        }),
        ReencryptStart::StateChanged => serde_json::json!({ "outcome": "state_changed" }),
        ReencryptStart::PasswordMismatch => serde_json::json!({ "outcome": "password_mismatch" }),
        ReencryptStart::PreconditionFailed(reason) => {
            serde_json::json!({ "outcome": "precondition_failed", "reason": reason })
        }
        ReencryptStart::Busy(info) => serde_json::json!({
            "outcome": "busy",
            "holder": info.holder,
            "target": info.target,
            "takeover_waiting": info.takeover_waiting,
        }),
    }))
}
