//! The declaration of a lost master key password version and what it ends (E1-0 2.4, 5.3; E1-P
//! DC1 to DC3, NT5; E1-R EP4).
//!
//! [`preview_declaration`] shows what a declaration of `L` (the lost versions) would do and the
//! digest it must still match. [`declare_lost`] makes it so in one control transaction: the locks
//! of E1-0 1.5 down to the state row (5) are taken first (the operations in id order, the owners of
//! the locked units and of the unactivated keys, those keys, the keys that are marked), the whole
//! digest and the observations are checked again under (5), and only then is anything written.
//! After (5) neither an owner row nor a key row is taken that was not taken before it.

use super::observer::{observe_once, ALIVE_SECS};
use super::rotation::declare::{decl_apply, decl_jobs, decl_targets, end_units, DeclPending};
use super::rotation::{Conn, KeyRotating};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    KeyOpsRepository, MasterKeyRepository, MasterKeyVersionState,
};
use kernel::prelude::entity::{
    Initiator, KeyOwner, KeyRecord, KeyRef, MasterKeyVersionId, NewOperation, Operation,
    OperationKind, OperationMode, OperationPhase, UndecryptableReason,
};
use kernel::KernelError;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy)]
pub struct DeclareConfig {
    /// How long a declaration waits for every live process to record an observation made after the
    /// declaration was received (OB9; E1-P DC3 (1)).
    pub observation_wait: Duration,
}

impl Default for DeclareConfig {
    fn default() -> Self {
        Self {
            observation_wait: Duration::from_secs(30),
        }
    }
}

/// N, the version new ciphertext is written under after the declaration (E1-P DC2).
#[derive(Debug, Clone)]
enum NewVersion {
    Registered(MasterKeyVersionId),
    New { salt: Vec<u8>, fingerprint: Vec<u8> },
}

fn pool_error(error: super::pool::PoolError) -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Internal)
        .attach_printable(format!("key operation task failed: {error}"))
}

/// The version of the password in this process's `current` slot: the registered one, or a new one
/// with `salt` (or a fresh salt).
async fn resolve_new_version<D: KeyRotating>(
    deps: &D,
    salt: Option<Vec<u8>>,
) -> error_stack::Result<Result<NewVersion, String>, KernelError> {
    let runtime = deps.key_runtime();
    let Ok(password) = runtime.ring().current_password() else {
        return Ok(Err("current_absent".to_string()));
    };
    let versions = {
        let mut conn = deps.database_connection().connection().await?;
        deps.master_key_repository().versions(&mut conn).await?
    };
    let ring = runtime.ring().clone();
    runtime
        .pools()
        .run_decrypt(move || {
            for version in &versions {
                let fingerprint = ring.fingerprint(&password, &version.salt)?;
                if ring.constant_time_eq(&fingerprint, &version.fingerprint) {
                    return Ok::<_, error_stack::Report<KernelError>>(
                        if version.state == MasterKeyVersionState::Lost {
                            Err("new_version_is_lost".to_string())
                        } else {
                            Ok(NewVersion::Registered(version.id))
                        },
                    );
                }
            }
            let salt = salt.unwrap_or_else(|| {
                let mut fresh = [0u8; 16];
                rand::rngs::OsRng.fill_bytes(&mut fresh);
                fresh.to_vec()
            });
            let fingerprint = ring.fingerprint(&password, &salt)?;
            Ok(Ok(NewVersion::New { salt, fingerprint }))
        })
        .await
        .map_err(pool_error)?
}

struct Facts {
    gen: i64,
    write_version: Option<i64>,
    versions: Vec<(i64, bool)>,
    operations: Vec<(i64, &'static str, i64)>,
    marked: Vec<KeyRecord>,
}

fn digest_of(lost: &[MasterKeyVersionId], new: &NewVersion, facts: &Facts) -> String {
    let mut hash = Sha256::new();
    let mut lost: Vec<i64> = lost.iter().map(|version| version.get()).collect();
    lost.sort_unstable();
    hash.update(format!(
        "declare|{lost:?}|{}|{:?}|{:?}|{:?}",
        facts.gen, facts.write_version, facts.versions, facts.operations
    ));
    match new {
        NewVersion::Registered(id) => hash.update(format!("|n:{}", id.get())),
        NewVersion::New { salt, fingerprint } => {
            hash.update(format!("|n:new:{salt:?}:{:x}", Sha256::digest(fingerprint)))
        }
    }
    for key in &facts.marked {
        hash.update(format!(
            "|m:{}:{}:{}",
            key.owner.target(),
            key.key.text(),
            key.revision
        ));
    }
    format!("{:x}", hash.finalize())
}

async fn read_facts<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    lost: &[MasterKeyVersionId],
    operations: &[Operation],
) -> error_stack::Result<Facts, KernelError> {
    let master = deps.master_key_repository();
    let state = master.state(conn).await?;
    let versions = master
        .versions(conn)
        .await?
        .into_iter()
        .map(|version| {
            (
                version.id.get(),
                version.state == MasterKeyVersionState::Live,
            )
        })
        .collect();
    let marked = deps
        .key_ops_repository()
        .active_keys_of_versions(conn, lost)
        .await?;
    Ok(Facts {
        gen: state.gen,
        write_version: state.write_version.map(MasterKeyVersionId::get),
        versions,
        operations: operations
            .iter()
            .map(|operation| (operation.id, operation.kind.as_str(), operation.lease_epoch))
            .collect(),
        marked,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeclarationPreview {
    pub digest: String,
    pub lost: Vec<i64>,
    /// The registered id of N, or `None` when the declaration registers it.
    pub new_version: Option<i64>,
    /// The salt of a new N; the declaration must be sent with it.
    pub new_salt: Option<Vec<u8>>,
    pub marked_keys: i64,
    pub ending_operations: Vec<i64>,
    /// The re-encryption that carries on as the recovery operation, or `None` for a new one.
    pub takes_over: Option<i64>,
    pub last_observation: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct DeclareRequest {
    pub lost: Vec<MasterKeyVersionId>,
    pub new_salt: Option<Vec<u8>>,
    pub expected_digest: String,
    pub initiator: Initiator,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclareOutcome {
    Declared { recovery_operation_id: i64 },
    StateChanged,
    PreconditionFailed(String),
}

fn check_lost(lost: &[MasterKeyVersionId], facts: &Facts, new: &NewVersion) -> Result<(), String> {
    if lost.is_empty() {
        return Err("nothing_declared".to_string());
    }
    for version in lost {
        match facts.versions.iter().find(|(id, _)| *id == version.get()) {
            Some((_, true)) => {}
            _ => return Err("unknown_version".to_string()),
        }
    }
    if let NewVersion::Registered(id) = new {
        if lost.contains(id) {
            return Err("new_version_is_lost".to_string());
        }
    }
    Ok(())
}

pub async fn preview_declaration<D: KeyRotating>(
    deps: &D,
    lost: &[MasterKeyVersionId],
) -> error_stack::Result<Result<DeclarationPreview, String>, KernelError> {
    let new = match resolve_new_version(deps, None).await? {
        Ok(new) => new,
        Err(message) => return Ok(Err(message)),
    };
    let mut conn = deps.database_connection().connection().await?;
    let operations = deps
        .key_ops_repository()
        .unfinished_operations(&mut conn)
        .await?;
    let facts = read_facts(deps, &mut conn, lost, &operations).await?;
    if let Err(message) = check_lost(lost, &facts, &new) {
        return Ok(Err(message));
    }
    let last_observation = deps
        .master_key_repository()
        .live_observations(&mut conn, ALIVE_SECS)
        .await?
        .into_iter()
        .filter_map(|observation| observation.result.map(|result| result.t0))
        .max();
    let takes_over = operations
        .iter()
        .find(|operation| operation.kind == OperationKind::Reencrypt)
        .map(|operation| operation.id);
    Ok(Ok(DeclarationPreview {
        digest: digest_of(lost, &new, &facts),
        lost: lost.iter().map(|version| version.get()).collect(),
        new_version: match &new {
            NewVersion::Registered(id) => Some(id.get()),
            NewVersion::New { .. } => None,
        },
        new_salt: match &new {
            NewVersion::Registered(_) => None,
            NewVersion::New { salt, .. } => Some(salt.clone()),
        },
        marked_keys: facts.marked.len() as i64,
        ending_operations: operations
            .iter()
            .filter(|operation| operation.kind != OperationKind::Reencrypt)
            .map(|operation| operation.id)
            .collect(),
        takes_over,
        last_observation,
    }))
}

/// E1-P DC3. See the module documentation.
pub async fn declare_lost<D: KeyRotating>(
    deps: &D,
    request: &DeclareRequest,
    config: &DeclareConfig,
) -> error_stack::Result<DeclareOutcome, KernelError> {
    let master = deps.master_key_repository();
    // (1) The time of the request, and an observation of this process after it. The other live
    // processes are waited for (they observe every 15 seconds and at once when the generation
    // changes), without holding a transaction or a lock.
    let received = {
        let mut conn = deps.database_connection().connection().await?;
        master.database_time(&mut conn).await?
    };
    observe_once(deps).await?;
    let deadline = std::time::Instant::now() + config.observation_wait;
    loop {
        let all_fresh = {
            let mut conn = deps.database_connection().connection().await?;
            master
                .live_observations(&mut conn, ALIVE_SECS)
                .await?
                .iter()
                .all(|observation| {
                    observation
                        .result
                        .as_ref()
                        .is_some_and(|result| result.t0 >= received)
                })
        };
        if all_fresh || std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // (2) N, outside any transaction.
    let new = match resolve_new_version(deps, request.new_salt.clone()).await? {
        Ok(new) => new,
        Err(message) => return Ok(DeclareOutcome::PreconditionFailed(message)),
    };
    // (3), (4) the control transaction.
    let (worker, request, new) = (deps.clone(), request.clone(), new);
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, request, new) = (worker.clone(), request.clone(), new.clone());
            Box::pin(
                async move { declare_in_transaction(&deps, conn, &request, &new, received).await },
            )
        })
        .await
}

async fn declare_in_transaction<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    request: &DeclareRequest,
    new: &NewVersion,
    received: OffsetDateTime,
) -> error_stack::Result<DeclareOutcome, KernelError> {
    let repository = deps.key_ops_repository();
    let master = deps.master_key_repository();
    // (1) then (2) in id order.
    repository.lock_control(conn).await?;
    let operations = repository.lock_unfinished_operations(conn).await?;
    // (3) the owners, in ascending order, and (4) the key rows, before (5).
    let targets = decl_targets(deps, conn, &operations).await?;
    let to_mark = repository
        .active_keys_of_versions(conn, &request.lost)
        .await?;
    let mut owners: Vec<KeyOwner> = targets.owners.clone();
    owners.extend(to_mark.iter().map(|key| key.owner.clone()));
    owners.sort_by_key(|owner| (matches!(owner, KeyOwner::Instance), owner.id()));
    owners.dedup();
    repository.lock_owner_states(conn, &owners).await?;
    let mut keys: Vec<KeyRef> = targets.keys.clone();
    keys.extend(to_mark.iter().map(|key| key.key.clone()));
    repository.lock_keys(conn, &keys).await?;
    // (5)
    master.lock_state(conn).await?;
    let facts = read_facts(deps, conn, &request.lost, &operations).await?;
    if let Err(message) = check_lost(&request.lost, &facts, new) {
        return Ok(DeclareOutcome::PreconditionFailed(message));
    }
    // The checks of DC3 (4), top to bottom.
    let db_now = master.database_time(conn).await?;
    let alive = master.live_observations(conn, ALIVE_SECS).await?;
    if alive.iter().any(|observation| {
        !observation
            .result
            .as_ref()
            .is_some_and(|result| result.t0 >= received)
    }) {
        return Ok(DeclareOutcome::PreconditionFailed(
            "observation_pending".to_string(),
        ));
    }
    if alive.iter().any(|observation| {
        observation.result.as_ref().is_some_and(|result| {
            result
                .versions
                .iter()
                .any(|version| request.lost.contains(version))
        })
    }) {
        return Ok(DeclareOutcome::PreconditionFailed(
            "lost_version_visible".to_string(),
        ));
    }
    if operations.iter().any(|operation| {
        operation.lease_token.is_some()
            && operation.lease_expires_at.is_some_and(|at| at > db_now)
            && operation.held_versions.as_array().is_some_and(|held| {
                held.iter().any(|entry| {
                    entry["lease_epoch"].as_i64() == Some(operation.lease_epoch)
                        && entry["version"].as_i64().is_some_and(|version| {
                            request.lost.iter().any(|lost| lost.get() == version)
                        })
                })
            })
    }) {
        return Ok(DeclareOutcome::PreconditionFailed(
            "held_by_lease".to_string(),
        ));
    }
    if digest_of(&request.lost, new, &facts) != request.expected_digest {
        return Ok(DeclareOutcome::StateChanged);
    }

    // Nothing was refused: from here on it is written. E is read once (TM4).
    let now = repository.now(conn).await?;
    let new_id = match new {
        NewVersion::Registered(id) => *id,
        NewVersion::New { salt, fingerprint } => {
            master.register_version(conn, salt, fingerprint).await?
        }
    };
    master.mark_versions_lost(conn, &request.lost).await?;
    let gen_after = master.set_write_version(conn, new_id).await?;

    let mut pending = DeclPending::default();
    let reencrypt = operations
        .iter()
        .find(|operation| operation.kind == OperationKind::Reencrypt);
    let mut recovery_id = reencrypt.map(|operation| operation.id);
    for operation in operations
        .iter()
        .filter(|operation| operation.kind != OperationKind::Reencrypt)
    {
        decl_apply(deps, conn, operation, recovery_id, now, &mut pending).await?;
    }
    match reencrypt {
        Some(operation) => {
            end_units(deps, conn, operation, now, &mut pending).await?;
            for open in repository
                .requests(conn, operation.id)
                .await?
                .into_iter()
                .filter(|request| request.state == "open")
            {
                repository
                    .resolve_request(conn, open.unit_id, "ended_by_recovery", None, now)
                    .await?;
            }
            repository
                .release_operation_targets(conn, operation.id, now)
                .await?;
            repository
                .convert_to_recovery(conn, operation.id, new_id, now)
                .await?;
        }
        None => {
            let operation = repository
                .insert_operation(
                    conn,
                    &NewOperation {
                        kind: OperationKind::Reencrypt,
                        mode: OperationMode::Normal,
                        initiator: request.initiator,
                        reason: request.reason.clone(),
                        stage: "converting".to_string(),
                        phase: Some(OperationPhase::Recovery),
                        write_version: Some(new_id),
                    },
                    now,
                )
                .await?;
            repository
                .link_ended_operations(conn, &pending.ended, operation.id)
                .await?;
            recovery_id = Some(operation.id);
        }
    }
    let recovery_id = recovery_id.unwrap_or_default();

    // E1-P 0-2.4: the marks and NT5, after the units were ended (a mark made now is not an
    // earlier mark of `B_u`).
    for key in &facts.marked {
        repository
            .mark_key(
                conn,
                &key.key,
                key.revision,
                UndecryptableReason::VersionLost,
                now,
            )
            .await?;
    }
    master
        .open_notification(
            conn,
            "key_lost_declared",
            &format!("{recovery_id}:{gen_after}"),
            &format!("marked={}", facts.marked.len()),
        )
        .await?;
    repository
        .record_event(
            conn,
            "loss_declared",
            request.initiator.as_str(),
            Some(recovery_id),
            &request.reason,
            &serde_json::json!({
                "lost": request.lost.iter().map(|version| version.get()).collect::<Vec<_>>(),
                "new_version": new_id.get(),
                "marked_keys": facts.marked.len(),
                "ended_operations": pending.ended,
            }),
        )
        .await?;
    // (7) the delivery rows: the cut-off and the counts, then the NO2 rows.
    decl_jobs(deps, conn, &pending, request.initiator.as_str(), now).await?;
    Ok(DeclareOutcome::Declared {
        recovery_operation_id: recovery_id,
    })
}
