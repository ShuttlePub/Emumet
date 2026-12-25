//! The re-encryption of every stored key under a new master key password (C-21), the resume of a
//! stopped one with an old password (C-25) and the requests to rebuild a marked key during it (R4)
//! (E1-P F3, RE1 to RE5, RB1; E1-0 1.3, 2.2, 5.2, 5.4).
//!
//! [`preview_reencrypt`] and [`start_reencrypt`] are the entrance (EN1: the password checks outside
//! any transaction, then one control transaction that waits for in-flight saves on the state row
//! (5), counts again, compares the digest and registers the new version). The work itself is done
//! by [`runner`] under a lease; [`control`] decides whether an operation may run or is interrupted.

pub mod control;
pub mod health;
pub mod runner;

use super::observer::ALIVE_SECS;
use super::rotation::{BusyInfo, Conn, KeyRotating, RotationConfig, StartOutcome};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    BatchUpdate, KeyOpsRepository, LockMode, MasterKeyRepository, NewKeyRequest,
};
use kernel::prelude::entity::{
    BatchStage, Initiator, KeyRecord, MasterKeyVersionId, NewOperation, NewUnit, OperationClass,
    OperationKind, OperationMode, OperationPhase, OperationState, Unit,
};
use kernel::KernelError;
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
pub use zeroize::Zeroizing;

fn pool_error(error: super::pool::PoolError) -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Internal)
        .attach_printable(format!("key operation task failed: {error}"))
}

/// Why a password was not accepted. Nothing was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReencryptRefusal {
    /// The input is not the password in the `next` slot of this process.
    PasswordMismatch,
    /// `next_absent`, `version_reused`, `not_initialized`, ...
    PreconditionFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionRows {
    pub version: i64,
    pub unmarked: i64,
    pub marked: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReencryptPreview {
    pub digest: String,
    pub versions: Vec<VersionRows>,
    pub rows: i64,
    pub marked_rows: i64,
    /// Processes that are alive and cannot read a `next` slot (a warning; it does not stop the start).
    pub processes_without_next: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StartReencrypt {
    pub password: Zeroizing<Vec<u8>>,
    pub expected_digest: String,
    pub initiator: Initiator,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReencryptStart {
    Started { operation_id: i64, version: i64 },
    StateChanged,
    PasswordMismatch,
    PreconditionFailed(String),
    Busy(BusyInfo),
}

impl From<ReencryptRefusal> for ReencryptStart {
    fn from(refusal: ReencryptRefusal) -> Self {
        match refusal {
            ReencryptRefusal::PasswordMismatch => Self::PasswordMismatch,
            ReencryptRefusal::PreconditionFailed(message) => Self::PreconditionFailed(message),
        }
    }
}

/// F3 (1) to (3): the input is the password of this process's `next` slot, is not the password of a
/// version that exists (live or lost), and gets a salt and a fingerprint.
async fn check_new_password<D: KeyRotating>(
    deps: &D,
    password: &Zeroizing<Vec<u8>>,
) -> error_stack::Result<Result<(Vec<u8>, Vec<u8>), ReencryptRefusal>, KernelError> {
    let runtime = deps.key_runtime();
    match runtime.ring().next_matches(password) {
        None => {
            return Ok(Err(ReencryptRefusal::PreconditionFailed(
                "next_absent".to_string(),
            )))
        }
        Some(false) => return Ok(Err(ReencryptRefusal::PasswordMismatch)),
        Some(true) => {}
    }
    let versions = {
        let mut conn = deps.database_connection().connection().await?;
        deps.master_key_repository().versions(&mut conn).await?
    };
    let (ring, password) = (runtime.ring().clone(), password.clone());
    runtime
        .pools()
        .run_decrypt(move || {
            for version in &versions {
                let fingerprint = ring.fingerprint(&password, &version.salt)?;
                if ring.constant_time_eq(&fingerprint, &version.fingerprint) {
                    return Ok::<_, error_stack::Report<KernelError>>(Err(
                        ReencryptRefusal::PreconditionFailed("version_reused".to_string()),
                    ));
                }
            }
            let mut salt = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let fingerprint = ring.fingerprint(&password, &salt)?;
            Ok(Ok((salt.to_vec(), fingerprint)))
        })
        .await
        .map_err(pool_error)?
}

struct Snapshot {
    gen: i64,
    versions: Vec<(i64, bool)>,
    rows: Vec<KeyRecord>,
    operations: Vec<i64>,
}

async fn read_snapshot<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
) -> error_stack::Result<Snapshot, KernelError> {
    let master = deps.master_key_repository();
    let repository = deps.key_ops_repository();
    let gen = master.state(conn).await?.gen;
    let versions = master
        .versions(conn)
        .await?
        .into_iter()
        .map(|version| {
            (
                version.id.get(),
                version.state == kernel::interfaces::repository::MasterKeyVersionState::Live,
            )
        })
        .collect();
    let rows = repository
        .remaining_keys(conn, None, None, 1_000_000, 0)
        .await?;
    let operations = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    Ok(Snapshot {
        gen,
        versions,
        rows,
        operations,
    })
}

fn digest_of(snapshot: &Snapshot) -> String {
    let mut hash = Sha256::new();
    hash.update(format!(
        "reencrypt|{}|{:?}|{:?}",
        snapshot.gen, snapshot.versions, snapshot.operations
    ));
    for row in &snapshot.rows {
        hash.update(format!(
            "|{}:{}:{}:{}",
            row.owner.target(),
            row.key.text(),
            row.pw_version.map_or(0, MasterKeyVersionId::get),
            row.is_marked()
        ));
    }
    format!("{:x}", hash.finalize())
}

fn version_rows(rows: &[KeyRecord]) -> Vec<VersionRows> {
    let mut out: Vec<VersionRows> = Vec::new();
    for row in rows {
        let version = row.pw_version.map_or(0, MasterKeyVersionId::get);
        let entry = match out.iter_mut().find(|entry| entry.version == version) {
            Some(entry) => entry,
            None => {
                out.push(VersionRows {
                    version,
                    unmarked: 0,
                    marked: 0,
                });
                out.last_mut().unwrap()
            }
        };
        if row.is_marked() {
            entry.marked += 1;
        } else {
            entry.unmarked += 1;
        }
    }
    out.sort_by_key(|entry| entry.version);
    out
}

/// What the confirmation screen of C-21 shows and the digest the start must still match.
pub async fn preview_reencrypt<D: KeyRotating>(
    deps: &D,
    password: &Zeroizing<Vec<u8>>,
) -> error_stack::Result<Result<ReencryptPreview, ReencryptRefusal>, KernelError> {
    if let Err(refusal) = check_new_password(deps, password).await? {
        return Ok(Err(refusal));
    }
    let mut conn = deps.database_connection().connection().await?;
    let snapshot = read_snapshot(deps, &mut conn).await?;
    let processes_without_next = deps
        .master_key_repository()
        .live_observations(&mut conn, ALIVE_SECS)
        .await?
        .into_iter()
        .filter(|observation| {
            observation
                .result
                .as_ref()
                .is_none_or(|result| !result.slots_next)
        })
        .map(|observation| observation.boot_id)
        .collect();
    Ok(Ok(ReencryptPreview {
        digest: digest_of(&snapshot),
        versions: version_rows(&snapshot.rows),
        rows: snapshot.rows.len() as i64,
        marked_rows: snapshot.rows.iter().filter(|row| row.is_marked()).count() as i64,
        processes_without_next,
    }))
}

pub(crate) async fn busy_primary<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    holder: i64,
) -> error_stack::Result<BusyInfo, KernelError> {
    let repository = deps.key_ops_repository();
    let now = repository.now(conn).await?;
    let takeover_waiting = repository
        .find_operation(conn, holder, LockMode::None)
        .await?
        .is_some_and(|operation| {
            operation.state != OperationState::Completed
                && operation
                    .lease_expires_at
                    .is_none_or(|expires| expires <= now)
        });
    Ok(BusyInfo {
        target: "primary".to_string(),
        holder,
        retry_after: None,
        takeover_waiting,
    })
}

/// Starts a re-encryption (EN1: digest, R5, R7). The state row (5) is taken FOR UPDATE first: a save
/// that has not committed yet is waited for, so the count that is compared with the confirmation is
/// the count the operation starts from, and a save that starts later is rejected under the old
/// version and redone under the new one.
pub async fn start_reencrypt<D: KeyRotating>(
    deps: &D,
    request: &StartReencrypt,
) -> error_stack::Result<ReencryptStart, KernelError> {
    let (salt, fingerprint) = match check_new_password(deps, &request.password).await? {
        Ok(version) => version,
        Err(refusal) => return Ok(refusal.into()),
    };
    let (worker, expected, initiator, reason) = (
        deps.clone(),
        request.expected_digest.clone(),
        request.initiator,
        request.reason.clone(),
    );
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, expected, reason) = (worker.clone(), expected.clone(), reason.clone());
            let (salt, fingerprint) = (salt.clone(), fingerprint.clone());
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                let master = deps.master_key_repository();
                repository.lock_control(conn).await?;
                let unfinished = repository.lock_unfinished_operations(conn).await?;
                let state = master.lock_state(conn).await?;
                let Some(previous) = state.write_version else {
                    return Ok(ReencryptStart::PreconditionFailed(
                        "not_initialized".to_string(),
                    ));
                };
                let snapshot = read_snapshot(&deps, conn).await?;
                if digest_of(&snapshot) != expected {
                    return Ok(ReencryptStart::StateChanged);
                }
                if let Some(primary) = unfinished
                    .iter()
                    .find(|operation| operation.class == OperationClass::Primary)
                {
                    return Ok(ReencryptStart::Busy(
                        busy_primary(&deps, conn, primary.id).await?,
                    ));
                }
                let version = master.register_version(conn, &salt, &fingerprint).await?;
                master.set_write_version(conn, version).await?;
                let now = repository.now(conn).await?;
                let operation = repository
                    .insert_operation(
                        conn,
                        &NewOperation {
                            kind: OperationKind::Reencrypt,
                            mode: OperationMode::Normal,
                            initiator,
                            reason: reason.clone(),
                            stage: "converting".to_string(),
                            phase: Some(OperationPhase::Reencrypting),
                            write_version: Some(version),
                        },
                        now,
                    )
                    .await?;
                repository
                    .record_event(
                        conn,
                        "reencrypt_started",
                        initiator.as_str(),
                        Some(operation.id),
                        &reason,
                        &serde_json::json!({
                            "digest": expected,
                            "write_version": version.get(),
                            "previous_write_version": previous.get(),
                        }),
                    )
                    .await?;
                Ok(ReencryptStart::Started {
                    operation_id: operation.id,
                    version: version.get(),
                })
            })
        })
        .await
}

/// R4 (E1-0 2.2, E1-P RB1): the requests to rebuild `records` become requests of the running
/// re-encryption. Every request gets one batch and one unit under the re-encryption, a reservation
/// of kind `request`, and a request row; the work is done by the re-encryption's runner. The caller
/// holds (1) and has checked R3 for every target.
pub(crate) async fn accept_requests<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    primary: i64,
    items: &[(KeyRecord, String)],
    initiator: Initiator,
    reason: &str,
) -> error_stack::Result<StartOutcome, KernelError> {
    let repository = deps.key_ops_repository();
    let operation = repository
        .find_operation(conn, primary, LockMode::Update)
        .await?
        .filter(|operation| operation.state != OperationState::Completed)
        .ok_or_else(|| {
            error_stack::Report::new(KernelError::Concurrency)
                .attach_printable("the re-encryption ended while its request was accepted")
        })?;
    let now = repository.now(conn).await?;
    let mut seq = repository.batches(conn, operation.id).await?.len() as i32;
    let mut request_ids = Vec::new();
    for (record, planned_opaque) in items {
        seq += 1;
        let batch = repository.insert_batch(conn, operation.id, seq).await?;
        repository
            .update_batch(
                conn,
                batch.id,
                &BatchUpdate {
                    stage: Some(BatchStage::Preparing),
                    ..Default::default()
                },
            )
            .await?;
        let unit = repository
            .insert_unit(
                conn,
                &NewUnit {
                    operation_id: operation.id,
                    batch_id: batch.id,
                    owner: record.owner.clone(),
                    old_key: record.key.clone(),
                    old_key_revision: record.revision,
                    planned_opaque: planned_opaque.clone(),
                },
            )
            .await?;
        if !repository
            .acquire_target(
                conn,
                operation.id,
                "request",
                &record.owner.target(),
                Some(unit.id),
                now,
            )
            .await?
        {
            return Err(error_stack::Report::new(KernelError::Concurrency)
                .attach_printable("the target was reserved while the control lock was held"));
        }
        let request = repository
            .insert_request(
                conn,
                &NewKeyRequest {
                    operation_id: operation.id,
                    unit_id: unit.id,
                    owner: record.owner.clone(),
                    old_key_id: record.key.text(),
                    planned_opaque: planned_opaque.clone(),
                },
                now,
            )
            .await?;
        request_ids.push(request.id);
    }
    repository
        .record_event(
            conn,
            "rebuild_requested",
            initiator.as_str(),
            Some(operation.id),
            reason,
            &serde_json::json!({ "request_ids": request_ids }),
        )
        .await?;
    Ok(StartOutcome::Requested {
        operation_id: operation.id,
        request_ids,
    })
}

/// A request is done when its unit ended: the new keyId is recorded on it (E1-P RB2). Called in the
/// transaction that switched the units.
pub(crate) async fn resolve_requests<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    units: &[Unit],
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    for unit in units {
        let Some(current) = repository.find_unit(conn, unit.id).await? else {
            continue;
        };
        if current.stage != kernel::prelude::entity::UnitStage::Ended {
            continue;
        }
        let new_key_id_uri = match &current.new_key {
            Some(key) => repository
                .find_key(conn, key)
                .await?
                .map(|record| record.key_id_uri),
            None => None,
        };
        repository
            .resolve_request(conn, unit.id, "done", new_key_id_uri.as_deref(), now)
            .await?;
    }
    Ok(())
}

/// The password of `version` that this process may use for the operation now: a visible version of
/// its ring, or the value a C-25 resume gave this lease (E1-P RE5).
pub(crate) fn password_for<D: KeyRotating>(
    deps: &D,
    operation: i64,
    lease_epoch: i64,
    version: MasterKeyVersionId,
) -> Option<Zeroizing<Vec<u8>>> {
    let runtime = deps.key_runtime();
    runtime
        .ring()
        .password_for(version)
        .or_else(|| runtime.held_password(operation, lease_epoch, version.get()))
}

/// What the confirmation screen of C-25 shows and the digest the resume must still match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResumePreview {
    pub operation_id: i64,
    pub interrupt_reason: Option<String>,
    pub needed_versions: Vec<i64>,
    pub remaining_rows: i64,
    pub digest: String,
}

async fn read_resume_state<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation_id: i64,
) -> error_stack::Result<
    Option<(kernel::prelude::entity::Operation, Vec<i64>, i64, i64)>,
    KernelError,
> {
    let repository = deps.key_ops_repository();
    let Some(operation) = repository
        .find_operation(conn, operation_id, LockMode::None)
        .await?
        .filter(|operation| {
            operation.kind == OperationKind::Reencrypt
                && operation.state != OperationState::Completed
        })
    else {
        return Ok(None);
    };
    let write_version = operation.write_version;
    let rows = repository
        .remaining_keys(
            conn,
            write_version,
            Some(kernel::prelude::entity::KeyStateClass::Pending),
            1_000_000,
            0,
        )
        .await?;
    let mut needed: Vec<i64> = rows
        .iter()
        .filter_map(|row| row.pw_version.map(MasterKeyVersionId::get))
        .collect();
    needed.sort_unstable();
    needed.dedup();
    let gen = deps.master_key_repository().state(conn).await?.gen;
    Ok(Some((operation, needed, rows.len() as i64, gen)))
}

fn resume_digest(
    operation: &kernel::prelude::entity::Operation,
    needed: &[i64],
    gen: i64,
) -> String {
    let mut hash = Sha256::new();
    hash.update(format!(
        "resume|{}|{}|{:?}|{:?}|{}",
        operation.id, operation.lease_epoch, operation.interrupt_reason, needed, gen
    ));
    format!("{:x}", hash.finalize())
}

pub async fn preview_resume<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
) -> error_stack::Result<Result<ResumePreview, ReencryptRefusal>, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let Some((operation, needed, remaining, gen)) =
        read_resume_state(deps, &mut conn, operation_id).await?
    else {
        return Ok(Err(ReencryptRefusal::PreconditionFailed(
            "no_such_operation".to_string(),
        )));
    };
    Ok(Ok(ResumePreview {
        operation_id,
        interrupt_reason: operation.interrupt_reason.clone(),
        digest: resume_digest(&operation, &needed, gen),
        needed_versions: needed,
        remaining_rows: remaining,
    }))
}

#[derive(Debug, Clone)]
pub struct ResumeRequest {
    pub operation_id: i64,
    pub password: Zeroizing<Vec<u8>>,
    pub expected_digest: String,
    pub initiator: Initiator,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeOutcome {
    Accepted { version: i64, lease_epoch: i64 },
    StateChanged,
    PasswordMismatch,
    PreconditionFailed(String),
}

/// C-25 (R2): the old password of the versions a stopped re-encryption cannot read (`from_missing`).
/// It is accepted only by a process that is eligible and sees the write version, only when the
/// fingerprint of a needed version matches, and it is kept in memory for the lease it creates.
pub async fn resume_with_password<D: KeyRotating>(
    deps: &D,
    request: &ResumeRequest,
    config: &RotationConfig,
) -> error_stack::Result<ResumeOutcome, KernelError> {
    let runtime = deps.key_runtime();
    let (operation, needed, _remaining, gen, versions, write_ok) = {
        let mut conn = deps.database_connection().connection().await?;
        let Some((operation, needed, remaining, gen)) =
            read_resume_state(deps, &mut conn, request.operation_id).await?
        else {
            return Ok(ResumeOutcome::PreconditionFailed(
                "no_such_operation".to_string(),
            ));
        };
        if operation.interrupt_reason.as_deref() != Some("from_missing") {
            return Ok(ResumeOutcome::PreconditionFailed(
                "not_from_missing".to_string(),
            ));
        }
        let eligible = deps
            .master_key_repository()
            .is_eligible(&mut conn, runtime.boot_id())
            .await?;
        let write_ok = eligible
            && operation
                .write_version
                .is_some_and(|version| runtime.ring().password_for(version).is_some());
        let versions = deps.master_key_repository().versions(&mut conn).await?;
        (operation, needed, remaining, gen, versions, write_ok)
    };
    if !write_ok {
        return Ok(ResumeOutcome::PreconditionFailed(
            "not_eligible_here".to_string(),
        ));
    }
    if resume_digest(&operation, &needed, gen) != request.expected_digest {
        return Ok(ResumeOutcome::StateChanged);
    }
    let (ring, password, needed_clone) = (
        runtime.ring().clone(),
        request.password.clone(),
        needed.clone(),
    );
    let matched = runtime
        .pools()
        .run_decrypt(move || {
            for version in versions
                .iter()
                .filter(|version| needed_clone.contains(&version.id.get()))
            {
                let fingerprint = ring.fingerprint(&password, &version.salt)?;
                if ring.constant_time_eq(&fingerprint, &version.fingerprint) {
                    return Ok::<_, error_stack::Report<KernelError>>(Some(version.id));
                }
            }
            Ok(None)
        })
        .await
        .map_err(pool_error)??;
    let Some(version) = matched else {
        return Ok(ResumeOutcome::PasswordMismatch);
    };
    let expected_epoch = operation.lease_epoch;
    // The lease is taken for the name the rotation loop of this process runs under, so the loop
    // carries the operation on from here and the value kept below is usable by it.
    let worker_name = runtime.worker_id().to_string();
    let (worker, request_copy, lease_duration) = (deps.clone(), request.clone(), config.lease);
    let accepted = deps
        .transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, request, worker_name) =
                (worker.clone(), request_copy.clone(), worker_name.clone());
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                repository.lock_control(conn).await?;
                let Some(operation) = repository
                    .find_operation(conn, request.operation_id, LockMode::Update)
                    .await?
                    .filter(|operation| operation.state == OperationState::Interrupted)
                else {
                    return Ok(None);
                };
                if operation.interrupt_reason.as_deref() != Some("from_missing")
                    || operation.lease_epoch != expected_epoch
                {
                    return Ok(None);
                }
                let now = repository.now(conn).await?;
                let token = super::rotation::runner::random_token();
                let Some(leased) = repository
                    .take_lease(conn, operation.id, &worker_name, &token, lease_duration)
                    .await?
                else {
                    return Ok(None);
                };
                repository
                    .set_held_versions(
                        conn,
                        operation.id,
                        &serde_json::json!([{
                            "version": version.get(),
                            "lease_epoch": leased.lease_epoch,
                        }]),
                        now,
                    )
                    .await?;
                repository
                    .set_interruption(conn, operation.id, None, &serde_json::json!([]), now)
                    .await?;
                repository
                    .record_event(
                        conn,
                        "reencrypt_resumed",
                        request.initiator.as_str(),
                        Some(operation.id),
                        "from_missing",
                        &serde_json::json!({ "version": version.get() }),
                    )
                    .await?;
                Ok(Some(leased.lease_epoch))
            })
        })
        .await?;
    let Some(lease_epoch) = accepted else {
        return Ok(ResumeOutcome::StateChanged);
    };
    runtime.hold(
        request.operation_id,
        lease_epoch,
        version.get(),
        request.password.clone(),
    );
    Ok(ResumeOutcome::Accepted {
        version: version.get(),
        lease_epoch,
    })
}
