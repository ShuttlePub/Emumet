//! Whether a re-encryption may run, why it is interrupted and when it is complete (E1-0 1.3, 6;
//! E1-P OB4 to OB8, RE3, RE4).
//!
//! [`control_pass`] is one control transaction. Any process may run it: it reads what every live
//! process last verified (the observation table), the remaining rows and the requests, and writes
//! the interruption state only when it changed (RE4). It never needs the password of a version.
//!
//! The confirmation (O3) is part of it: when no row remains, `confirm_epoch` is raised and every
//! live process records that it sees the write version for that epoch (OB4). The operation is
//! complete only in a transaction that holds the state row (5) FOR UPDATE, when no row remains and
//! every live process has said so; a process that says it cannot see the write version (OB5), or
//! that has said nothing 60 seconds after the epoch began, interrupts the operation as
//! `next_missing` with that process as the cause (OB8), and the cause lifts when the process says
//! yes for the current epoch or is no longer alive (OB6).

use crate::key_ops::observer::ALIVE_SECS;
use crate::key_ops::rotation::{Conn, KeyRotating};
use kernel::interfaces::database::TransactionManager;
use kernel::interfaces::repository::{
    KeyOpsRepository, LockMode, MasterKeyRepository, Observation, ObservationResult,
};
use kernel::prelude::entity::{
    Completion, KeyStateClass, MasterKeyVersionId, Operation, OperationState,
};
use kernel::KernelError;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// A result older than this is not valid (OB3).
const VALID_FOR: Duration = Duration::seconds(60);
/// How long a confirmation waits for a process that has said nothing (OB8).
const CONFIRM_WAIT: Duration = Duration::seconds(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The operation has ended.
    Finished,
    Running,
    Interrupted(String),
}

pub(crate) fn valid(
    observation: &Observation,
    now: OffsetDateTime,
    gen: i64,
) -> Option<&ObservationResult> {
    observation
        .result
        .as_ref()
        .filter(|result| now - result.t0 < VALID_FOR && result.gen == gen)
}

/// OB4: a positive observation for `(operation, epoch)`.
fn affirms(
    observation: &Observation,
    now: OffsetDateTime,
    gen: i64,
    operation: i64,
    epoch: i64,
    version: MasterKeyVersionId,
) -> bool {
    valid(observation, now, gen).is_some_and(|result| {
        result.epochs.contains(&(operation, epoch)) && result.versions.contains(&version)
    })
}

/// OB5: a negative observation (it need not be valid or of this epoch, only of this generation).
fn denies(observation: &Observation, gen: i64, version: MasterKeyVersionId) -> bool {
    observation
        .result
        .as_ref()
        .is_some_and(|result| result.gen == gen && !result.versions.contains(&version))
}

fn causes_json(causes: &[(String, i64)]) -> serde_json::Value {
    serde_json::Value::Array(
        causes
            .iter()
            .map(|(boot, version)| serde_json::json!({"boot_id": boot, "version": version}))
            .collect(),
    )
}

fn started_at(operation: &Operation) -> Option<OffsetDateTime> {
    operation
        .result
        .get("confirm_started_at")
        .and_then(|value| value.as_str())
        .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
}

/// One control transaction for the operation. See the module documentation.
pub async fn control_pass<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
) -> error_stack::Result<Control, KernelError> {
    let worker = deps.clone();
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = worker.clone();
            Box::pin(async move { control_in_transaction(&deps, conn, operation_id).await })
        })
        .await
}

async fn interrupt<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    reason: &str,
    causes: &[(String, i64)],
) -> error_stack::Result<Control, KernelError> {
    let repository = deps.key_ops_repository();
    let now = repository.now(conn).await?;
    if repository
        .set_interruption(conn, operation.id, Some(reason), &causes_json(causes), now)
        .await?
    {
        for (kind, target, _) in repository.operation_targets(conn, operation.id).await? {
            if kind == "item" {
                repository
                    .release_target(conn, operation.id, &target, now)
                    .await?;
            }
        }
        if let Some(token) = &operation.lease_token {
            repository.release_lease(conn, operation.id, token).await?;
        }
    }
    Ok(Control::Interrupted(reason.to_string()))
}

async fn control_in_transaction<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation_id: i64,
) -> error_stack::Result<Control, KernelError> {
    let repository = deps.key_ops_repository();
    let master = deps.master_key_repository();
    repository.lock_control(conn).await?;
    let Some(operation) = repository
        .find_operation(conn, operation_id, LockMode::Update)
        .await?
        .filter(|operation| operation.state != OperationState::Completed)
    else {
        return Ok(Control::Finished);
    };
    let Some(write_version) = operation.write_version else {
        return Err(error_stack::Report::new(KernelError::Internal)
            .attach_printable("a re-encryption without a write version"));
    };
    let gen = master.state(conn).await?.gen;
    let db_now = master.database_time(conn).await?;
    let alive = master.live_observations(conn, ALIVE_SECS).await?;

    // next_missing (a): no process that may write key material sees W.
    let has_holder = alive.iter().any(|observation| {
        valid(observation, db_now, gen)
            .is_some_and(|result| result.versions.contains(&write_version))
    });
    if !has_holder {
        return interrupt(deps, conn, &operation, "next_missing", &[]).await;
    }

    // next_missing (b): the cause is still there until it says yes for this epoch or is gone (OB6).
    let previous_causes: Vec<String> = operation
        .interrupt_causes
        .as_array()
        .map(|causes| {
            causes
                .iter()
                .filter_map(|cause| cause["boot_id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if operation.interrupt_reason.as_deref() == Some("next_missing") && !previous_causes.is_empty()
    {
        let still_blocking: Vec<(String, i64)> = previous_causes
            .iter()
            .filter(|boot| {
                let observation = alive
                    .iter()
                    .find(|observation| &observation.boot_id == *boot);
                observation.is_some_and(|observation| {
                    !affirms(
                        observation,
                        db_now,
                        gen,
                        operation.id,
                        operation.confirm_epoch,
                        write_version,
                    )
                })
            })
            .map(|boot| (boot.clone(), write_version.get()))
            .collect();
        if !still_blocking.is_empty() {
            return interrupt(deps, conn, &operation, "next_missing", &still_blocking).await;
        }
        let now = repository.now(conn).await?;
        repository
            .set_interruption(conn, operation.id, None, &serde_json::json!([]), now)
            .await?;
        repository
            .begin_confirmation(conn, operation.id, now)
            .await?;
        return Ok(Control::Running);
    }

    let pending_rows = repository
        .remaining_keys(
            conn,
            Some(write_version),
            Some(KeyStateClass::Pending),
            1_000_000,
            0,
        )
        .await?;
    let (aead, lost, pending) = repository
        .remaining_key_counts(conn, Some(write_version))
        .await?;
    let open_requests = repository
        .requests(conn, operation.id)
        .await?
        .into_iter()
        .filter(|request| request.state == "open")
        .count();

    if pending > 0 {
        let lease_valid = operation.lease_token.is_some()
            && operation.lease_expires_at.is_some_and(|at| at > db_now);
        let convertible = pending_rows.iter().any(|row| {
            let Some(version) = row.pw_version else {
                return false;
            };
            let held_here = lease_valid
                && operation.held_versions.as_array().is_some_and(|held| {
                    held.iter().any(|entry| {
                        entry["version"].as_i64() == Some(version.get())
                            && entry["lease_epoch"].as_i64() == Some(operation.lease_epoch)
                    })
                });
            held_here
                || alive.iter().any(|observation| {
                    valid(observation, db_now, gen).is_some_and(|result| {
                        result.versions.contains(&write_version)
                            && result.versions.contains(&version)
                    })
                })
        });
        // An accepted rebuild request needs only W, which a live process sees (the check at the
        // top), so it runs while the rows that nobody can convert wait. They are looked at again
        // once no request is open.
        if !convertible && open_requests == 0 {
            return interrupt(deps, conn, &operation, "from_missing", &[]).await;
        }
    } else if aead + lost > 0 && open_requests == 0 {
        return interrupt(deps, conn, &operation, "broken", &[]).await;
    }

    let now = repository.now(conn).await?;
    repository
        .set_interruption(conn, operation.id, None, &serde_json::json!([]), now)
        .await?;
    if aead + lost + pending > 0 {
        if operation.stage == "confirming" {
            repository
                .set_operation_stage(conn, operation.id, "converting", now)
                .await?;
        }
        return Ok(Control::Running);
    }

    // No row remains: the confirmation (O3).
    if operation.stage != "confirming" {
        repository
            .begin_confirmation(conn, operation.id, now)
            .await?;
        return Ok(Control::Running);
    }
    confirm(deps, conn, &operation, write_version, now).await
}

async fn confirm<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    write_version: MasterKeyVersionId,
    now: OffsetDateTime,
) -> error_stack::Result<Control, KernelError> {
    let repository = deps.key_ops_repository();
    let master = deps.master_key_repository();
    // (5) FOR UPDATE: the observations and the rows can not change while the decision is made.
    let state = master.lock_state(conn).await?;
    let db_now = master.database_time(conn).await?;
    let alive = master.live_observations(conn, ALIVE_SECS).await?;
    let (aead, lost, pending) = repository
        .remaining_key_counts(conn, Some(write_version))
        .await?;
    if aead + lost + pending > 0 {
        return Ok(Control::Running);
    }
    let mut denying = Vec::new();
    let mut silent = Vec::new();
    for observation in &alive {
        if affirms(
            observation,
            db_now,
            state.gen,
            operation.id,
            operation.confirm_epoch,
            write_version,
        ) {
            continue;
        }
        if denies(observation, state.gen, write_version) {
            denying.push((observation.boot_id.clone(), write_version.get()));
        } else {
            silent.push((observation.boot_id.clone(), write_version.get()));
        }
    }
    if !denying.is_empty() {
        return interrupt(deps, conn, operation, "next_missing", &denying).await;
    }
    if !silent.is_empty() {
        let waited = started_at(operation).is_some_and(|start| now - start >= CONFIRM_WAIT);
        if waited {
            return interrupt(deps, conn, operation, "next_missing", &silent).await;
        }
        return Ok(Control::Running);
    }
    let result = serde_json::json!({
        "write_version": write_version.get(),
        "phase": operation.phase.map(|phase| phase.as_str()),
        "confirm_epoch": operation.confirm_epoch,
    });
    repository
        .complete_operation(conn, operation.id, Completion::Done, &result, now)
        .await?;
    repository
        .release_operation_targets(conn, operation.id, now)
        .await?;
    repository
        .record_event(
            conn,
            "reencrypt_finished",
            operation.initiator.as_str(),
            Some(operation.id),
            Completion::Done.as_str(),
            &result,
        )
        .await?;
    Ok(Control::Finished)
}
