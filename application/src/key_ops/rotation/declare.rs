//! The parts of E1-R that a declaration of loss calls (E1-R EP4, DE1 to DE3, CT4, NO1, NO2).
//!
//! The declaration itself (E1-P DC3) takes the locks of lock points (1) to (5) in the order of
//! E1-0 1.5 and calls these functions in its transaction: [`decl_targets`] before the locks (what
//! has to be locked), [`decl_apply`] after the state row (5) is held and the digest was compared
//! (the units, the owner locks, the unactivated keys, the operations), and [`decl_jobs`] with the
//! delivery rows (7) (the cut-off of the Updates that were fixed to an old key and their counts).
//! Nothing here takes (3) or (4) a second time after (5).

use super::runner::settle_unit;
use super::{Conn, KeyRotating};
use kernel::interfaces::repository::{
    BatchUpdate, KeyOpsRepository, MasterKeyRepository, UnitUpdate,
};
use kernel::prelude::entity::{
    BatchStage, KeyOwner, KeyRef, KeyState, KeyTransition, Operation, OperationKind, UnitOutcome,
    UnitStage,
};
use kernel::KernelError;
use time::OffsetDateTime;

/// DE1: the owners and the key rows the declaration has to lock (E1-0 1.5: (3) then (4)).
#[derive(Debug, Default, Clone)]
pub struct DeclTargets {
    pub owners: Vec<KeyOwner>,
    pub keys: Vec<KeyRef>,
}

/// The owners of the units that have not ended (the locked ones among them, and the owners of the
/// keys that are not active yet) and the keys that are not active yet.
pub async fn decl_targets<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operations: &[Operation],
) -> error_stack::Result<DeclTargets, KernelError> {
    let repository = deps.key_ops_repository();
    let mut targets = DeclTargets::default();
    for operation in operations {
        for unit in repository.units(conn, operation.id).await? {
            if unit.stage == UnitStage::Ended {
                continue;
            }
            targets.owners.push(unit.owner.clone());
            if let Some(key) = unit.new_key {
                targets.keys.push(key);
            }
        }
    }
    targets
        .owners
        .sort_by_key(|owner| (matches!(owner, KeyOwner::Instance), owner.id()));
    targets.owners.dedup();
    targets.keys.dedup();
    Ok(targets)
}

/// What the declaration still has to do with the Updates (CT4) once the delivery rows are held.
#[derive(Debug, Default)]
pub struct DeclPending {
    /// Units whose `B_u` was frozen: their Updates are cut off and their counts fixed.
    pub frozen_units: Vec<i64>,
    /// The rotation operations that ended (for the NO2 rows).
    pub ended: Vec<i64>,
}

async fn revoke_and_erase<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    key: &KeyRef,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let Some(record) = repository.find_key(conn, key).await? else {
        return Ok(());
    };
    if matches!(record.state(), KeyState::Prepared | KeyState::Published) {
        repository
            .transition_key(conn, key, record.revision, KeyTransition::Revoke(now))
            .await?;
        repository.erase_key(conn, key, now).await?;
    }
    Ok(())
}

/// DE2 and DE3 for one unfinished operation (not a re-encryption): every unit that has not ended
/// ends as `operation_ended`, `B_u` of a locked unit before its counts are known is frozen as
/// min(D, E, M) (ties in the order D, E, M), the owner locks are released with the generation +1,
/// the keys that were not active are revoked and erased, the reservations are released. Units that
/// ended before are not touched. `E` is read once by the caller after (5) (TM4).
pub async fn end_units<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    now: OffsetDateTime,
    pending: &mut DeclPending,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let batches = repository.batches(conn, operation.id).await?;
    for unit in repository.units(conn, operation.id).await? {
        if unit.stage == UnitStage::Ended {
            continue;
        }
        if unit.stage == UnitStage::Locked {
            let batch = batches.iter().find(|batch| batch.id == unit.batch_id);
            let locked_at = batch.and_then(|batch| batch.locked_at).unwrap_or(now);
            if unit.settled_at.is_none() {
                let deadline = batch.and_then(|batch| batch.deadline);
                let marked = repository
                    .find_key(conn, &unit.old_key)
                    .await?
                    .and_then(|key| key.undecryptable)
                    .map(|(at, _)| at)
                    .filter(|at| *at >= locked_at && *at <= now);
                let mut candidates = Vec::new();
                if let Some(deadline) = deadline {
                    candidates.push((deadline, "key_rotation_cutoff"));
                }
                candidates.push((now, "operation_ended"));
                if let Some(at) = marked {
                    candidates.push((at, "key_marked"));
                }
                let (b_u, reason) = candidates
                    .into_iter()
                    .min_by_key(|(at, _)| *at)
                    .unwrap_or((now, "operation_ended"));
                repository
                    .update_unit(
                        conn,
                        unit.id,
                        &UnitUpdate {
                            frozen_b_u: Some((b_u, reason.to_string())),
                            ..Default::default()
                        },
                    )
                    .await?;
                pending.frozen_units.push(unit.id);
            }
            repository.unlock_owner(conn, &unit.owner).await?;
        }
        if let Some(key) = &unit.new_key {
            revoke_and_erase(deps, conn, key, now).await?;
        }
        repository
            .update_unit(
                conn,
                unit.id,
                &UnitUpdate {
                    stage: Some(UnitStage::Ended),
                    outcome: Some(UnitOutcome::OperationEnded),
                    ended_at: Some(now),
                    ..Default::default()
                },
            )
            .await?;
        repository.release_unit_targets(conn, unit.id, now).await?;
    }
    for batch in &batches {
        repository
            .update_batch(
                conn,
                batch.id,
                &BatchUpdate {
                    stage: Some(BatchStage::Finished),
                    finished_at: Some(now),
                    ..Default::default()
                },
            )
            .await?;
    }
    Ok(())
}

/// DE3 (1) to (5) for a rotation or rebuild operation: the units, the reservations, the operation
/// itself as `ended_by_recovery`, and NO1 for a rotation (a rebuild has no notification of its own,
/// as when it is done). The NO2 row comes after [`decl_jobs`].
pub async fn decl_apply<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    recovery_id: Option<i64>,
    now: OffsetDateTime,
    pending: &mut DeclPending,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    end_units(deps, conn, operation, now, pending).await?;
    repository
        .release_operation_targets(conn, operation.id, now)
        .await?;
    let units = repository.units(conn, operation.id).await?;
    let summary: Vec<serde_json::Value> = units
        .iter()
        .map(|unit| {
            serde_json::json!({
                "target": unit.owner.target(),
                "outcome": unit.outcome.map(|outcome| outcome.as_str()),
            })
        })
        .collect();
    repository
        .end_operation_by_recovery(
            conn,
            operation.id,
            recovery_id,
            &serde_json::json!({ "units": summary }),
            now,
        )
        .await?;
    if operation.kind != OperationKind::Rebuild {
        deps.master_key_repository()
            .open_notification(
                conn,
                "key_rotation_finished",
                &operation.id.to_string(),
                "ended_by_recovery",
            )
            .await?;
    }
    pending.ended.push(operation.id);
    Ok(())
}

/// CT4: with the delivery rows held, the Updates of the frozen units that were fixed to an old key
/// are cut off with the reason of `B_u` and the counts of those units are fixed (CT1), in the
/// declaration's own transaction. Then the NO2 row of every rotation that ended.
pub async fn decl_jobs<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    pending: &DeclPending,
    initiator: &str,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    for unit_id in &pending.frozen_units {
        let Some(unit) = repository.find_unit(conn, *unit_id).await? else {
            continue;
        };
        let batch = repository
            .batches(conn, unit.operation_id)
            .await?
            .into_iter()
            .find(|batch| batch.id == unit.batch_id);
        let locked_at = batch
            .as_ref()
            .and_then(|batch| batch.locked_at)
            .unwrap_or(now);
        let deadline = batch
            .as_ref()
            .and_then(|batch| batch.deadline)
            .unwrap_or(now);
        settle_unit(conn, deps, &unit, locked_at, deadline, now).await?;
    }
    for operation_id in &pending.ended {
        let units = repository.units(conn, *operation_id).await?;
        let counts: Vec<serde_json::Value> = units
            .iter()
            .map(|unit| {
                serde_json::json!({
                    "target": unit.owner.target(),
                    "outcome": unit.outcome.map(|outcome| outcome.as_str()),
                    "counts": unit.counts,
                })
            })
            .collect();
        repository
            .record_event(
                conn,
                "rotation_finished",
                initiator,
                Some(*operation_id),
                "ended_by_recovery",
                &serde_json::json!({ "units": counts }),
            )
            .await?;
    }
    Ok(())
}
