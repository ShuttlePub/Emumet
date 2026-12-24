//! The runner of a rotation: the lease, the stages and the end (E1-R A5, A6, B8; E1-0 5.4).
//!
//! A runner takes the lease of an unfinished operation in a control transaction (it shuts a previous
//! runner out by `lease_epoch`), and every step that follows starts with the same check in its own
//! transaction: the lease is still its own, and this process may handle key material now (OB7). The
//! stages are idempotent, so a runner that takes over simply reads where the operation stands.

use super::switch::{finish_switch, switch_keys, SwitchKind};
use super::{Conn, KeyRotating, RotationConfig};
use crate::key_ops::write::{ensure_eligible, retry_key_write};
use kernel::activitypub::ActorUrlBuilder;
use kernel::interfaces::crypto::SigningKeyGenerator;
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::read_model::ProfileQuery;
use kernel::interfaces::repository::{
    is_version_unavailable, BatchUpdate, InstanceIdentityRepository, KeyOpsRepository, LockMode,
    MasterKeyRepository, ProfileSigningKeyRepository, UnitUpdate,
};
use kernel::prelude::entity::{
    Batch, BatchStage, Completion, DeliveryCounts, InstanceOrigin, InstanceSigningKey,
    InstanceSigningKeyId, KeyLifecycle, KeyOpaque, KeyOwner, KeyRef, KeyState, KeyTransition,
    Operation, OperationMode, OperationState, ProfileSigningKey, SigningKeyId, Unit, UnitStage,
};
use kernel::KernelError;
use time::OffsetDateTime;

/// What a runner came to for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriveOutcome {
    /// The operation has ended.
    Finished,
    /// Nothing more to do now; `Some(t)` is when the next stage is due, `None` means soon.
    Waiting(Option<OffsetDateTime>),
    /// Another runner holds a valid lease.
    Lost,
    /// This process may not handle key material now (OB7).
    NotEligible,
}

#[derive(Debug, Clone)]
struct Lease {
    operation_id: i64,
    token: String,
    epoch: i64,
}

enum Step {
    Progressed,
    Waiting(Option<OffsetDateTime>),
    Lost,
    NotEligible,
}

fn random_token() -> String {
    rand::distributions::DistString::sample_string(
        &rand::distributions::Alphanumeric,
        &mut rand::thread_rng(),
        24,
    )
}

/// Takes the lease of an unfinished operation (control transaction, E1-0 5.4).
async fn acquire_lease<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<Result<Lease, DriveOutcome>, KernelError> {
    let deps = deps.clone();
    let worker = worker.to_string();
    let token = random_token();
    let lease_duration = config.lease;
    let tx_deps = deps.clone();
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                repository.lock_control(conn).await?;
                let Some(operation) = repository
                    .find_operation(conn, operation_id, LockMode::Update)
                    .await?
                else {
                    return Ok(Err(DriveOutcome::Finished));
                };
                if operation.state == OperationState::Completed {
                    return Ok(Err(DriveOutcome::Finished));
                }
                if !deps
                    .master_key_repository()
                    .is_eligible(conn, deps.key_runtime().boot_id())
                    .await?
                {
                    return Ok(Err(DriveOutcome::NotEligible));
                }
                match repository
                    .take_lease(conn, operation_id, &worker, &token, lease_duration)
                    .await?
                {
                    Some(operation) => Ok(Ok(Lease {
                        operation_id,
                        token,
                        epoch: operation.lease_epoch,
                    })),
                    None => Ok(Err(DriveOutcome::Lost)),
                }
            })
        })
        .await
}

/// The start of every step: the lease is still this runner's, and this process may handle key
/// material (OB7). Takes (2); a control step takes (1) before it.
async fn enter<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    lease: &Lease,
    control: bool,
    config: &RotationConfig,
) -> error_stack::Result<Result<Operation, Step>, KernelError> {
    let repository = deps.key_ops_repository();
    if control {
        repository.lock_control(conn).await?;
    }
    let Some(operation) = repository
        .confirm_lease(conn, lease.operation_id, &lease.token, lease.epoch)
        .await?
    else {
        return Ok(Err(Step::Lost));
    };
    if !deps
        .master_key_repository()
        .is_eligible(conn, deps.key_runtime().boot_id())
        .await?
    {
        return Ok(Err(Step::NotEligible));
    }
    repository
        .renew_lease(
            conn,
            lease.operation_id,
            &lease.token,
            lease.epoch,
            config.lease,
        )
        .await?;
    Ok(Ok(operation))
}

enum Action {
    Prepare,
    Switch(SwitchKind, Option<OffsetDateTime>),
    Settle,
}

fn choose_action(operation: &Operation, unit: &Unit, batch: &Batch) -> Option<Action> {
    let profile = matches!(unit.owner, KeyOwner::Profile(_));
    let normal = operation.mode == OperationMode::Normal;
    match (unit.stage, profile, normal) {
        (UnitStage::Pending, _, _) => Some(Action::Prepare),
        (UnitStage::Prepared, true, true) => Some(Action::Switch(SwitchKind::Lock, None)),
        (UnitStage::Prepared, true, false) => Some(Action::Switch(SwitchKind::SwitchNow, None)),
        (UnitStage::Prepared, false, true) => {
            Some(Action::Switch(SwitchKind::PublishInstance, None))
        }
        (UnitStage::Prepared, false, false) => {
            Some(Action::Switch(SwitchKind::SwitchInstance, None))
        }
        (UnitStage::Locked, true, true) => match batch.stage {
            BatchStage::Settled => Some(Action::Switch(SwitchKind::SwitchLocked, batch.switch_due)),
            _ => Some(Action::Settle),
        },
        (UnitStage::Published, false, true) => {
            Some(Action::Switch(SwitchKind::SwitchInstance, batch.switch_due))
        }
        _ => None,
    }
}

/// Runs the operation as far as it can go now.
pub async fn drive_operation<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<DriveOutcome, KernelError> {
    let lease = match acquire_lease(deps, operation_id, worker, config).await? {
        Ok(lease) => lease,
        Err(outcome) => return Ok(outcome),
    };
    for _ in 0..16 {
        let (operation, batch, unit) = {
            let mut conn = deps.database_connection().connection().await?;
            let repository = deps.key_ops_repository();
            let Some(operation) = repository
                .find_operation(&mut conn, operation_id, LockMode::None)
                .await?
            else {
                return Ok(DriveOutcome::Finished);
            };
            if operation.state == OperationState::Completed {
                return Ok(DriveOutcome::Finished);
            }
            let batch = repository.batches(&mut conn, operation_id).await?.remove(0);
            let unit = repository.units(&mut conn, operation_id).await?.remove(0);
            (operation, batch, unit)
        };
        let Some(action) = choose_action(&operation, &unit, &batch) else {
            return Ok(DriveOutcome::Waiting(None));
        };
        let step = match action {
            Action::Prepare => prepare_step(deps, &lease, &unit, config).await?,
            Action::Switch(kind, gate) => {
                switch_step(deps, &lease, unit.id, kind, gate, config).await?
            }
            Action::Settle => settle_step(deps, &lease, unit.id, config).await?,
        };
        match step {
            Step::Progressed => continue,
            Step::Waiting(at) => return Ok(DriveOutcome::Waiting(at)),
            Step::Lost => return Ok(DriveOutcome::Lost),
            Step::NotEligible => return Ok(DriveOutcome::NotEligible),
        }
    }
    Ok(DriveOutcome::Waiting(None))
}

/// Drives every operation this worker may run now (empty or expired lease, or its own).
pub async fn drive_runnable<D: KeyRotating>(
    deps: &D,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<Vec<(i64, DriveOutcome)>, KernelError> {
    let ids: Vec<i64> = {
        let mut conn = deps.database_connection().connection().await?;
        deps.key_ops_repository()
            .runnable_operations(&mut conn, worker)
            .await?
            .into_iter()
            .map(|operation| operation.id)
            .collect()
    };
    let mut outcomes = Vec::new();
    for id in ids {
        outcomes.push((id, drive_operation(deps, id, worker, config).await?));
    }
    Ok(outcomes)
}

/// P: generates the new key outside any transaction (key slot) under the write version and stores
/// it prepared (EP2). A key already stored under the planned opaque is used as it is.
async fn prepare_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    unit: &Unit,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let suffix = format!("#key-{}", unit.planned_opaque);
    let existing = {
        let mut conn = deps.database_connection().connection().await?;
        deps.key_ops_repository()
            .owner_keys(&mut conn, &unit.owner, LockMode::None)
            .await?
            .into_iter()
            .find(|key| key.key_id_uri.ends_with(&suffix))
    };
    if let Some(existing) = existing {
        return record_prepared(deps, lease, unit, existing.key, config).await;
    }
    let attempt = retry_key_write(deps, |ticket| {
        let deps = deps.clone();
        let lease = lease.clone();
        let unit = unit.clone();
        let config = *config;
        async move {
            let worker = deps.clone();
            let password = ticket.password;
            let key_pair = deps
                .key_runtime()
                .pools()
                .run_key(move || worker.signing_key_generator().generate(&password))
                .await
                .map_err(|error| {
                    error_stack::Report::new(KernelError::Internal)
                        .attach_printable(format!("key generation task failed: {error}"))
                })??;
            let version = ticket.version;
            let tx_deps = deps.clone();
            deps.transaction_manager()
                .transaction(move |conn: &mut Conn<D>| {
                    let deps = tx_deps;
                    Box::pin(async move {
                        let operation = match enter(&deps, conn, &lease, false, &config).await? {
                            Ok(operation) => operation,
                            Err(step) => return Ok(Err(step)),
                        };
                        let now = deps.key_ops_repository().now(conn).await?;
                        let key = match &unit.owner {
                            KeyOwner::Profile(profile) => {
                                let projection = deps
                                    .profile_query()
                                    .find_by_id(conn, profile)
                                    .await?
                                    .ok_or_else(|| {
                                        error_stack::Report::new(KernelError::NotFound)
                                            .attach_printable("no such Profile")
                                    })?;
                                let key_id_uri = ActorUrlBuilder::for_profile(
                                    kernel::interfaces::config::DependOnPublicBaseUrl::public_base_url(&deps).as_str(),
                                    projection.nanoid().as_ref(),
                                )
                                .key_id(&KeyOpaque::parse(&unit.planned_opaque)?);
                                let key = ProfileSigningKey::new(
                                    SigningKeyId::default(),
                                    profile.clone(),
                                    deps.signing_key_generator().algorithm(),
                                    Some(key_pair.encrypted_private_key),
                                    key_pair.public_key_pem,
                                    key_id_uri,
                                    now,
                                    None,
                                    None,
                                    1,
                                    KeyLifecycle::new_prepared(version),
                                );
                                deps.profile_signing_key_repository()
                                    .create(conn, &key)
                                    .await?;
                                KeyRef::Profile(key.id().clone())
                            }
                            KeyOwner::Instance => {
                                let origin = InstanceOrigin::parse(
                                    kernel::interfaces::config::DependOnPublicBaseUrl::public_base_url(&deps).as_str(),
                                )?;
                                let id = InstanceSigningKeyId::parse(&unit.planned_opaque)?;
                                let key = InstanceSigningKey::new(
                                    id.clone(),
                                    1,
                                    deps.signing_key_generator().algorithm(),
                                    Some(key_pair.encrypted_private_key),
                                    key_pair.public_key_pem,
                                    origin.key_id_uri(&id),
                                    now,
                                    None,
                                    None,
                                    KeyLifecycle::new_prepared(version),
                                );
                                deps.instance_identity_repository()
                                    .create_signing_key(conn, &key)
                                    .await?;
                                KeyRef::Instance(id)
                            }
                        };
                        ensure_eligible(&deps, conn).await?;
                        mark_prepared(&deps, conn, &operation, &unit, key, now).await?;
                        Ok(Ok(()))
                    })
                })
                .await
        }
    })
    .await;
    match attempt {
        Ok(Ok(())) => Ok(Step::Progressed),
        Ok(Err(step)) => Ok(step),
        Err(report) if is_version_unavailable(&report) => Ok(Step::Waiting(None)),
        Err(report) => Err(report),
    }
}

async fn record_prepared<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    unit: &Unit,
    key: KeyRef,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let (lease, unit, config, tx_deps) = (lease.clone(), unit.clone(), *config, deps.clone());
    let outcome = deps
        .transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, false, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(Err(step)),
                };
                let now = deps.key_ops_repository().now(conn).await?;
                mark_prepared(&deps, conn, &operation, &unit, key, now).await?;
                Ok(Ok(()))
            })
        })
        .await?;
    Ok(match outcome {
        Ok(()) => Step::Progressed,
        Err(step) => step,
    })
}

async fn mark_prepared<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    unit: &Unit,
    key: KeyRef,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    repository
        .update_unit(
            conn,
            unit.id,
            &UnitUpdate {
                stage: Some(UnitStage::Prepared),
                new_key: Some(key),
                ..Default::default()
            },
        )
        .await?;
    repository
        .set_operation_stage(conn, operation.id, "prepared", now)
        .await
}

/// L, S, S', PUB and SI: one control transaction each (SW1).
async fn switch_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    unit_id: i64,
    kind: SwitchKind,
    gate: Option<OffsetDateTime>,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let (lease, config, tx_deps) = (lease.clone(), *config, deps.clone());
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, true, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(step),
                };
                let repository = deps.key_ops_repository();
                let Some(unit) = repository.find_unit(conn, unit_id).await? else {
                    return Ok(Step::Progressed);
                };
                if unit.stage == UnitStage::Ended {
                    return Ok(Step::Progressed);
                }
                let plan =
                    switch_keys(&deps, conn, &operation, &[unit], kind, gate, &config).await?;
                if plan.too_early {
                    return Ok(Step::Waiting(gate));
                }
                finish_switch(&deps, conn, &plan).await?;
                let stage = match kind {
                    SwitchKind::Lock => "locked",
                    SwitchKind::PublishInstance => "published",
                    _ => "switched",
                };
                repository
                    .set_operation_stage(conn, operation.id, stage, plan.now)
                    .await?;
                complete_if_done(&deps, conn, &operation, plan.now).await?;
                Ok(Step::Progressed)
            })
        })
        .await
}

/// CM1: the operation is done in the transaction in which its last unit ended; the notification
/// (NO1) and the audit row (NO2) are written with it.
async fn complete_if_done<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let units = repository.units(conn, operation.id).await?;
    if units.is_empty() || units.iter().any(|unit| unit.stage != UnitStage::Ended) {
        return Ok(());
    }
    let mut results = Vec::new();
    for unit in &units {
        let old = repository.find_key(conn, &unit.old_key).await?;
        let new = match &unit.new_key {
            Some(key) => repository.find_key(conn, key).await?,
            None => None,
        };
        results.push(serde_json::json!({
            "target": unit.owner.target(),
            "outcome": unit.outcome.map(|outcome| outcome.as_str()),
            "old_key": old.map(|key| key.key_id_uri),
            "new_key": new.map(|key| key.key_id_uri),
            "switched_at": unit.switched_at,
            "revoke_after": unit.revoke_after,
            "counts": unit.counts,
        }));
    }
    let result = serde_json::json!({ "units": results });
    repository
        .complete_operation(conn, operation.id, Completion::Done, &result, now)
        .await?;
    deps.master_key_repository()
        .open_notification(
            conn,
            "key_rotation_finished",
            &operation.id.to_string(),
            Completion::Done.as_str(),
        )
        .await?;
    repository
        .record_event(
            conn,
            "rotation_finished",
            operation.initiator.as_str(),
            Some(operation.id),
            Completion::Done.as_str(),
            &result,
        )
        .await
}

/// CT1 and CT2 for the unit of a normal Profile rotation: when every Update is decided, or when the
/// deadline B_u has come and the rest is cut off, the counts are fixed and the switch is scheduled
/// two minutes after the last decision.
async fn settle_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    unit_id: i64,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let (lease, config, tx_deps) = (lease.clone(), *config, deps.clone());
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, false, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(step),
                };
                let repository = deps.key_ops_repository();
                let Some(unit) = repository.find_unit(conn, unit_id).await? else {
                    return Ok(Step::Progressed);
                };
                let batch = repository
                    .batches(conn, operation.id)
                    .await?
                    .into_iter()
                    .find(|batch| batch.id == unit.batch_id)
                    .ok_or_else(|| {
                        error_stack::Report::new(KernelError::Internal)
                            .attach_printable("the unit's batch is missing")
                    })?;
                if batch.stage != BatchStage::Locked {
                    return Ok(Step::Progressed);
                }
                // (3) SH: a mark that is being committed is waited for.
                repository
                    .owner_state(conn, &unit.owner, LockMode::Share)
                    .await?;
                let now = repository.now(conn).await?;
                let locked_at = batch.locked_at.unwrap_or(now);
                let deadline = batch.deadline.unwrap_or(now);
                let (b_u, reason) = match (&unit.frozen_b_u, &unit.frozen_reason) {
                    (Some(at), Some(reason)) => (*at, reason.clone()),
                    _ => {
                        let marked = repository
                            .find_key(conn, &unit.old_key)
                            .await?
                            .and_then(|key| key.undecryptable)
                            .map(|(at, _)| at)
                            .filter(|at| *at >= locked_at && *at < deadline);
                        match marked {
                            Some(at) => (at, "key_marked".to_string()),
                            None => (deadline, "key_rotation_cutoff".to_string()),
                        }
                    }
                };
                let job_counts = repository.unit_job_counts(conn, unit.id).await?;
                if job_counts.open > 0 {
                    if now < b_u {
                        return Ok(Step::Waiting(None));
                    }
                    repository
                        .cancel_unit_jobs(conn, unit.id, &reason, now)
                        .await?;
                }
                let outcomes = repository.unit_outcomes(conn, unit.id).await?;
                let counts = count_with_deadline(&outcomes, b_u, job_counts.total);
                let all_before = outcomes.iter().all(|outcome| outcome.decided_at < b_u);
                let settled_at = if job_counts.total == 0 {
                    locked_at
                } else if all_before {
                    outcomes
                        .iter()
                        .map(|outcome| outcome.decided_at)
                        .max()
                        .map_or(locked_at, |last| last.max(locked_at))
                } else {
                    b_u
                };
                repository
                    .update_unit(
                        conn,
                        unit.id,
                        &UnitUpdate {
                            frozen_b_u: Some((b_u, reason)),
                            settled_at: Some(settled_at),
                            counts: Some(serde_json::to_value(counts).map_err(|error| {
                                error_stack::Report::new(KernelError::Internal)
                                    .attach_printable(error.to_string())
                            })?),
                            ..Default::default()
                        },
                    )
                    .await?;
                repository
                    .update_batch(
                        conn,
                        unit.batch_id,
                        &BatchUpdate {
                            stage: Some(BatchStage::Settled),
                            settled_at: Some(settled_at),
                            switch_due: Some(settled_at + config.settle_margin),
                            ..Default::default()
                        },
                    )
                    .await?;
                repository
                    .set_operation_stage(conn, operation.id, "settled", now)
                    .await?;
                Ok(Step::Progressed)
            })
        })
        .await
}

/// CT1: the decisions before the deadline are counted as they were; what was decided after it (or
/// cancelled by it) is the cut-off. The parts add up to `total`.
fn count_with_deadline(
    outcomes: &[kernel::prelude::entity::DeliveryOutcomeRow],
    deadline: OffsetDateTime,
    total: i64,
) -> DeliveryCounts {
    let mut counts = DeliveryCounts {
        total,
        ..Default::default()
    };
    for outcome in outcomes {
        let reason = outcome.reason.as_str();
        if outcome.decided_at < deadline {
            match outcome.outcome.as_str() {
                "delivered" => counts.delivered += 1,
                "failed" => counts.failed += 1,
                _ => match reason {
                    "superseded" => counts.superseded += 1,
                    "operation_ended" => counts.operation_ended += 1,
                    _ => counts.deleted += 1,
                },
            }
        } else {
            match reason {
                "operation_ended" => counts.operation_ended += 1,
                "superseded" => counts.superseded += 1,
                _ => counts.cutoff += 1,
            }
        }
    }
    counts
}

/// CT3: the counts of an immediate rotation, read from the decisions each time (its Updates keep
/// being delivered after the operation ended).
pub(crate) async fn immediate_counts<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    unit: &Unit,
) -> error_stack::Result<serde_json::Value, KernelError> {
    let repository = deps.key_ops_repository();
    let total = unit
        .counts
        .get("total")
        .and_then(|total| total.as_i64())
        .unwrap_or(0);
    let no_inbox = unit
        .counts
        .get("no_inbox")
        .and_then(|value| value.as_i64())
        .unwrap_or(0);
    let outcomes = repository.unit_outcomes(conn, unit.id).await?;
    let mut counts = DeliveryCounts {
        total,
        no_inbox,
        ..Default::default()
    };
    for outcome in &outcomes {
        match (outcome.outcome.as_str(), outcome.reason.as_str()) {
            ("delivered", _) => counts.delivered += 1,
            ("failed", _) => counts.failed += 1,
            ("deleted", _) => counts.deleted += 1,
            (_, "superseded") => counts.superseded += 1,
            _ => counts.operation_ended += 1,
        }
    }
    counts.in_progress = (total - outcomes.len() as i64).max(0);
    serde_json::to_value(counts).map_err(|error| {
        error_stack::Report::new(KernelError::Internal).attach_printable(error.to_string())
    })
}

/// TX5: a retired key whose `revoke_after` has passed becomes revoked (owner row (3) and key rows
/// (4) first, the clock after, TM7).
pub async fn sweep_revocations<D: KeyRotating>(
    deps: &D,
    limit: i64,
) -> error_stack::Result<usize, KernelError> {
    let due = {
        let mut conn = deps.database_connection().connection().await?;
        let repository = deps.key_ops_repository();
        let now = repository.now(&mut conn).await?;
        repository
            .keys_due_for_revoke(&mut conn, now, limit)
            .await?
    };
    let mut revoked = 0;
    for key in due {
        let tx_deps = deps.clone();
        let done = deps
            .transaction_manager()
            .transaction(move |conn: &mut Conn<D>| {
                let deps = tx_deps;
                Box::pin(async move {
                    let repository = deps.key_ops_repository();
                    repository
                        .lock_owner_states(conn, std::slice::from_ref(&key.owner))
                        .await?;
                    let keys = repository
                        .owner_keys(conn, &key.owner, LockMode::Update)
                        .await?;
                    let now = repository.now(conn).await?;
                    let Some(current) = keys.into_iter().find(|current| current.key == key.key)
                    else {
                        return Ok(false);
                    };
                    if current.state() != KeyState::Retired
                        || current.revoke_after.is_none_or(|at| at > now)
                    {
                        return Ok(false);
                    }
                    repository
                        .transition_key(
                            conn,
                            &current.key,
                            current.revision,
                            KeyTransition::Revoke(now),
                        )
                        .await
                })
            })
            .await?;
        revoked += usize::from(done);
    }
    Ok(revoked)
}
