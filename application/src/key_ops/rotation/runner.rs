//! The runner of a rotation: the lease, the stages and the end (E1-R A5, A6, B8; E1-0 5.4).
//!
//! A runner takes the lease of an unfinished operation in a control transaction (it shuts a previous
//! runner out by `lease_epoch`), and every step that follows starts with the same check in its own
//! transaction: the lease is still its own, and this process may handle key material now (OB7). The
//! stages are idempotent, so a runner that takes over simply reads where the operation stands.

use super::switch::{finish_switch, switch_keys, SwitchKind};
use super::{Conn, KeyRotating, RotationConfig};
use crate::key_ops::observer::ALIVE_SECS;
use crate::key_ops::reencrypt::control::valid;
use crate::key_ops::write::{can_write_in, ensure_eligible, retry_key_write};
use kernel::interfaces::crypto::SigningKeyGenerator;
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    is_version_unavailable, BatchUpdate, InstanceIdentityRepository, KeyOpsRepository, LockMode,
    MasterKeyRepository, ProfileSigningKeyRepository, UnitUpdate,
};
use kernel::prelude::entity::{
    Batch, BatchStage, Completion, DeliveryCounts, InstanceOrigin, InstanceSigningKey,
    InstanceSigningKeyId, KeyLifecycle, KeyOwner, KeyRef, KeyState, KeyTransition, Operation,
    OperationKind, OperationMode, OperationState, ProfileSigningKey, SigningKeyId, Unit,
    UnitOutcome, UnitStage,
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
pub(crate) struct Lease {
    pub(crate) operation_id: i64,
    pub(crate) token: String,
    pub(crate) epoch: i64,
}

pub(crate) enum Step {
    Progressed,
    Waiting(Option<OffsetDateTime>),
    Lost,
    NotEligible,
}

pub(crate) fn random_token() -> String {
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
                let stages = lane_stages(&deps, conn, &operation, false).await?;
                if stages.hold_back() {
                    // E1-0 5.4: a process that can run no stage does not hold the operation. The
                    // lease it still owns is given up so that a process that can run it takes it.
                    if operation.lease_owner.as_deref() == Some(worker.as_str()) {
                        if let Some(held) = &operation.lease_token {
                            repository.release_lease(conn, operation_id, held).await?;
                        }
                    }
                    note_version_missing(&deps, conn, &operation).await?;
                    return Ok(Err(DriveOutcome::Waiting(None)));
                }
                if operation.interrupt_reason.as_deref() == Some(VERSION_MISSING) {
                    if stages.needs_write_version {
                        // Another stage can go on, the preparation still cannot: only a live
                        // process that sees W ends the interruption.
                        note_version_missing(&deps, conn, &operation).await?;
                    } else {
                        let now = repository.now(conn).await?;
                        repository
                            .set_interruption(conn, operation_id, None, &serde_json::json!([]), now)
                            .await?;
                    }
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

const VERSION_MISSING: &str = "version_missing";

/// What the lanes of an operation leave to this process (E1-0 5.4).
#[derive(Debug, Clone, Copy, Default)]
struct LaneStages {
    /// A lane waits to prepare a key and this process cannot use the write version W.
    needs_write_version: bool,
    /// A lane has a stage that can go on now.
    can_go_on: bool,
}

impl LaneStages {
    /// A preparation this process cannot do is left, and nothing else goes on: it must not hold
    /// the operation. Waiting for times only, with nothing to prepare, is not such a case.
    fn hold_back(self) -> bool {
        self.needs_write_version && !self.can_go_on
    }
}

/// Classifies the next action of both lanes. `tried` says that both lanes have just been tried
/// without progress, so a settlement that only trying can decide does not count as going on.
async fn lane_stages<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    tried: bool,
) -> error_stack::Result<LaneStages, KernelError> {
    let mut stages = LaneStages::default();
    if can_write_in(deps, conn).await? {
        stages.can_go_on = true;
        return Ok(stages);
    }
    let now = deps.key_ops_repository().now(conn).await?;
    for lane in [Lane::Profile, Lane::Instance] {
        let Some((batch, units)) = lane_batch_in(deps, conn, operation.id, lane).await? else {
            continue;
        };
        let Some(action) = choose_action(operation, &batch, &units) else {
            continue;
        };
        match action.readiness(now) {
            Readiness::Ready => stages.can_go_on = true,
            Readiness::NeedsProbe => stages.can_go_on |= !tried,
            Readiness::NeedsWriteVersion => stages.needs_write_version = true,
            Readiness::NotDue => {}
        }
    }
    Ok(stages)
}

/// The end of a drive in which no lane moved (E1-0 5.4): a runner that took the operation for a
/// stage it could run, and is left with a preparation it cannot do next to stages that only wait,
/// gives the lease up instead of renewing it on every drive.
async fn release_if_held_back<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
) -> error_stack::Result<(), KernelError> {
    let (lease, tx_deps) = (lease.clone(), deps.clone());
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                repository.lock_control(conn).await?;
                let Some(operation) = repository
                    .confirm_lease(conn, lease.operation_id, &lease.token, lease.epoch)
                    .await?
                else {
                    return Ok(());
                };
                if !deps
                    .master_key_repository()
                    .is_eligible(conn, deps.key_runtime().boot_id())
                    .await?
                {
                    return Ok(());
                }
                if lane_stages(&deps, conn, &operation, true)
                    .await?
                    .hold_back()
                {
                    repository
                        .release_lease(conn, lease.operation_id, &lease.token)
                        .await?;
                    note_version_missing(&deps, conn, &operation).await?;
                }
                Ok(())
            })
        })
        .await
}

/// E1-0 1.3 `version_missing`: no live process that took part in the current generation sees W, so
/// the operation is interrupted. It runs again once a process that sees W takes its lease, or at
/// once when such a process is alive (the next call of this function clears the interruption).
async fn note_version_missing<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
) -> error_stack::Result<(), KernelError> {
    let master = deps.master_key_repository();
    let repository = deps.key_ops_repository();
    let state = master.state(conn).await?;
    let Some(write_version) = state.write_version else {
        return Ok(());
    };
    let db_now = master.database_time(conn).await?;
    let holder = master
        .live_observations(conn, ALIVE_SECS)
        .await?
        .iter()
        .any(|observation| {
            valid(observation, db_now, state.gen)
                .is_some_and(|result| result.versions.contains(&write_version))
        });
    let now = repository.now(conn).await?;
    if holder {
        if operation.interrupt_reason.as_deref() == Some(VERSION_MISSING) {
            repository
                .set_interruption(conn, operation.id, None, &serde_json::json!([]), now)
                .await?;
        }
    } else {
        repository
            .set_interruption(
                conn,
                operation.id,
                Some(VERSION_MISSING),
                &serde_json::json!([]),
                now,
            )
            .await?;
    }
    Ok(())
}

/// The start of every step: the lease is still this runner's, and this process may handle key
/// material (OB7). Takes (2); a control step takes (1) before it.
pub(crate) async fn enter<D: KeyRotating>(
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

/// The next thing a lane does (E1-R BK1). A lane is one stream of batches: the Profile batches in
/// order, or the instance's own batch which runs next to them.
enum Action {
    /// The batch of a bulk rotation starts (TX1): reservations, `superseded`, `skipped_marked`.
    StartBatch(i64),
    /// P for every unit that has no key yet.
    Prepare(Vec<Unit>),
    /// L, S, S', PUB, SI or the rebuild switch for these units (one transaction).
    Switch(SwitchKind, Vec<i64>, Option<OffsetDateTime>),
    /// J_u of the locked units and J of the batch (CT1, CT2).
    Settle(i64),
}

/// Whether a chosen action can be carried out now (E1-0 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Readiness {
    /// It needs no key material and no time holds it back.
    Ready,
    /// P: it needs the write version W.
    NeedsWriteVersion,
    /// A switch whose time has not come. The switch itself decides again after (3) (TM1).
    NotDue,
    /// J_u and J: only trying tells whether a delivery is still open.
    NeedsProbe,
}

impl Action {
    fn readiness(&self, now: OffsetDateTime) -> Readiness {
        match self {
            Action::Prepare(_) => Readiness::NeedsWriteVersion,
            Action::Switch(_, _, Some(due)) if now < *due => Readiness::NotDue,
            Action::StartBatch(_) | Action::Switch(..) => Readiness::Ready,
            Action::Settle(_) => Readiness::NeedsProbe,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    Profile,
    Instance,
}

fn is_instance_batch(units: &[Unit]) -> bool {
    units
        .first()
        .is_some_and(|unit| matches!(unit.owner, KeyOwner::Instance))
}

fn choose_action(operation: &Operation, batch: &Batch, units: &[Unit]) -> Option<Action> {
    let open: Vec<&Unit> = units
        .iter()
        .filter(|unit| unit.stage != UnitStage::Ended)
        .collect();
    if open.is_empty() {
        return None;
    }
    let instance = is_instance_batch(units);
    let normal = operation.mode == OperationMode::Normal;
    if operation.kind == OperationKind::Bulk && !instance && batch.stage == BatchStage::Pending {
        return Some(Action::StartBatch(batch.id));
    }
    let pending: Vec<Unit> = open
        .iter()
        .filter(|unit| unit.stage == UnitStage::Pending)
        .map(|unit| (*unit).clone())
        .collect();
    if !pending.is_empty() {
        return Some(Action::Prepare(pending));
    }
    let ids = |stage: UnitStage| -> Vec<i64> {
        open.iter()
            .filter(|unit| unit.stage == stage)
            .map(|unit| unit.id)
            .collect()
    };
    let prepared = ids(UnitStage::Prepared);
    if !prepared.is_empty() {
        let kind = match (operation.kind, instance, normal) {
            (OperationKind::Rebuild, _, _) => SwitchKind::Rebuild,
            (_, false, true) => SwitchKind::Lock,
            (_, false, false) => SwitchKind::SwitchNow,
            (_, true, true) => SwitchKind::PublishInstance,
            (_, true, false) => SwitchKind::SwitchInstance,
        };
        return Some(Action::Switch(kind, prepared, None));
    }
    let locked = ids(UnitStage::Locked);
    if !locked.is_empty() {
        return match batch.stage {
            BatchStage::Settled => Some(Action::Switch(
                SwitchKind::SwitchLocked,
                locked,
                batch.switch_due,
            )),
            _ => Some(Action::Settle(batch.id)),
        };
    }
    let published = ids(UnitStage::Published);
    if !published.is_empty() {
        return Some(Action::Switch(
            SwitchKind::SwitchInstance,
            published,
            batch.switch_due,
        ));
    }
    None
}

/// The batch each lane works on now, with its units: the first Profile batch that has not finished
/// (the next one starts only when the one before it has finished) and the instance's batch.
async fn lane_batch<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    lane: Lane,
) -> error_stack::Result<Option<(Batch, Vec<Unit>)>, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    lane_batch_in(deps, &mut conn, operation_id, lane).await
}

async fn lane_batch_in<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation_id: i64,
    lane: Lane,
) -> error_stack::Result<Option<(Batch, Vec<Unit>)>, KernelError> {
    let repository = deps.key_ops_repository();
    let batches = repository.batches(conn, operation_id).await?;
    let candidate = match lane {
        Lane::Profile => batches
            .into_iter()
            .find(|batch| batch.stage != BatchStage::Finished),
        Lane::Instance => batches
            .into_iter()
            .next_back()
            .filter(|batch| batch.stage != BatchStage::Finished),
    };
    let Some(batch) = candidate else {
        return Ok(None);
    };
    let units = repository.batch_units(conn, batch.id).await?;
    if is_instance_batch(&units) != (lane == Lane::Instance) {
        return Ok(None);
    }
    Ok(Some((batch, units)))
}

/// How many passes over the lanes one call makes at most.
const MAX_PASSES: usize = 4096;

/// Runs the operation as far as it can go now. The Profile lane and the instance lane each take one
/// step per pass, so the instance part never waits for a Profile batch (and the other way round).
pub async fn drive_operation<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<DriveOutcome, KernelError> {
    let kind = {
        let mut conn = deps.database_connection().connection().await?;
        deps.key_ops_repository()
            .find_operation(&mut conn, operation_id, LockMode::None)
            .await?
            .map(|operation| operation.kind)
    };
    if kind == Some(OperationKind::Reencrypt) {
        return crate::key_ops::reencrypt::runner::drive_reencrypt(
            deps,
            operation_id,
            worker,
            config,
        )
        .await;
    }
    let lease = match acquire_lease(deps, operation_id, worker, config).await? {
        Ok(lease) => lease,
        Err(outcome) => return Ok(outcome),
    };
    for _ in 0..MAX_PASSES {
        let mut progressed = false;
        let mut waiting: Option<Option<OffsetDateTime>> = None;
        for lane in [Lane::Profile, Lane::Instance] {
            let operation = {
                let mut conn = deps.database_connection().connection().await?;
                deps.key_ops_repository()
                    .find_operation(&mut conn, operation_id, LockMode::None)
                    .await?
            };
            let Some(operation) = operation else {
                return Ok(DriveOutcome::Finished);
            };
            if operation.state == OperationState::Completed {
                return Ok(DriveOutcome::Finished);
            }
            let Some((batch, units)) = lane_batch(deps, operation_id, lane).await? else {
                continue;
            };
            let Some(action) = choose_action(&operation, &batch, &units) else {
                continue;
            };
            let step = match action {
                Action::StartBatch(batch_id) => {
                    start_batch_step(deps, &lease, batch_id, config).await?
                }
                Action::Prepare(units) => prepare_units(deps, &lease, units, config).await?,
                Action::Switch(kind, ids, gate) => {
                    switch_step(deps, &lease, &ids, kind, gate, config).await?
                }
                Action::Settle(batch_id) => settle_step(deps, &lease, batch_id, config).await?,
            };
            match step {
                Step::Progressed => progressed = true,
                Step::Waiting(at) => {
                    waiting = Some(match (waiting, at) {
                        (None, at) => at,
                        (Some(None), _) | (Some(_), None) => None,
                        (Some(Some(first)), Some(second)) => Some(first.min(second)),
                    });
                }
                Step::Lost => return Ok(DriveOutcome::Lost),
                Step::NotEligible => return Ok(DriveOutcome::NotEligible),
            }
        }
        if !progressed {
            release_if_held_back(deps, &lease).await?;
            return Ok(DriveOutcome::Waiting(waiting.unwrap_or(None)));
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

/// P for the units of a batch: every unit is prepared on its own (EP2), in parallel. The work
/// itself runs in the key pool, so the pool's capacity is the limit of the parallelism, not the size
/// of the batch (E1-0 1.6).
async fn prepare_units<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    units: Vec<Unit>,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    if let [unit] = units.as_slice() {
        return prepare_step(deps, lease, unit, config).await;
    }
    let mut tasks = tokio::task::JoinSet::new();
    for unit in units {
        let (deps, lease, config) = (deps.clone(), lease.clone(), *config);
        tasks.spawn(async move { prepare_step(&deps, &lease, &unit, &config).await });
    }
    let mut result = Step::Progressed;
    let mut failure = None;
    while let Some(joined) = tasks.join_next().await {
        let step = match joined {
            Ok(Ok(step)) => step,
            Ok(Err(report)) => {
                failure.get_or_insert(report);
                continue;
            }
            Err(error) => {
                failure.get_or_insert(
                    error_stack::Report::new(KernelError::Internal)
                        .attach_printable(format!("a prepare task failed: {error}")),
                );
                continue;
            }
        };
        result = match (result, step) {
            (Step::Lost, _) | (_, Step::Lost) => Step::Lost,
            (Step::NotEligible, _) | (_, Step::NotEligible) => Step::NotEligible,
            (Step::Waiting(at), _) | (_, Step::Waiting(at)) => Step::Waiting(at),
            (Step::Progressed, Step::Progressed) => Step::Progressed,
        };
    }
    match failure {
        Some(report) => Err(report),
        None => Ok(result),
    }
}

/// P: generates the new key outside any transaction (key slot) under the write version and stores
/// it prepared (EP2). A key already stored under the planned opaque is used as it is.
pub(crate) async fn prepare_step<D: KeyRotating>(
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
                                let key_id_uri = super::planned_profile_key_id_uri(
                                    &deps,
                                    conn,
                                    profile,
                                    &unit.old_key,
                                    &unit.planned_opaque,
                                )
                                .await?;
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
    if operation.kind == OperationKind::Reencrypt {
        return Ok(());
    }
    repository
        .set_operation_stage(conn, operation.id, "prepared", now)
        .await
}

/// L, S, S', PUB, SI and the rebuild switch: one control transaction for all the units given (SW1).
/// A unit that has ended meanwhile is left out.
pub(crate) async fn switch_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    unit_ids: &[i64],
    kind: SwitchKind,
    gate: Option<OffsetDateTime>,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let (lease, config, tx_deps, unit_ids) =
        (lease.clone(), *config, deps.clone(), unit_ids.to_vec());
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let deps = tx_deps;
            let unit_ids = unit_ids.clone();
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, true, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(step),
                };
                let repository = deps.key_ops_repository();
                let mut units = Vec::new();
                for id in &unit_ids {
                    if let Some(unit) = repository.find_unit(conn, *id).await? {
                        if unit.stage != UnitStage::Ended {
                            units.push(unit);
                        }
                    }
                }
                if units.is_empty() {
                    return Ok(Step::Progressed);
                }
                let plan =
                    switch_keys(&deps, conn, &operation, &units, kind, gate, &config).await?;
                if plan.too_early {
                    return Ok(Step::Waiting(gate));
                }
                finish_switch(&deps, conn, &plan).await?;
                if operation.kind == OperationKind::Reencrypt {
                    crate::key_ops::reencrypt::resolve_requests(&deps, conn, &units, plan.now)
                        .await?;
                    return Ok(Step::Progressed);
                }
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

/// The start of a batch of a bulk rotation (E1-R BK1, 0-2.3), one control transaction: a unit whose
/// key is not the active key of its owner any more, or whose target is reserved by an operation
/// that came first, is `superseded`; a marked key is `skipped_marked` (no new key, no reservation);
/// every other unit takes its reservation. A batch whose units all ended here ends here.
async fn start_batch_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    batch_id: i64,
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
                let batches = repository.batches(conn, operation.id).await?;
                let Some(batch) = batches.into_iter().find(|batch| batch.id == batch_id) else {
                    return Ok(Step::Progressed);
                };
                if batch.stage != BatchStage::Pending {
                    return Ok(Step::Progressed);
                }
                let now = repository.now(conn).await?;
                let units = repository.batch_units(conn, batch_id).await?;
                let mut reserved = 0usize;
                for unit in &units {
                    if unit.stage == UnitStage::Ended {
                        continue;
                    }
                    let keys = repository
                        .owner_keys(conn, &unit.owner, LockMode::None)
                        .await?;
                    let active = keys.iter().find(|key| {
                        key.state() == KeyState::Active
                            && key.scheme == kernel::prelude::entity::DEFAULT_KEY_SCHEME
                    });
                    let target = unit.owner.target();
                    let outcome = match active {
                        Some(active) if active.key == unit.old_key => {
                            if repository.target_holder(conn, &target).await?.is_some() {
                                Some(UnitOutcome::Superseded)
                            } else if active.is_marked() {
                                Some(UnitOutcome::SkippedMarked)
                            } else {
                                None
                            }
                        }
                        _ => Some(UnitOutcome::Superseded),
                    };
                    match outcome {
                        Some(outcome) => {
                            repository
                                .update_unit(
                                    conn,
                                    unit.id,
                                    &UnitUpdate {
                                        stage: Some(UnitStage::Ended),
                                        outcome: Some(outcome),
                                        ended_at: Some(now),
                                        ..Default::default()
                                    },
                                )
                                .await?;
                        }
                        None => {
                            if !repository
                                .acquire_target(
                                    conn,
                                    operation.id,
                                    "operation",
                                    &target,
                                    Some(unit.id),
                                    now,
                                )
                                .await?
                            {
                                return Err(error_stack::Report::new(KernelError::Concurrency)
                                    .attach_printable(
                                        "a target was reserved while the control lock was held",
                                    ));
                            }
                            reserved += 1;
                        }
                    }
                }
                repository
                    .update_batch(
                        conn,
                        batch_id,
                        &BatchUpdate {
                            stage: Some(if reserved == 0 {
                                BatchStage::Finished
                            } else {
                                BatchStage::Preparing
                            }),
                            finished_at: (reserved == 0).then_some(now),
                            ..Default::default()
                        },
                    )
                    .await?;
                repository
                    .set_operation_stage(conn, operation.id, "preparing", now)
                    .await?;
                complete_if_done(&deps, conn, &operation, now).await?;
                Ok(Step::Progressed)
            })
        })
        .await
}

/// CM1: the operation is done in the first transaction in which no unit is left (a single rotation
/// ends with its unit, a bulk one with the last unit of the last batch or of the instance, a bulk
/// one without work already in its start transaction); NO1 and NO2 are written with it. A rebuild
/// writes NO2 only: it has no notification of its own (E1-R CM1 names none).
pub(crate) async fn complete_if_done<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    if repository.unfinished_unit_count(conn, operation.id).await? > 0 {
        return Ok(());
    }
    let result = if operation.kind == OperationKind::Bulk {
        let outcomes: serde_json::Map<String, serde_json::Value> = repository
            .unit_outcome_counts(conn, operation.id)
            .await?
            .into_iter()
            .map(|(outcome, count)| (outcome, serde_json::Value::from(count)))
            .collect();
        serde_json::json!({ "outcomes": outcomes })
    } else {
        let mut results = Vec::new();
        for unit in &repository.units(conn, operation.id).await? {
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
        serde_json::json!({ "units": results })
    };
    repository
        .complete_operation(conn, operation.id, Completion::Done, &result, now)
        .await?;
    if operation.kind != OperationKind::Rebuild {
        deps.master_key_repository()
            .open_notification(
                conn,
                "key_rotation_finished",
                &operation.id.to_string(),
                Completion::Done.as_str(),
            )
            .await?;
    }
    repository
        .record_event(
            conn,
            if operation.kind == OperationKind::Rebuild {
                "rebuild_finished"
            } else {
                "rotation_finished"
            },
            operation.initiator.as_str(),
            Some(operation.id),
            Completion::Done.as_str(),
            &result,
        )
        .await
}

/// CT1 and CT2 for the locked units of a batch of a normal Profile rotation. J_u: when every Update
/// of a unit is decided, or when its deadline B_u has come and the rest is cut off, the counts of the
/// unit are fixed. J: when every locked unit of the batch has its counts, the switch is scheduled two
/// minutes after the last of them. The owners' rows are taken (3) shared first, in ascending order,
/// and the clock is read after them (TM3).
async fn settle_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    batch_id: i64,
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
                let batch = repository
                    .batches(conn, operation.id)
                    .await?
                    .into_iter()
                    .find(|batch| batch.id == batch_id)
                    .ok_or_else(|| {
                        error_stack::Report::new(KernelError::Internal)
                            .attach_printable("the unit's batch is missing")
                    })?;
                if batch.stage != BatchStage::Locked {
                    return Ok(Step::Progressed);
                }
                let mut locked: Vec<Unit> = repository
                    .batch_units(conn, batch_id)
                    .await?
                    .into_iter()
                    .filter(|unit| unit.stage == UnitStage::Locked)
                    .collect();
                locked.sort_by_key(|unit| unit.owner.id());
                // (3) SH: a mark that is being committed is waited for.
                for unit in &locked {
                    repository
                        .owner_state(conn, &unit.owner, LockMode::Share)
                        .await?;
                }
                let now = repository.now(conn).await?;
                let locked_at = batch.locked_at.unwrap_or(now);
                let deadline = batch.deadline.unwrap_or(now);
                let mut settled_times = Vec::new();
                let mut open = false;
                for unit in &locked {
                    if let Some(at) = unit.settled_at {
                        settled_times.push(at);
                        continue;
                    }
                    match settle_unit(conn, &deps, unit, locked_at, deadline, now).await? {
                        Some(at) => settled_times.push(at),
                        None => open = true,
                    }
                }
                if open {
                    return Ok(Step::Waiting(None));
                }
                let settled_at = settled_times.into_iter().max().unwrap_or(locked_at);
                repository
                    .update_batch(
                        conn,
                        batch_id,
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

/// J_u of one locked unit. `None` when its Updates are not all decided and B_u has not come.
pub(crate) async fn settle_unit<D: KeyRotating>(
    conn: &mut Conn<D>,
    deps: &D,
    unit: &Unit,
    locked_at: OffsetDateTime,
    deadline: OffsetDateTime,
    now: OffsetDateTime,
) -> error_stack::Result<Option<OffsetDateTime>, KernelError> {
    let repository = deps.key_ops_repository();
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
            return Ok(None);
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
    Ok(Some(settled_at))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stage_is_ready_only_when_neither_time_nor_key_material_holds_it_back() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::DAY;
        let switch = |kind, due| Action::Switch(kind, vec![1], due);
        let cases = [
            (Action::StartBatch(1), Readiness::Ready),
            (Action::Prepare(Vec::new()), Readiness::NeedsWriteVersion),
            (Action::Settle(1), Readiness::NeedsProbe),
            (switch(SwitchKind::Lock, None), Readiness::Ready),
            (
                switch(SwitchKind::SwitchLocked, Some(now + time::Duration::SECOND)),
                Readiness::NotDue,
            ),
            (
                switch(
                    SwitchKind::SwitchInstance,
                    Some(now + time::Duration::SECOND),
                ),
                Readiness::NotDue,
            ),
            (
                switch(SwitchKind::SwitchLocked, Some(now)),
                Readiness::Ready,
            ),
            (
                switch(
                    SwitchKind::SwitchInstance,
                    Some(now - time::Duration::SECOND),
                ),
                Readiness::Ready,
            ),
        ];
        for (index, (action, expected)) in cases.into_iter().enumerate() {
            assert_eq!(action.readiness(now), expected, "case {index}");
        }
    }
}
