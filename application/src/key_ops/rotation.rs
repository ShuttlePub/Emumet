//! Rotation of the key of one owner: a Profile (normal or immediate) or the instance (E1-R A2 to A6,
//! E1-0 2.2, 5.1, 5.2). The unit of work is one owner's key; a single rotation is a batch of one unit.
//!
//! [`preview_rotation`] and [`start_rotation`] are the entrance (EN1: digest, mark, then the
//! composition rules R3, R5, R6, R7). The runner ([`runner`]) then carries the operation through its
//! stages under a lease; every change of keys, locks and generations happens in [`switch`], the one
//! transaction part that follows the lock order of E1-0 1.5.

pub mod bulk;
pub mod declare;
pub mod rebuild;
pub mod runner;
pub mod switch;
pub mod worker;

use super::signing::KeySigning;
use super::write::can_write_in;
use kernel::interfaces::config::DependOnPublicBaseUrl;
use kernel::interfaces::crypto::DependOnSigningKeyGenerator;
use kernel::interfaces::database::{
    DatabaseConnection, DependOnDatabaseConnection, TransactionManager,
};
use kernel::interfaces::read_model::{DependOnProfileQuery, ProfileQuery};
use kernel::interfaces::repository::{
    DependOnImageRepository, DependOnProfileRelationshipLock, KeyOpsRepository, LockMode,
    MasterKeyRepository,
};
use kernel::prelude::entity::{
    Initiator, InstanceSigningKeyId, KeyOpaque, KeyOwner, KeyRecord, KeyRef, KeyState,
    NewOperation, NewUnit, Operation, OperationClass, OperationKind, OperationMode, OperationState,
    ProfileId, Unit, DEFAULT_KEY_SCHEME,
};
use kernel::KernelError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

pub(crate) type Conn<D> =
    <<D as DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection;

/// What a rotation needs of a dependency module (nothing to write by hand).
pub trait KeyRotating:
    KeySigning
    + DependOnSigningKeyGenerator
    + DependOnPublicBaseUrl
    + DependOnProfileQuery
    + DependOnImageRepository
    + DependOnProfileRelationshipLock
{
}

impl<T> KeyRotating for T where
    T: KeySigning
        + DependOnSigningKeyGenerator
        + DependOnPublicBaseUrl
        + DependOnProfileQuery
        + DependOnImageRepository
        + DependOnProfileRelationshipLock
{
}

/// The durations of a rotation (E1-0 D148). Tests move the clock instead of changing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationConfig {
    /// How long the owner stays locked at most (D).
    pub lock_deadline: Duration,
    /// The pause between the last delivery decision and the switch.
    pub settle_margin: Duration,
    /// How long a retired key stays published before it is revoked.
    pub revoke_after: Duration,
    /// How long an instance key is published before it signs.
    pub instance_publish_wait: Duration,
    /// How long a runner's lease lasts.
    pub lease: Duration,
    /// How many Profile keys one batch of a bulk rotation (or a rebuild) holds (E1-0 D148).
    pub batch_size: usize,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            lock_deadline: Duration::minutes(30),
            settle_margin: Duration::minutes(2),
            revoke_after: Duration::hours(24),
            instance_publish_wait: Duration::minutes(15),
            lease: Duration::seconds(30),
            batch_size: 50,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationTarget {
    Profile(ProfileId),
    Instance,
}

impl RotationTarget {
    pub fn owner(&self) -> KeyOwner {
        match self {
            Self::Profile(id) => KeyOwner::Profile(id.clone()),
            Self::Instance => KeyOwner::Instance,
        }
    }

    pub fn kind(&self) -> OperationKind {
        match self {
            Self::Profile(_) => OperationKind::RotateProfile,
            Self::Instance => OperationKind::RotateInstance,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RotationRequest {
    pub target: RotationTarget,
    pub mode: OperationMode,
    pub initiator: Initiator,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RotationPreview {
    pub target: String,
    pub mode: &'static str,
    pub digest: String,
    pub planned_opaque: String,
    pub old_key_id_uri: String,
    pub planned_key_id_uri: String,
    /// Inboxes the Update of a Profile goes to (E1-R UP1).
    pub destinations: i64,
    pub no_inbox: i64,
    /// The longest the rotation can take before the new key signs, in minutes (E1-R OUT).
    pub max_wait_minutes: i64,
}

#[derive(Debug, Clone)]
pub struct StartRequest {
    pub rotation: RotationRequest,
    pub planned_opaque: String,
    pub expected_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusyInfo {
    pub target: String,
    pub holder: i64,
    pub retry_after: Option<OffsetDateTime>,
    pub takeover_waiting: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartOutcome {
    Started {
        operation_id: i64,
    },
    /// R4: the rebuild was accepted as requests of the running re-encryption (E1-0 2.2).
    Requested {
        operation_id: i64,
        request_ids: Vec<i64>,
    },
    /// What the confirmation showed is not what is there now (E1-0 C-09).
    StateChanged,
    PreconditionFailed(String),
    /// An emergency rotation cannot start: this process cannot write under the current version.
    VersionUnavailable,
    Busy(BusyInfo),
}

struct Snapshot {
    owner_gen: i64,
    master_gen: i64,
    active: KeyRecord,
    operations: Vec<i64>,
}

fn precondition(message: &str) -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Rejected).attach_printable(message.to_string())
}

fn active_key(keys: &[KeyRecord]) -> Option<&KeyRecord> {
    keys.iter()
        .find(|key| key.state() == KeyState::Active && key.scheme == DEFAULT_KEY_SCHEME)
}

async fn read_snapshot<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    owner: &KeyOwner,
) -> error_stack::Result<Result<Snapshot, String>, KernelError> {
    let repository = deps.key_ops_repository();
    let keys = repository.owner_keys(conn, owner, LockMode::None).await?;
    let Some(active) = active_key(&keys).cloned() else {
        return Ok(Err("the owner has no active key".to_string()));
    };
    let owner_gen = repository
        .owner_state(conn, owner, LockMode::None)
        .await?
        .map_or(0, |state| state.gen);
    let master_gen = deps.master_key_repository().state(conn).await?.gen;
    let operations = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    Ok(Ok(Snapshot {
        owner_gen,
        master_gen,
        active,
        operations,
    }))
}

fn digest_of(request: &RotationRequest, planned_opaque: &str, snapshot: &Snapshot) -> String {
    let mut hash = Sha256::new();
    hash.update(format!(
        "rotation|{}|{}|{}|{}|{}|{}|{}|{:?}",
        request.target.kind().as_str(),
        request.mode.as_str(),
        planned_opaque,
        snapshot.active.key.text(),
        snapshot.active.revision,
        snapshot.owner_gen,
        snapshot.master_gen,
        snapshot.operations,
    ));
    format!("{:x}", hash.finalize())
}

/// A planned opaque that is valid for the target: a Profile key id carries a random opaque, an
/// instance key id is 32 hex characters.
pub fn new_planned_opaque(target: &RotationTarget) -> String {
    match target {
        RotationTarget::Profile(_) => KeyOpaque::generate().as_str().to_string(),
        RotationTarget::Instance => InstanceSigningKeyId::generate().as_str().to_string(),
    }
}

/// The `keyId` the new key will have.
pub(crate) async fn planned_key_id_uri<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    target: &RotationTarget,
    planned_opaque: &str,
) -> error_stack::Result<String, KernelError> {
    match target {
        RotationTarget::Profile(id) => {
            let profile = deps
                .profile_query()
                .find_by_id(conn, id)
                .await?
                .ok_or_else(|| {
                    error_stack::Report::new(KernelError::NotFound)
                        .attach_printable("no such Profile")
                })?;
            let opaque = KeyOpaque::parse(planned_opaque)?;
            Ok(kernel::activitypub::ActorUrlBuilder::for_profile(
                deps.public_base_url().as_str(),
                profile.nanoid().as_ref(),
            )
            .key_id(&opaque))
        }
        RotationTarget::Instance => {
            let origin =
                kernel::prelude::entity::InstanceOrigin::parse(deps.public_base_url().as_str())?;
            Ok(origin.key_id_uri(&InstanceSigningKeyId::parse(planned_opaque)?))
        }
    }
}

/// The `keyId` a new key of a Profile will have. A Profile that has no row any more (its keys
/// survive it) keeps the actor id of its old key.
pub(crate) async fn planned_profile_key_id_uri<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    profile: &ProfileId,
    old_key: &KeyRef,
    planned_opaque: &str,
) -> error_stack::Result<String, KernelError> {
    let opaque = KeyOpaque::parse(planned_opaque)?;
    if let Some(projection) = deps.profile_query().find_by_id(conn, profile).await? {
        return Ok(kernel::activitypub::ActorUrlBuilder::for_profile(
            deps.public_base_url().as_str(),
            projection.nanoid().as_ref(),
        )
        .key_id(&opaque));
    }
    let old = deps
        .key_ops_repository()
        .find_key(conn, old_key)
        .await?
        .ok_or_else(|| {
            error_stack::Report::new(KernelError::NotFound).attach_printable("no such key")
        })?;
    let (actor, _) = old.key_id_uri.rsplit_once('#').ok_or_else(|| {
        error_stack::Report::new(KernelError::Internal)
            .attach_printable("the key id has no fragment")
    })?;
    Ok(format!("{actor}#key-{opaque}"))
}

/// What the confirmation screen shows and the digest that the start must still match (E1-0 5.2).
/// Fails with `Rejected` when the owner has no active key.
pub async fn preview_rotation<D: KeyRotating>(
    deps: &D,
    request: &RotationRequest,
    config: &RotationConfig,
) -> error_stack::Result<RotationPreview, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let owner = request.target.owner();
    let snapshot = read_snapshot(deps, &mut conn, &owner)
        .await?
        .map_err(|message| precondition(&message))?;
    let planned_opaque = new_planned_opaque(&request.target);
    let planned = planned_key_id_uri(deps, &mut conn, &request.target, &planned_opaque).await?;
    let (destinations, no_inbox) = match &request.target {
        RotationTarget::Profile(id) => {
            let (inboxes, no_inbox) = deps
                .key_ops_repository()
                .update_destinations(&mut conn, id)
                .await?;
            (inboxes.len() as i64, no_inbox)
        }
        RotationTarget::Instance => (0, 0),
    };
    let max_wait_minutes = match (&request.target, request.mode) {
        (_, OperationMode::Immediate) => 0,
        (RotationTarget::Profile(_), OperationMode::Normal) => {
            (config.lock_deadline + config.settle_margin).whole_minutes()
        }
        (RotationTarget::Instance, OperationMode::Normal) => {
            config.instance_publish_wait.whole_minutes()
        }
    };
    Ok(RotationPreview {
        target: owner.target(),
        mode: request.mode.as_str(),
        digest: digest_of(request, &planned_opaque, &snapshot),
        planned_opaque,
        old_key_id_uri: snapshot.active.key_id_uri.clone(),
        planned_key_id_uri: planned,
        destinations,
        no_inbox,
        max_wait_minutes,
    })
}

/// Starts a rotation (E1-0 5.1 step 3, EN1): digest, mark, then R3, R5, R6 and R7. The operation, its
/// batch, its unit and the reservation of the owner are written in one control transaction.
pub async fn start_rotation<D: KeyRotating>(
    deps: &D,
    request: &StartRequest,
) -> error_stack::Result<StartOutcome, KernelError> {
    let class = OperationClass::of(request.rotation.target.kind(), request.rotation.mode);
    let worker = deps.clone();
    let request = request.clone();
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            Box::pin(async move { start_in_transaction(&worker, conn, &request, class).await })
        })
        .await
}

async fn start_in_transaction<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    request: &StartRequest,
    class: OperationClass,
) -> error_stack::Result<StartOutcome, KernelError> {
    let repository = deps.key_ops_repository();
    repository.lock_control(conn).await?;
    let owner = request.rotation.target.owner();
    let snapshot = match read_snapshot(deps, conn, &owner).await? {
        Ok(snapshot) => snapshot,
        Err(message) => return Ok(StartOutcome::PreconditionFailed(message)),
    };
    // (1) the confirmation still describes what is there.
    if digest_of(&request.rotation, &request.planned_opaque, &snapshot) != request.expected_digest {
        return Ok(StartOutcome::StateChanged);
    }
    // (2) an old key that carries a mark is rebuilt, not rotated (C-27).
    if snapshot.active.is_marked() {
        return Ok(StartOutcome::PreconditionFailed(
            "the active key is marked undecryptable: rebuild it".to_string(),
        ));
    }
    // (3) R3: a target that is reserved is busy, whoever came first.
    if let Some(holder) = repository.target_holder(conn, &owner.target()).await? {
        return Ok(StartOutcome::Busy(
            busy_info(deps, conn, &owner, holder).await?,
        ));
    }
    // R5: one primary operation at a time.
    if class == OperationClass::Primary {
        if let Some(primary) = repository
            .unfinished_operations(conn)
            .await?
            .into_iter()
            .find(|operation| operation.class == OperationClass::Primary)
        {
            return Ok(StartOutcome::Busy(
                busy_info(deps, conn, &owner, primary.id).await?,
            ));
        }
    }
    // R6: an emergency rotation writes a key at once, so this process must be able to (after R3 and
    // R5, E1-0 2.2).
    if class == OperationClass::Emergency && !can_write_in(deps, conn).await? {
        return Ok(StartOutcome::VersionUnavailable);
    }
    // R7: start.
    let now = repository.now(conn).await?;
    let operation = repository
        .insert_operation(
            conn,
            &NewOperation {
                kind: request.rotation.target.kind(),
                mode: request.rotation.mode,
                initiator: request.rotation.initiator,
                reason: request.rotation.reason.clone(),
                stage: "preparing".to_string(),
                phase: None,
                write_version: None,
            },
            now,
        )
        .await?;
    let batch = repository.insert_batch(conn, operation.id, 1).await?;
    repository
        .update_batch(
            conn,
            batch.id,
            &kernel::interfaces::repository::BatchUpdate {
                stage: Some(kernel::prelude::entity::BatchStage::Preparing),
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
                owner: owner.clone(),
                old_key: snapshot.active.key.clone(),
                old_key_revision: snapshot.active.revision,
                planned_opaque: request.planned_opaque.clone(),
            },
        )
        .await?;
    if !repository
        .acquire_target(
            conn,
            operation.id,
            "operation",
            &owner.target(),
            Some(unit.id),
            now,
        )
        .await?
    {
        return Err(error_stack::Report::new(KernelError::Concurrency)
            .attach_printable("the target was reserved while the control lock was held"));
    }
    repository
        .record_event(
            conn,
            "rotation_started",
            request.rotation.initiator.as_str(),
            Some(operation.id),
            &request.rotation.reason,
            &serde_json::json!({
                "target": owner.target(),
                "mode": request.rotation.mode.as_str(),
                "digest": request.expected_digest,
                "old_key": snapshot.active.key_id_uri,
            }),
        )
        .await?;
    Ok(StartOutcome::Started {
        operation_id: operation.id,
    })
}

pub(crate) async fn busy_info<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    owner: &KeyOwner,
    holder: i64,
) -> error_stack::Result<BusyInfo, KernelError> {
    let repository = deps.key_ops_repository();
    let operation = repository
        .find_operation(conn, holder, LockMode::None)
        .await?;
    let now = repository.now(conn).await?;
    let takeover_waiting = operation.as_ref().is_some_and(|operation| {
        operation.state != OperationState::Completed
            && operation
                .lease_expires_at
                .is_none_or(|expires| expires <= now)
    });
    let unit_batch = repository
        .units(conn, holder)
        .await?
        .into_iter()
        .find(|unit| unit.owner == *owner)
        .map(|unit| unit.batch_id);
    let switch_due = repository
        .batches(conn, holder)
        .await?
        .into_iter()
        .find(|batch| Some(batch.id) == unit_batch)
        .and_then(|batch| batch.switch_due);
    let locked = repository
        .owner_state(conn, owner, LockMode::None)
        .await?
        .filter(|state| state.lock_op_id == Some(holder));
    let retry_after = match (switch_due, locked) {
        (Some(due), _) => Some(due),
        (None, Some(state)) => state
            .lock_deadline
            .map(|deadline| deadline + Duration::minutes(2)),
        (None, None) => None,
    };
    Ok(BusyInfo {
        target: owner.target(),
        holder,
        retry_after,
        takeover_waiting,
    })
}

/// One row of `status()`: an unfinished operation (E1-0 5.1 step 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationSummary {
    pub id: i64,
    pub kind: &'static str,
    pub mode: &'static str,
    pub class: &'static str,
    pub state: &'static str,
    pub stage: String,
    pub interrupt_reason: Option<String>,
}

pub async fn rotation_status<D: KeyRotating>(
    deps: &D,
) -> error_stack::Result<Vec<OperationSummary>, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    Ok(deps
        .key_ops_repository()
        .unfinished_operations(&mut conn)
        .await?
        .into_iter()
        .map(|operation: Operation| OperationSummary {
            id: operation.id,
            kind: operation.kind.as_str(),
            mode: operation.mode.as_str(),
            class: operation.class.as_str(),
            state: operation.state.as_str(),
            stage: operation.stage,
            interrupt_reason: operation.interrupt_reason,
        })
        .collect())
}

/// The outcome of one unit, as `result(op_id)` shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnitResult {
    pub target: String,
    pub stage: &'static str,
    pub outcome: Option<&'static str>,
    pub old_key: String,
    pub new_key: Option<String>,
    pub switched_at: Option<OffsetDateTime>,
    pub revoke_after: Option<OffsetDateTime>,
    pub counts: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RotationResult {
    pub id: i64,
    pub kind: &'static str,
    pub mode: &'static str,
    pub state: &'static str,
    pub completion: Option<&'static str>,
    pub stage: String,
    pub locked_at: Option<OffsetDateTime>,
    pub deadline: Option<OffsetDateTime>,
    pub switch_due: Option<OffsetDateTime>,
    pub units: Vec<UnitResult>,
    /// The progress of a bulk rotation (E1-R OUT C-17, C-35); `None` for the other operations.
    pub bulk: Option<bulk::BulkProgress>,
}

/// The progress or the result of an operation (also after it ended). The delivery counts of a unit
/// that has ended are the ones fixed when it ended; an immediate rotation's counts keep moving as
/// its Update activities are decided (E1-R CT3).
pub async fn rotation_result<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
) -> error_stack::Result<Option<RotationResult>, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let repository = deps.key_ops_repository();
    let Some(operation) = repository
        .find_operation(&mut conn, operation_id, LockMode::None)
        .await?
    else {
        return Ok(None);
    };
    let batches = repository.batches(&mut conn, operation_id).await?;
    let raw_units = repository.units(&mut conn, operation_id).await?;
    let bulk = if operation.kind == OperationKind::Bulk {
        Some(bulk::progress(deps, &mut conn, &operation, &batches, &raw_units).await?)
    } else {
        None
    };
    let batch = match &bulk {
        Some(progress) => batches
            .iter()
            .find(|batch| Some(batch.id) == progress.current_batch_id)
            .or(batches.first()),
        None => batches.first(),
    };
    let mut units = Vec::new();
    for unit in &raw_units {
        units.push(unit_result(deps, &mut conn, &operation, unit).await?);
    }
    Ok(Some(RotationResult {
        id: operation.id,
        kind: operation.kind.as_str(),
        mode: operation.mode.as_str(),
        state: operation.state.as_str(),
        completion: operation.completion.map(|completion| completion.as_str()),
        stage: operation.stage,
        locked_at: batch.and_then(|batch| batch.locked_at),
        deadline: batch.and_then(|batch| batch.deadline),
        switch_due: batch.and_then(|batch| batch.switch_due),
        units,
        bulk,
    }))
}

async fn unit_result<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    unit: &Unit,
) -> error_stack::Result<UnitResult, KernelError> {
    let repository = deps.key_ops_repository();
    let old = repository.find_key(conn, &unit.old_key).await?;
    let new = match &unit.new_key {
        Some(key) => repository.find_key(conn, key).await?,
        None => None,
    };
    let mut counts = unit.counts.clone();
    if operation.mode == OperationMode::Immediate
        && unit.stage == kernel::prelude::entity::UnitStage::Ended
    {
        counts = runner::immediate_counts(deps, conn, unit).await?;
    }
    Ok(UnitResult {
        target: unit.owner.target(),
        stage: unit.stage.as_str(),
        outcome: unit.outcome.map(|outcome| outcome.as_str()),
        old_key: old.map_or_else(|| unit.old_key.text(), |key| key.key_id_uri),
        new_key: new.map(|key| key.key_id_uri),
        switched_at: unit.switched_at,
        revoke_after: unit.revoke_after,
        counts,
    })
}

pub use runner::{drive_operation, drive_runnable, sweep_revocations, DriveOutcome};

#[allow(dead_code)]
fn _keep(_: KeyRef) {}
