//! The bulk rotation of every Profile key and the instance key (E1-R BK1, CM1, OUT; E1-0 2.3, 5.2).
//!
//! The start is one control transaction that writes the operation, its batches and its units from
//! one snapshot of the active keys: the Profile keys in key id order, [`RotationConfig::batch_size`]
//! to a batch, and the instance key in a batch of its own (it runs next to the Profile batches).
//! Nothing but the instance is reserved yet: a Profile is reserved when its batch starts
//! ([`super::runner`]), so an emergency rotation that comes first simply wins that unit.

use super::{busy_info, Conn, KeyRotating, RotationConfig, StartOutcome};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    BatchUpdate, KeyOpsRepository, MasterKeyRepository, UnitUpdate,
};
use kernel::prelude::entity::{
    Batch, BatchStage, DeliveryCounts, DeliverySummary, Initiator, InstanceSigningKeyId, KeyOpaque,
    KeyOwner, KeyRecord, NewOperation, NewUnit, Operation, OperationKind, OperationMode,
    OperationState, Unit, UnitOutcome, UnitStage, DEFAULT_KEY_SCHEME,
};
use kernel::KernelError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct BulkRequest {
    pub mode: OperationMode,
    pub initiator: Initiator,
    pub reason: String,
}

/// What the confirmation screen of a bulk rotation shows (E1-R OUT C-15, C-34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BulkPreview {
    pub mode: &'static str,
    pub digest: String,
    /// Profile keys that will be rotated or skipped.
    pub profiles: i64,
    /// 1 when the instance key is part of it.
    pub instance: i64,
    /// Keys that carry a mark and are therefore skipped (C-19, rebuilt by C-27).
    pub skipped_marked: i64,
    pub batches: i64,
    /// Inboxes the Updates of the unmarked Profiles go to (an estimate: the followers may change).
    pub destinations: i64,
    pub no_inbox: i64,
    /// The longest the whole rotation can take, in minutes (0 for an immediate one).
    pub max_wait_minutes: i64,
}

#[derive(Debug, Clone)]
pub struct BulkStartRequest {
    pub request: BulkRequest,
    pub expected_digest: String,
}

struct Snapshot {
    keys: Vec<KeyRecord>,
    master_gen: i64,
    operations: Vec<i64>,
}

async fn read_snapshot<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
) -> error_stack::Result<Snapshot, KernelError> {
    let repository = deps.key_ops_repository();
    let keys = repository
        .active_keys(conn)
        .await?
        .into_iter()
        .filter(|key| key.scheme == DEFAULT_KEY_SCHEME)
        .collect();
    let master_gen = deps.master_key_repository().state(conn).await?.gen;
    let operations = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    Ok(Snapshot {
        keys,
        master_gen,
        operations,
    })
}

/// E1-0 5.2: the kind, the mode, every active key with its revision (a changed count and a swapped
/// key with the same count both change it), the master key generation and the unfinished operations.
fn digest_of(request: &BulkRequest, snapshot: &Snapshot) -> String {
    let mut hash = Sha256::new();
    hash.update(format!(
        "bulk|{}|{}|{}|{:?}",
        request.mode.as_str(),
        snapshot.master_gen,
        snapshot.keys.len(),
        snapshot.operations,
    ));
    for key in &snapshot.keys {
        hash.update(format!(
            "|{}:{}:{}",
            key.owner.target(),
            key.key.text(),
            key.revision
        ));
    }
    format!("{:x}", hash.finalize())
}

fn profile_keys(snapshot: &Snapshot) -> Vec<&KeyRecord> {
    snapshot
        .keys
        .iter()
        .filter(|key| matches!(key.owner, KeyOwner::Profile(_)))
        .collect()
}

fn instance_key(snapshot: &Snapshot) -> Option<&KeyRecord> {
    snapshot
        .keys
        .iter()
        .find(|key| matches!(key.owner, KeyOwner::Instance))
}

fn batch_count(profiles: usize, config: &RotationConfig) -> i64 {
    profiles.div_ceil(config.batch_size.max(1)) as i64
}

/// The confirmation of a bulk rotation and the digest the start must still match.
pub async fn preview_bulk<D: KeyRotating>(
    deps: &D,
    request: &BulkRequest,
    config: &RotationConfig,
) -> error_stack::Result<BulkPreview, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let snapshot = read_snapshot(deps, &mut conn).await?;
    let profiles = profile_keys(&snapshot);
    let batches = batch_count(profiles.len(), config);
    let instance = instance_key(&snapshot);
    let skipped_marked = snapshot.keys.iter().filter(|key| key.is_marked()).count() as i64;
    let (mut destinations, mut no_inbox) = (0, 0);
    for key in profiles.iter().filter(|key| !key.is_marked()) {
        if let KeyOwner::Profile(id) = &key.owner {
            let (inboxes, missing) = deps
                .key_ops_repository()
                .update_destinations(&mut conn, id)
                .await?;
            destinations += inboxes.len() as i64;
            no_inbox += missing;
        }
    }
    let max_wait_minutes = match request.mode {
        OperationMode::Immediate => 0,
        OperationMode::Normal => {
            let profile_side =
                batches * (config.lock_deadline + config.settle_margin).whole_minutes();
            let instance_side = instance
                .filter(|key| !key.is_marked())
                .map_or(0, |_| config.instance_publish_wait.whole_minutes());
            profile_side.max(instance_side)
        }
    };
    Ok(BulkPreview {
        mode: request.mode.as_str(),
        digest: digest_of(request, &snapshot),
        profiles: profiles.len() as i64,
        instance: i64::from(instance.is_some()),
        skipped_marked,
        batches,
        destinations,
        no_inbox,
        max_wait_minutes,
    })
}

/// Starts a bulk rotation (EN1 for a bulk rotation: the digest, then R3 for the instance, R5, R7).
pub async fn start_bulk<D: KeyRotating>(
    deps: &D,
    request: &BulkStartRequest,
    config: &RotationConfig,
) -> error_stack::Result<StartOutcome, KernelError> {
    let (worker, request, config) = (deps.clone(), request.clone(), *config);
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            Box::pin(async move { start_in_transaction(&worker, conn, &request, &config).await })
        })
        .await
}

async fn start_in_transaction<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    request: &BulkStartRequest,
    config: &RotationConfig,
) -> error_stack::Result<StartOutcome, KernelError> {
    let repository = deps.key_ops_repository();
    repository.lock_control(conn).await?;
    let snapshot = read_snapshot(deps, conn).await?;
    if digest_of(&request.request, &snapshot) != request.expected_digest {
        return Ok(StartOutcome::StateChanged);
    }
    // R3: the instance part is reserved from the start, so a rotation of the instance that is
    // running makes the whole bulk rotation busy (E1-0 2.3).
    if let Some(holder) = repository.target_holder(conn, "instance").await? {
        let mut info = busy_info(deps, conn, &KeyOwner::Instance, holder).await?;
        info.target = "bulk".to_string();
        return Ok(StartOutcome::Busy(info));
    }
    // R5: one primary operation at a time.
    if let Some(primary) = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .find(|operation| operation.class == kernel::prelude::entity::OperationClass::Primary)
    {
        let mut info = busy_info(deps, conn, &KeyOwner::Instance, primary.id).await?;
        info.target = "bulk".to_string();
        return Ok(StartOutcome::Busy(info));
    }
    // R7: start.
    let now = repository.now(conn).await?;
    let operation = repository
        .insert_operation(
            conn,
            &NewOperation {
                kind: OperationKind::Bulk,
                mode: request.request.mode,
                initiator: request.request.initiator,
                reason: request.request.reason.clone(),
                stage: "preparing".to_string(),
                phase: None,
                write_version: None,
            },
            now,
        )
        .await?;
    let profiles = profile_keys(&snapshot);
    let mut seq = 0;
    for chunk in profiles.chunks(config.batch_size.max(1)) {
        seq += 1;
        let batch = repository.insert_batch(conn, operation.id, seq).await?;
        for key in chunk {
            repository
                .insert_unit(
                    conn,
                    &NewUnit {
                        operation_id: operation.id,
                        batch_id: batch.id,
                        owner: key.owner.clone(),
                        old_key: key.key.clone(),
                        old_key_revision: key.revision,
                        planned_opaque: KeyOpaque::generate().as_str().to_string(),
                    },
                )
                .await?;
        }
    }
    if let Some(key) = instance_key(&snapshot) {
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
                    owner: KeyOwner::Instance,
                    old_key: key.key.clone(),
                    old_key_revision: key.revision,
                    planned_opaque: InstanceSigningKeyId::generate().as_str().to_string(),
                },
            )
            .await?;
        if key.is_marked() {
            // MK1: a marked key is skipped before anything is reserved or generated.
            repository
                .update_unit(
                    conn,
                    unit.id,
                    &UnitUpdate {
                        stage: Some(UnitStage::Ended),
                        outcome: Some(UnitOutcome::SkippedMarked),
                        ended_at: Some(now),
                        ..Default::default()
                    },
                )
                .await?;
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
        } else if !repository
            .acquire_target(
                conn,
                operation.id,
                "operation",
                "instance",
                Some(unit.id),
                now,
            )
            .await?
        {
            return Err(error_stack::Report::new(KernelError::Concurrency)
                .attach_printable("the instance was reserved while the control lock was held"));
        }
    }
    repository
        .record_event(
            conn,
            "rotation_started",
            request.request.initiator.as_str(),
            Some(operation.id),
            &request.request.reason,
            &serde_json::json!({
                "target": "bulk",
                "mode": request.request.mode.as_str(),
                "digest": request.expected_digest,
                "profiles": profiles.len(),
                "instance": instance_key(&snapshot).is_some(),
                "batches": batch_count(profiles.len(), config),
            }),
        )
        .await?;
    // CM1: with no Profile key and a skipped instance there is nothing to run.
    super::runner::complete_if_done(deps, conn, &operation, now).await?;
    Ok(StartOutcome::Started {
        operation_id: operation.id,
    })
}

/// How far the current Profile batch is (E1-R OUT C-17, C-35).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BatchDelivery {
    pub delivered: i64,
    pub total: i64,
    pub in_progress: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceProgress {
    pub stage: &'static str,
    pub switch_due: Option<OffsetDateTime>,
    pub outcome: Option<&'static str>,
}

/// The progress of a bulk rotation, computed from the operation's own rows each time.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BulkProgress {
    /// The Profile batches (the instance's batch is not counted).
    pub batch_total: i64,
    /// The sequence number of the Profile batch that is at work (`batch_total` when all ended).
    pub batch_current: i64,
    pub current_batch_id: Option<i64>,
    pub units_total: i64,
    pub units_ended: i64,
    /// Ended units by outcome (`switched`, `superseded`, `skipped_marked`, `no_actor`, `restricted`).
    pub outcomes: Vec<(String, i64)>,
    /// Units that hold their owner locked now (0 for an immediate rotation).
    pub locked: i64,
    pub current_delivery: Option<BatchDelivery>,
    pub instance: Option<InstanceProgress>,
    /// CT3 for the whole operation (an immediate rotation keeps delivering after it ended).
    pub immediate: Option<DeliveryCounts>,
    /// A rough time to go (normal only): the larger of the Profile side and the instance side.
    pub remaining_minutes: Option<i64>,
}

pub(crate) fn counts_from_summary(summary: &DeliverySummary, no_inbox: i64) -> DeliveryCounts {
    let mut counts = DeliveryCounts {
        total: summary.total,
        no_inbox,
        ..Default::default()
    };
    for (outcome, reason, count) in &summary.decisions {
        match (outcome.as_str(), reason.as_str()) {
            ("delivered", _) => counts.delivered += count,
            ("failed", _) => counts.failed += count,
            ("deleted", _) => counts.deleted += count,
            (_, "superseded") => counts.superseded += count,
            _ => counts.operation_ended += count,
        }
    }
    counts.in_progress = (summary.total - summary.decided()).max(0);
    counts
}

pub(super) async fn progress<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    batches: &[Batch],
    units: &[Unit],
) -> error_stack::Result<BulkProgress, KernelError> {
    let repository = deps.key_ops_repository();
    let instance_batches: HashSet<i64> = units
        .iter()
        .filter(|unit| matches!(unit.owner, KeyOwner::Instance))
        .map(|unit| unit.batch_id)
        .collect();
    let profile_batches: Vec<&Batch> = batches
        .iter()
        .filter(|batch| !instance_batches.contains(&batch.id))
        .collect();
    let batch_total = profile_batches.len() as i64;
    let current = profile_batches
        .iter()
        .find(|batch| batch.stage != BatchStage::Finished)
        .copied();
    let units_ended = units
        .iter()
        .filter(|unit| unit.stage == UnitStage::Ended)
        .count() as i64;
    let mut outcomes: Vec<(String, i64)> = Vec::new();
    for unit in units {
        if let Some(outcome) = unit.outcome {
            match outcomes
                .iter_mut()
                .find(|(name, _)| name == outcome.as_str())
            {
                Some((_, count)) => *count += 1,
                None => outcomes.push((outcome.as_str().to_string(), 1)),
            }
        }
    }
    outcomes.sort();
    let locked = units
        .iter()
        .filter(|unit| unit.stage == UnitStage::Locked)
        .count() as i64;
    let current_delivery = match current {
        Some(batch) => {
            let summary = repository
                .delivery_summary(conn, operation.id, Some(batch.id))
                .await?;
            Some(BatchDelivery {
                delivered: summary.count_of("delivered"),
                total: summary.total,
                in_progress: (summary.total - summary.decided()).max(0),
            })
        }
        None => None,
    };
    let instance = units
        .iter()
        .find(|unit| matches!(unit.owner, KeyOwner::Instance))
        .map(|unit| InstanceProgress {
            stage: unit.stage.as_str(),
            switch_due: batches
                .iter()
                .find(|batch| batch.id == unit.batch_id)
                .and_then(|batch| batch.switch_due),
            outcome: unit.outcome.map(|outcome| outcome.as_str()),
        });
    let immediate = if operation.mode == OperationMode::Immediate {
        let summary = repository
            .delivery_summary(conn, operation.id, None)
            .await?;
        let no_inbox = units
            .iter()
            .filter_map(|unit| unit.counts.get("no_inbox").and_then(|value| value.as_i64()))
            .sum();
        Some(counts_from_summary(&summary, no_inbox))
    } else {
        None
    };
    let remaining_minutes = if operation.mode == OperationMode::Normal
        && operation.state != OperationState::Completed
    {
        let now = repository.now(conn).await?;
        Some(remaining_minutes(
            now,
            current,
            batch_total,
            instance.as_ref(),
            &RotationConfig::default(),
        ))
    } else {
        None
    };
    Ok(BulkProgress {
        batch_total,
        batch_current: current.map_or(batch_total, |batch| i64::from(batch.seq)),
        current_batch_id: current.map(|batch| batch.id),
        units_total: units.len() as i64,
        units_ended,
        outcomes,
        locked,
        current_delivery,
        instance,
        immediate,
        remaining_minutes,
    })
}

/// E1-R OUT: the Profile side is the switch time of the batch at work (D plus the margin when it is
/// not known yet) plus a full 32 minutes for each batch after it; the instance side is its switch
/// time (the publication wait when it is not known yet). The larger of the two, never below 0.
fn remaining_minutes(
    now: OffsetDateTime,
    current: Option<&Batch>,
    batch_total: i64,
    instance: Option<&InstanceProgress>,
    config: &RotationConfig,
) -> i64 {
    let full = (config.lock_deadline + config.settle_margin).whole_minutes();
    let until = |at: OffsetDateTime| -> i64 { (at - now).whole_minutes().max(0) };
    let profile_side = match current {
        None => 0,
        Some(batch) => {
            let behind = (batch_total - i64::from(batch.seq)).max(0);
            let own = match (batch.switch_due, batch.deadline) {
                (Some(due), _) => until(due),
                (None, Some(deadline)) => until(deadline + config.settle_margin),
                (None, None) => full,
            };
            own + behind * full
        }
    };
    let instance_side = match instance {
        Some(progress) if progress.outcome.is_none() => match progress.switch_due {
            Some(due) => until(due),
            None => config.instance_publish_wait.whole_minutes(),
        },
        _ => 0,
    };
    profile_side.max(instance_side)
}
