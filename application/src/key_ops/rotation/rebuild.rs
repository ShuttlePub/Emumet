//! The rebuild of marked keys and what the administrator needs to choose them (E1-P RB1 to RB4,
//! E1-R EP7).
//!
//! A rebuild is a primary operation. Its units are marked active keys: each gets a new key under the
//! planned opaque (P, in the key pool, under the write version), and the new key replaces the old one
//! in a control transaction of its own after the new key was saved (SW1, `SwitchKind::Rebuild`): the
//! old key is revoked and erased, no Update is sent, the reservation is released and the new keyId is
//! recorded. All the targets are reserved when the operation starts (E1-0 2.1).

use super::{
    busy_info, planned_key_id_uri, planned_profile_key_id_uri, Conn, KeyRotating, RotationConfig,
    RotationTarget, StartOutcome,
};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::read_model::ProfileQuery;
use kernel::interfaces::repository::{BatchUpdate, KeyOpsRepository, MasterKeyRepository};
use kernel::prelude::entity::{
    BatchStage, Initiator, InstanceSigningKeyId, KeyOpaque, KeyOwner, KeyRecord, KeyRef, KeyState,
    KeyStateClass, NewOperation, NewUnit, OperationClass, OperationKind, OperationMode,
    UndecryptableReason, DEFAULT_KEY_SCHEME,
};
use kernel::KernelError;
use serde::Serialize;
use sha2::{Digest, Sha256};

fn rejected(message: impl Into<String>) -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Rejected).attach_printable(message.into())
}

/// A key that may be rebuilt: an active key that carries a mark (E1-P RB1).
fn rebuildable(record: &KeyRecord) -> Result<(), String> {
    if record.state() != KeyState::Active || record.scheme != DEFAULT_KEY_SCHEME {
        return Err("only an active key is rebuilt".to_string());
    }
    if !record.is_marked() {
        return Err("only a key that carries a mark is rebuilt".to_string());
    }
    Ok(())
}

fn class_of(record: &KeyRecord) -> KeyStateClass {
    match record.undecryptable {
        Some((_, UndecryptableReason::Aead)) => KeyStateClass::Aead,
        Some((_, UndecryptableReason::VersionLost)) => KeyStateClass::VersionLost,
        None => KeyStateClass::Pending,
    }
}

/// One key of a rebuild and the opaque its new key will carry (kept from the confirmation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildItem {
    pub key: KeyRef,
    pub planned_opaque: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RebuildPreviewItem {
    pub key_id: String,
    pub target: String,
    pub old_key_id_uri: String,
    pub class: &'static str,
    pub planned_opaque: String,
    pub planned_key_id_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RebuildPreview {
    pub items: Vec<RebuildPreviewItem>,
    pub digest: String,
    pub batches: i64,
}

#[derive(Debug, Clone)]
pub struct StartRebuildRequest {
    pub items: Vec<RebuildItem>,
    pub initiator: Initiator,
    pub reason: String,
    pub expected_digest: String,
}

fn digest_of(records: &[(&KeyRecord, &str)], master_gen: i64, operations: &[i64]) -> String {
    let mut hash = Sha256::new();
    hash.update(format!("rebuild|{master_gen}|{operations:?}"));
    for (record, opaque) in records {
        hash.update(format!(
            "|{}:{}:{}:{}:{}",
            record.owner.target(),
            record.key.text(),
            record.revision,
            record
                .undecryptable
                .map_or("-", |(_, reason)| reason.as_str()),
            opaque
        ));
    }
    format!("{:x}", hash.finalize())
}

fn batch_count(items: &[RebuildItem], config: &RotationConfig) -> i64 {
    let profiles = items
        .iter()
        .filter(|item| matches!(item.key, KeyRef::Profile(_)))
        .count();
    let instance = items.len() - profiles;
    (profiles.div_ceil(config.batch_size.max(1)) + instance) as i64
}

fn new_opaque(key: &KeyRef) -> String {
    match key {
        KeyRef::Profile(_) => KeyOpaque::generate().as_str().to_string(),
        KeyRef::Instance(_) => InstanceSigningKeyId::generate().as_str().to_string(),
    }
}

/// The correspondence the confirmation screen shows for `keys` (E1-P RB4): per key the old keyId
/// and the planned one, and the digest the start must match. Fails with `Rejected` when a key is
/// unknown, listed twice, not active or not marked.
pub async fn preview_rebuild<D: KeyRotating>(
    deps: &D,
    keys: &[KeyRef],
    config: &RotationConfig,
) -> error_stack::Result<RebuildPreview, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let repository = deps.key_ops_repository();
    let mut seen = std::collections::HashSet::new();
    let mut records = Vec::new();
    for key in keys {
        if !seen.insert(key.clone()) {
            return Err(rejected("a key is listed twice"));
        }
        let record = repository
            .find_key(&mut conn, key)
            .await?
            .ok_or_else(|| rejected("no such key"))?;
        rebuildable(&record).map_err(rejected)?;
        records.push(record);
    }
    let items: Vec<RebuildItem> = records
        .iter()
        .map(|record| RebuildItem {
            key: record.key.clone(),
            planned_opaque: new_opaque(&record.key),
        })
        .collect();
    let mut preview_items = Vec::new();
    for (record, item) in records.iter().zip(&items) {
        let planned = match &record.owner {
            KeyOwner::Profile(id) => {
                planned_profile_key_id_uri(deps, &mut conn, id, &record.key, &item.planned_opaque)
                    .await?
            }
            KeyOwner::Instance => {
                planned_key_id_uri(
                    deps,
                    &mut conn,
                    &RotationTarget::Instance,
                    &item.planned_opaque,
                )
                .await?
            }
        };
        preview_items.push(RebuildPreviewItem {
            key_id: record.key.text(),
            target: record.owner.target(),
            old_key_id_uri: record.key_id_uri.clone(),
            class: class_of(record).as_str(),
            planned_opaque: item.planned_opaque.clone(),
            planned_key_id_uri: planned,
        });
    }
    let master_gen = deps.master_key_repository().state(&mut conn).await?.gen;
    let operations: Vec<i64> = repository
        .unfinished_operations(&mut conn)
        .await?
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    let pairs: Vec<(&KeyRecord, &str)> = records
        .iter()
        .zip(&items)
        .map(|(record, item)| (record, item.planned_opaque.as_str()))
        .collect();
    Ok(RebuildPreview {
        digest: digest_of(&pairs, master_gen, &operations),
        batches: batch_count(&items, config),
        items: preview_items,
    })
}

/// Starts a rebuild (EN1: digest, the keys must be marked and active, R3 for every target as a
/// whole, R5, R7). The reservations of all the targets are taken in the same transaction.
pub async fn start_rebuild<D: KeyRotating>(
    deps: &D,
    request: &StartRebuildRequest,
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
    request: &StartRebuildRequest,
    config: &RotationConfig,
) -> error_stack::Result<StartOutcome, KernelError> {
    let repository = deps.key_ops_repository();
    repository.lock_control(conn).await?;
    if request.items.is_empty() {
        return Ok(StartOutcome::PreconditionFailed(
            "no key was chosen".to_string(),
        ));
    }
    let mut records = Vec::new();
    for item in &request.items {
        match repository.find_key(conn, &item.key).await? {
            Some(record) => records.push(record),
            None => return Ok(StartOutcome::StateChanged),
        }
    }
    let master_gen = deps.master_key_repository().state(conn).await?.gen;
    let operations: Vec<i64> = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .map(|operation| operation.id)
        .collect();
    let pairs: Vec<(&KeyRecord, &str)> = records
        .iter()
        .zip(&request.items)
        .map(|(record, item)| (record, item.planned_opaque.as_str()))
        .collect();
    if digest_of(&pairs, master_gen, &operations) != request.expected_digest {
        return Ok(StartOutcome::StateChanged);
    }
    for record in &records {
        if let Err(message) = rebuildable(record) {
            return Ok(StartOutcome::PreconditionFailed(message));
        }
    }
    // R3: a target that is reserved makes the whole request busy (a partial overlap too).
    for record in &records {
        if let Some(holder) = repository
            .target_holder(conn, &record.owner.target())
            .await?
        {
            return Ok(StartOutcome::Busy(
                busy_info(deps, conn, &record.owner, holder).await?,
            ));
        }
    }
    // R4: while a re-encryption is the primary operation (whatever its phase or interruption) the
    // rebuild becomes requests of it. R5: any other primary operation makes it busy.
    if let Some(primary) = repository
        .unfinished_operations(conn)
        .await?
        .into_iter()
        .find(|operation| operation.class == OperationClass::Primary)
    {
        if primary.kind == OperationKind::Reencrypt {
            let items: Vec<(KeyRecord, String)> = records
                .iter()
                .cloned()
                .zip(request.items.iter().map(|item| item.planned_opaque.clone()))
                .collect();
            return crate::key_ops::reencrypt::accept_requests(
                deps,
                conn,
                primary.id,
                &items,
                request.initiator,
                &request.reason,
            )
            .await;
        }
        return Ok(StartOutcome::Busy(
            busy_info(deps, conn, &records[0].owner, primary.id).await?,
        ));
    }
    // R7: start.
    let now = repository.now(conn).await?;
    let operation = repository
        .insert_operation(
            conn,
            &NewOperation {
                kind: OperationKind::Rebuild,
                mode: OperationMode::Normal,
                initiator: request.initiator,
                reason: request.reason.clone(),
                stage: "preparing".to_string(),
                phase: None,
                write_version: None,
            },
            now,
        )
        .await?;
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by_key(|index| {
        let record = &records[*index];
        (
            matches!(record.owner, KeyOwner::Instance),
            record.key.text().parse::<i64>().unwrap_or(0),
        )
    });
    let profile_count = records
        .iter()
        .filter(|record| matches!(record.owner, KeyOwner::Profile(_)))
        .count();
    let (profiles, instance) = order.split_at(profile_count);
    let mut groups: Vec<&[usize]> = profiles.chunks(config.batch_size.max(1)).collect();
    groups.extend(instance.chunks(1));
    for (number, group) in groups.into_iter().enumerate() {
        let batch = repository
            .insert_batch(conn, operation.id, number as i32 + 1)
            .await?;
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
        for index in group {
            let (record, item) = (&records[*index], &request.items[*index]);
            let unit = repository
                .insert_unit(
                    conn,
                    &NewUnit {
                        operation_id: operation.id,
                        batch_id: batch.id,
                        owner: record.owner.clone(),
                        old_key: record.key.clone(),
                        old_key_revision: record.revision,
                        planned_opaque: item.planned_opaque.clone(),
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
                    .attach_printable("a target was reserved while the control lock was held"));
            }
        }
    }
    repository
        .record_event(
            conn,
            "rebuild_started",
            request.initiator.as_str(),
            Some(operation.id),
            &request.reason,
            &serde_json::json!({
                "keys": records.iter().map(|record| record.key_id_uri.clone()).collect::<Vec<_>>(),
                "digest": request.expected_digest,
            }),
        )
        .await?;
    Ok(StartOutcome::Started {
        operation_id: operation.id,
    })
}

/// The rebuild that is replacing a key now (an accepted request, E1-P RB3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AcceptedRebuild {
    pub operation_id: i64,
    pub unit_id: i64,
    pub planned_key_id_uri: String,
}

/// A key of the remaining set as the administrator chooses from (E1-P RB3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyStateItem {
    pub key_id: String,
    pub owner: String,
    /// Whether the Profile still has its row; `None` for the instance key.
    pub actor_present: Option<bool>,
    pub key_id_uri: String,
    pub pw_version: Option<i64>,
    pub class: &'static str,
    pub active: bool,
    /// A marked, active key that no operation holds and no accepted rebuild is replacing.
    pub selectable: bool,
    pub accepted: Option<AcceptedRebuild>,
    pub held_by: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyStateCounts {
    pub aead: i64,
    pub version_lost: i64,
    pub pending: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyStateList {
    pub items: Vec<KeyStateItem>,
    pub counts: KeyStateCounts,
    pub write_version: Option<i64>,
}

/// E1-P RB3: the keys that wait for a rebuild or for the re-encryption, optionally of one class,
/// one page at a time, and the number of keys of each class.
pub async fn list_key_states<D: KeyRotating>(
    deps: &D,
    class: Option<KeyStateClass>,
    limit: i64,
    offset: i64,
) -> error_stack::Result<KeyStateList, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let repository = deps.key_ops_repository();
    let write_version = deps
        .master_key_repository()
        .state(&mut conn)
        .await?
        .write_version;
    let rows = repository
        .remaining_keys(&mut conn, write_version, class, limit, offset)
        .await?;
    let (aead, version_lost, pending) = repository
        .remaining_key_counts(&mut conn, write_version)
        .await?;
    let mut items = Vec::new();
    for record in rows {
        let held_by = repository
            .target_holder(&mut conn, &record.owner.target())
            .await?;
        let accepted = match repository.open_rebuild_unit(&mut conn, &record.key).await? {
            Some((operation_id, unit_id, opaque)) => {
                let planned_key_id_uri = match &record.owner {
                    KeyOwner::Profile(id) => {
                        planned_profile_key_id_uri(deps, &mut conn, id, &record.key, &opaque)
                            .await?
                    }
                    KeyOwner::Instance => {
                        planned_key_id_uri(deps, &mut conn, &RotationTarget::Instance, &opaque)
                            .await?
                    }
                };
                Some(AcceptedRebuild {
                    operation_id,
                    unit_id,
                    planned_key_id_uri,
                })
            }
            None => None,
        };
        let actor_present = match &record.owner {
            KeyOwner::Profile(id) => Some(
                deps.profile_query()
                    .find_by_id(&mut conn, id)
                    .await?
                    .is_some(),
            ),
            KeyOwner::Instance => None,
        };
        let active = record.state() == KeyState::Active;
        items.push(KeyStateItem {
            key_id: record.key.text(),
            owner: record.owner.target(),
            actor_present,
            key_id_uri: record.key_id_uri.clone(),
            pw_version: record.pw_version.map(|version| version.get()),
            class: class_of(&record).as_str(),
            active,
            selectable: active && record.is_marked() && held_by.is_none() && accepted.is_none(),
            accepted,
            held_by,
        });
    }
    Ok(KeyStateList {
        items,
        counts: KeyStateCounts {
            aead,
            version_lost,
            pending,
        },
        write_version: write_version.map(|version| version.get()),
    })
}
