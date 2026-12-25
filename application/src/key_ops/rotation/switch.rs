//! The switch of keys, in one transaction (E1-R SW1 to SW3, UP1, FS1; E1-0 1.5, 2.3).
//!
//! The caller holds the control lock (1) and the operation row (2). [`switch_keys`] then takes the
//! owner rows (3) and the key rows (4) in order, reads the clock once (TM1) and classifies every unit
//! (SW3, MK1); [`finish_switch`] writes the delivery rows (7) of the Update activities. A switch is
//! never split over two transactions.

use super::{Conn, KeyRotating, RotationConfig};
use crate::service::activitypub::build_profile_actor;
use kernel::interfaces::read_model::ProfileQuery;
use kernel::interfaces::repository::{
    BatchUpdate, KeyOpsRepository, LockMode, NewUpdateJob, ProfileRelationshipLock, UnitUpdate,
};
use kernel::prelude::entity::{
    BatchStage, KeyOwner, KeyRecord, KeyRef, KeyState, KeyTransition, Operation, OperationMode,
    ProfileId, Unit, UnitOutcome, UnitStage, DEFAULT_KEY_SCHEME,
};
use kernel::KernelError;
use std::collections::HashMap;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchKind {
    /// L: publish the new key, lock the owner, fix the Update to the old key.
    Lock,
    /// S: the new key signs, the old one is retired, the lock is released.
    SwitchLocked,
    /// S': the new key signs at once, the old one is revoked, the Update is fixed to the new key.
    SwitchNow,
    /// PUB: the instance's new key is published and waits.
    PublishInstance,
    /// SI: the instance's new key signs (normal after PUB, immediate from prepared).
    SwitchInstance,
    /// Rebuild of a marked key (E1-P RB2): the new key signs at once, the old one is revoked, no
    /// Update is sent.
    Rebuild,
}

/// An Update activity a switch asks for (E1-R UP1): body, key it is fixed to, and destinations.
#[derive(Debug, Clone)]
pub struct PlannedUpdate {
    pub operation_id: i64,
    pub unit_id: i64,
    pub sender: ProfileId,
    pub key: KeyRef,
    pub key_revision: i64,
    pub owner_gen: i64,
    pub activity_id: String,
    pub payload: String,
    pub inboxes: Vec<String>,
    pub no_inbox: i64,
}

#[derive(Debug, Clone)]
pub struct UnitPlan {
    pub unit_id: i64,
    pub batch_id: i64,
    pub owner: KeyOwner,
    /// The outcome when the unit ended in this switch.
    pub ended: Option<UnitOutcome>,
    /// Whether `gen` of the owner state moved (a lock, a switch or an unlock).
    pub gen_bumped: bool,
    pub update: Option<PlannedUpdate>,
}

#[derive(Debug, Clone)]
pub struct SwitchPlan {
    pub now: OffsetDateTime,
    /// The time gate was not reached: nothing was written.
    pub too_early: bool,
    pub units: Vec<UnitPlan>,
}

impl SwitchPlan {
    pub fn all_ended(&self) -> bool {
        !self.units.is_empty() && self.units.iter().all(|unit| unit.ended.is_some())
    }
}

fn concurrency(message: &str) -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Concurrency).attach_printable(message.to_string())
}

/// SW1 and SW2. `not_before` is a time gate checked against TM1 (S waits for `switch_due`): when it
/// is not reached the plan is `too_early` and nothing was written.
pub async fn switch_keys<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    units: &[Unit],
    kind: SwitchKind,
    not_before: Option<OffsetDateTime>,
    config: &RotationConfig,
) -> error_stack::Result<SwitchPlan, KernelError> {
    let repository = deps.key_ops_repository();
    let mut owners: Vec<KeyOwner> = units.iter().map(|unit| unit.owner.clone()).collect();
    owners.sort_by_key(|owner| (owner.kind() != "profile", owner.id()));
    owners.dedup();

    // (3) the owner rows, then (4) the key rows (profiles before the instance).
    let states = repository.lock_owner_states(conn, &owners).await?;
    let mut keys: HashMap<KeyOwner, Vec<KeyRecord>> = HashMap::new();
    for owner in &owners {
        keys.insert(
            owner.clone(),
            repository.owner_keys(conn, owner, LockMode::Update).await?,
        );
    }
    // The Profile row and the relationship lock come after (4) and before (5).
    let mut present: HashMap<KeyOwner, bool> = HashMap::new();
    if matches!(
        kind,
        SwitchKind::Lock | SwitchKind::SwitchNow | SwitchKind::Rebuild
    ) {
        let profiles: Vec<ProfileId> = owners
            .iter()
            .filter_map(|owner| match owner {
                KeyOwner::Profile(id) => Some(id.clone()),
                KeyOwner::Instance => None,
            })
            .collect();
        for profile in &profiles {
            let exists = deps
                .profile_relationship_lock()
                .lock_profile_row_shared(conn, profile)
                .await?;
            present.insert(KeyOwner::Profile(profile.clone()), exists);
        }
        deps.profile_relationship_lock()
            .lock_profiles(conn, &profiles)
            .await?;
    }
    // TM1: once, after the locks, before any classification.
    let now = repository.now(conn).await?;
    if not_before.is_some_and(|gate| now < gate) {
        return Ok(SwitchPlan {
            now,
            too_early: true,
            units: Vec::new(),
        });
    }

    let mut plans = Vec::new();
    for unit in units {
        let state = states
            .iter()
            .find(|state| state.owner == unit.owner)
            .ok_or_else(|| concurrency("the owner state row is missing"))?;
        let owner_keys = &keys[&unit.owner];
        let profile_exists = present.get(&unit.owner).copied().unwrap_or(true);
        plans.push(
            switch_unit(
                deps,
                conn,
                operation,
                unit,
                kind,
                state.lock_op_id,
                owner_keys,
                profile_exists,
                now,
                config,
            )
            .await?,
        );
    }
    finish_batches(deps, conn, &plans, now).await?;
    Ok(SwitchPlan {
        now,
        too_early: false,
        units: plans,
    })
}

/// A batch ends in the transaction in which its last unit ended (E1-R BK1); a batch that still has
/// a unit in flight stays as it is.
async fn finish_batches<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    plans: &[UnitPlan],
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let mut batches: Vec<i64> = plans.iter().map(|plan| plan.batch_id).collect();
    batches.sort_unstable();
    batches.dedup();
    for batch_id in batches {
        let switched = plans
            .iter()
            .any(|plan| plan.batch_id == batch_id && plan.ended == Some(UnitOutcome::Switched));
        let all_ended = repository
            .batch_units(conn, batch_id)
            .await?
            .iter()
            .all(|unit| unit.stage == UnitStage::Ended);
        repository
            .update_batch(
                conn,
                batch_id,
                &BatchUpdate {
                    stage: all_ended.then_some(BatchStage::Finished),
                    finished_at: all_ended.then_some(now),
                    switched_at: switched.then_some(now),
                    ..Default::default()
                },
            )
            .await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn switch_unit<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    unit: &Unit,
    kind: SwitchKind,
    lock_op: Option<i64>,
    keys: &[KeyRecord],
    profile_exists: bool,
    now: OffsetDateTime,
    config: &RotationConfig,
) -> error_stack::Result<UnitPlan, KernelError> {
    let repository = deps.key_ops_repository();
    let active = keys
        .iter()
        .find(|key| key.state() == KeyState::Active && key.scheme == DEFAULT_KEY_SCHEME);
    let old = keys.iter().find(|key| key.key == unit.old_key);
    let new = unit
        .new_key
        .as_ref()
        .and_then(|new| keys.iter().find(|key| &key.key == new));
    let immediate = operation.mode == OperationMode::Immediate;

    let ended = |outcome: UnitOutcome, bumped: bool| UnitPlan {
        unit_id: unit.id,
        batch_id: unit.batch_id,
        owner: unit.owner.clone(),
        ended: Some(outcome),
        gen_bumped: bumped,
        update: None,
    };

    // SW3 row 1: the old key is no longer the active key, or the new key is not where this switch
    // needs it. Nothing about the owner changes (a prepared key that never became anything is
    // cleaned up).
    let new_ready = new.is_some_and(|new| match kind {
        SwitchKind::SwitchLocked => {
            new.state() == KeyState::Published && lock_op == Some(operation.id)
        }
        SwitchKind::SwitchInstance if !immediate => new.state() == KeyState::Published,
        _ => new.state() == KeyState::Prepared,
    });
    let active_is_old = active.is_some_and(|active| active.key == unit.old_key);
    let (Some(old), Some(new), true, true) = (old, new, active_is_old, new_ready) else {
        if let Some(new) = new.filter(|new| new.state() == KeyState::Prepared) {
            discard_new_key(deps, conn, new, now).await?;
        }
        finish_unit(deps, conn, unit, UnitOutcome::Superseded, now, None).await?;
        return Ok(ended(UnitOutcome::Superseded, false));
    };

    // SW3 row 2 (MK1): a mark on the old key stops every step that cannot be taken back.
    let point_of_no_return = matches!(
        (kind, immediate),
        (SwitchKind::Lock, _)
            | (SwitchKind::SwitchNow, _)
            | (SwitchKind::PublishInstance, _)
            | (SwitchKind::SwitchInstance, true)
    );
    if old.is_marked() && point_of_no_return {
        discard_new_key(deps, conn, new, now).await?;
        finish_unit(deps, conn, unit, UnitOutcome::SkippedMarked, now, None).await?;
        return Ok(ended(UnitOutcome::SkippedMarked, false));
    }

    // SW3 rows 3 and 4: a Profile without a row, or one that is not published, switches at once
    // (a rebuild only checks for the row: it never sends an Update).
    if matches!(
        kind,
        SwitchKind::Lock | SwitchKind::SwitchNow | SwitchKind::Rebuild
    ) {
        if let KeyOwner::Profile(profile) = &unit.owner {
            let outcome = if !profile_exists {
                Some(UnitOutcome::NoActor)
            } else if kind == SwitchKind::Rebuild {
                None
            } else {
                let has_username = deps
                    .profile_query()
                    .find_by_id(conn, profile)
                    .await?
                    .is_some_and(|projection| projection.username().is_some());
                (!has_username || repository.owner_restricted(conn, profile).await?)
                    .then_some(UnitOutcome::Restricted)
            };
            if let Some(outcome) = outcome {
                let revoke_old = matches!(kind, SwitchKind::SwitchNow | SwitchKind::Rebuild);
                swap_keys(deps, conn, old, new, now, revoke_old, config).await?;
                repository.bump_owner_gen(conn, &unit.owner).await?;
                let revoke_after = (!revoke_old).then(|| now + config.revoke_after);
                finish_unit(deps, conn, unit, outcome, now, revoke_after).await?;
                return Ok(ended(outcome, true));
            }
        }
    }

    // SW3 row 5.
    match kind {
        SwitchKind::Lock => {
            let deadline = now + config.lock_deadline;
            if !repository
                .transition_key(conn, &new.key, new.revision, KeyTransition::Publish(now))
                .await?
            {
                return Err(concurrency(
                    "the new key moved while it was being published",
                ));
            }
            let gen = repository
                .lock_owner(conn, &unit.owner, operation.id, now, deadline)
                .await?;
            repository
                .update_batch(
                    conn,
                    unit.batch_id,
                    &BatchUpdate {
                        stage: Some(BatchStage::Locked),
                        locked_at: Some(now),
                        deadline: Some(deadline),
                        ..Default::default()
                    },
                )
                .await?;
            let update = build_update(deps, conn, operation, unit, old, gen).await?;
            repository
                .update_unit(
                    conn,
                    unit.id,
                    &UnitUpdate {
                        stage: Some(UnitStage::Locked),
                        activity_id: update.as_ref().map(|update| update.activity_id.clone()),
                        ..Default::default()
                    },
                )
                .await?;
            Ok(UnitPlan {
                unit_id: unit.id,
                batch_id: unit.batch_id,
                owner: unit.owner.clone(),
                ended: None,
                gen_bumped: true,
                update,
            })
        }
        SwitchKind::SwitchLocked => {
            swap_keys(deps, conn, old, new, now, false, config).await?;
            repository.unlock_owner(conn, &unit.owner).await?;
            let revoke_after = now + config.revoke_after;
            finish_unit(
                deps,
                conn,
                unit,
                UnitOutcome::Switched,
                now,
                Some(revoke_after),
            )
            .await?;
            Ok(ended(UnitOutcome::Switched, true))
        }
        SwitchKind::SwitchNow => {
            swap_keys(deps, conn, old, new, now, true, config).await?;
            let gen = repository.bump_owner_gen(conn, &unit.owner).await?;
            let activated = repository
                .find_key(conn, &new.key)
                .await?
                .ok_or_else(|| concurrency("the new key vanished"))?;
            let update = build_update(deps, conn, operation, unit, &activated, gen).await?;
            if let Some(update) = &update {
                repository
                    .update_unit(
                        conn,
                        unit.id,
                        &UnitUpdate {
                            activity_id: Some(update.activity_id.clone()),
                            ..Default::default()
                        },
                    )
                    .await?;
            }
            finish_unit(deps, conn, unit, UnitOutcome::Switched, now, None).await?;
            Ok(UnitPlan {
                unit_id: unit.id,
                batch_id: unit.batch_id,
                owner: unit.owner.clone(),
                ended: Some(UnitOutcome::Switched),
                gen_bumped: true,
                update,
            })
        }
        SwitchKind::Rebuild => {
            swap_keys(deps, conn, old, new, now, true, config).await?;
            repository.bump_owner_gen(conn, &unit.owner).await?;
            finish_unit(deps, conn, unit, UnitOutcome::Switched, now, None).await?;
            Ok(ended(UnitOutcome::Switched, true))
        }
        SwitchKind::PublishInstance => {
            if !repository
                .transition_key(conn, &new.key, new.revision, KeyTransition::Publish(now))
                .await?
            {
                return Err(concurrency(
                    "the new key moved while it was being published",
                ));
            }
            repository
                .update_batch(
                    conn,
                    unit.batch_id,
                    &BatchUpdate {
                        stage: Some(BatchStage::Locked),
                        locked_at: Some(now),
                        switch_due: Some(now + config.instance_publish_wait),
                        ..Default::default()
                    },
                )
                .await?;
            repository
                .update_unit(
                    conn,
                    unit.id,
                    &UnitUpdate {
                        stage: Some(UnitStage::Published),
                        ..Default::default()
                    },
                )
                .await?;
            Ok(UnitPlan {
                unit_id: unit.id,
                batch_id: unit.batch_id,
                owner: unit.owner.clone(),
                ended: None,
                gen_bumped: false,
                update: None,
            })
        }
        SwitchKind::SwitchInstance => {
            swap_keys(deps, conn, old, new, now, immediate, config).await?;
            repository.bump_owner_gen(conn, &unit.owner).await?;
            let revoke_after = (!immediate).then(|| now + config.revoke_after);
            finish_unit(deps, conn, unit, UnitOutcome::Switched, now, revoke_after).await?;
            Ok(ended(UnitOutcome::Switched, true))
        }
    }
}

/// The old key leaves (retired, or revoked when `revoke_old`) and its ciphertext is erased in the
/// same transaction; then the new key becomes the active one. The unique index admits one active key
/// per owner, so the old key goes first.
async fn swap_keys<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    old: &KeyRecord,
    new: &KeyRecord,
    now: OffsetDateTime,
    revoke_old: bool,
    config: &RotationConfig,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let transition = if revoke_old {
        KeyTransition::Revoke(now)
    } else {
        KeyTransition::Retire {
            at: now,
            revoke_after: Some(now + config.revoke_after),
        }
    };
    if !repository
        .transition_key(conn, &old.key, old.revision, transition)
        .await?
    {
        return Err(concurrency("the old key moved while it was being replaced"));
    }
    repository.erase_key(conn, &old.key, now).await?;
    if !repository
        .transition_key(conn, &new.key, new.revision, KeyTransition::Activate(now))
        .await?
    {
        return Err(concurrency(
            "the new key moved while it was being activated",
        ));
    }
    Ok(())
}

/// A new key that will never be used: revoked and its ciphertext erased.
async fn discard_new_key<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    new: &KeyRecord,
    now: OffsetDateTime,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    if repository
        .transition_key(conn, &new.key, new.revision, KeyTransition::Revoke(now))
        .await?
    {
        repository.erase_key(conn, &new.key, now).await?;
    }
    Ok(())
}

/// Ends a unit and releases its reservation. The batch ends with its last unit (`finish_batches`).
async fn finish_unit<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    unit: &Unit,
    outcome: UnitOutcome,
    now: OffsetDateTime,
    revoke_after: Option<OffsetDateTime>,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    repository
        .update_unit(
            conn,
            unit.id,
            &UnitUpdate {
                stage: Some(UnitStage::Ended),
                outcome: Some(outcome),
                ended_at: Some(now),
                switched_at: (outcome == UnitOutcome::Switched).then_some(now),
                revoke_after,
                ..Default::default()
            },
        )
        .await?;
    repository.release_unit_targets(conn, unit.id, now).await?;
    Ok(())
}

/// UP1: the body of the Update and its destinations, read after the keys and the lock were updated,
/// under the relationship lock the transaction holds. `fixed` is the key the Update is signed with.
async fn build_update<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    unit: &Unit,
    fixed: &KeyRecord,
    owner_gen: i64,
) -> error_stack::Result<Option<PlannedUpdate>, KernelError> {
    let KeyOwner::Profile(profile) = &unit.owner else {
        return Ok(None);
    };
    let projection = deps
        .profile_query()
        .find_by_id(conn, profile)
        .await?
        .ok_or_else(|| concurrency("the Profile vanished under its own lock"))?;
    let actor = build_profile_actor(deps, conn, &projection).await?;
    let actor_id = actor.id.clone();
    let activity_id = format!("{actor_id}/activities/key-update-{}", unit.id);
    let object = serde_json::to_value(&actor).map_err(|error| {
        error_stack::Report::new(KernelError::Internal)
            .attach_printable(format!("the actor document is not serialisable: {error}"))
    })?;
    let payload = serde_json::json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": activity_id,
        "type": "Update",
        "actor": actor_id,
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "object": object,
    })
    .to_string();
    let (inboxes, no_inbox) = deps
        .key_ops_repository()
        .update_destinations(conn, profile)
        .await?;
    Ok(Some(PlannedUpdate {
        operation_id: operation.id,
        unit_id: unit.id,
        sender: profile.clone(),
        key: fixed.key.clone(),
        key_revision: fixed.revision,
        owner_gen,
        activity_id,
        payload,
        inboxes,
        no_inbox,
    }))
}

/// FS1: the delivery rows. The Updates a lock, a switch or an unlock made obsolete are cancelled
/// first (superseded), then each unit that asked for one gets a job per destination inbox.
pub async fn finish_switch<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    plan: &SwitchPlan,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    for unit in &plan.units {
        if unit.gen_bumped {
            if let KeyOwner::Profile(sender) = &unit.owner {
                repository
                    .supersede_owner_updates(conn, sender, Some(unit.unit_id), plan.now)
                    .await?;
            }
        }
    }
    for unit in &plan.units {
        let Some(update) = &unit.update else { continue };
        for inbox in &update.inboxes {
            repository
                .create_update_job(
                    conn,
                    &NewUpdateJob {
                        id: kernel::generate_id(),
                        sender: update.sender.clone(),
                        activity_id: update.activity_id.clone(),
                        target_inbox: inbox.clone(),
                        payload: update.payload.clone(),
                        operation_id: update.operation_id,
                        unit_id: update.unit_id,
                        signing_key_id: update.key.text(),
                        signing_key_revision: update.key_revision,
                        owner_gen: update.owner_gen,
                        not_before: plan.now,
                    },
                )
                .await?;
        }
        repository
            .update_unit(
                conn,
                update.unit_id,
                &UnitUpdate {
                    counts: Some(serde_json::json!({
                        "total": update.inboxes.len(),
                        "no_inbox": update.no_inbox,
                    })),
                    ..Default::default()
                },
            )
            .await?;
    }
    Ok(())
}
