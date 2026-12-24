//! Persistence of rotation operations, reservations, batches / units, owner locks, key state
//! transitions and the delivery rows a rotation depends on (E1-R A1, B1; E1-0 1.5).
//!
//! Every method runs on the caller's connection so that a caller composes them into one transaction.
//! The lock order of E1-0 1.5 (control, operation, owner, key rows, master key state, observation,
//! delivery job) is the caller's responsibility; each method documents the lock it takes.

use crate::crypto::EncryptedPrivateKey;
use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::entity::{
    Batch, BatchId, BatchStage, CasOutcome, Completion, DeliveryOutcomeRow, DeliverySummary,
    KeyOwner, KeyRecord, KeyRef, KeyRequest, KeyStateClass, KeyTransition, MasterKeyVersionId,
    NewOperation, NewUnit, Operation, OperationId, OwnerState, ProfileId, StoredCiphertext,
    UndecryptableReason, Unit, UnitId, UnitOutcome, UnitStage,
};
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    None,
    Share,
    Update,
}

#[derive(Debug, Clone, Default)]
pub struct BatchUpdate {
    pub stage: Option<BatchStage>,
    pub locked_at: Option<OffsetDateTime>,
    pub deadline: Option<OffsetDateTime>,
    pub settled_at: Option<OffsetDateTime>,
    pub switch_due: Option<OffsetDateTime>,
    pub switched_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Default)]
pub struct UnitUpdate {
    pub stage: Option<UnitStage>,
    pub new_key: Option<KeyRef>,
    pub activity_id: Option<String>,
    pub outcome: Option<UnitOutcome>,
    pub frozen_b_u: Option<(OffsetDateTime, String)>,
    pub settled_at: Option<OffsetDateTime>,
    pub switched_at: Option<OffsetDateTime>,
    pub revoke_after: Option<OffsetDateTime>,
    pub counts: Option<serde_json::Value>,
    pub ended_at: Option<OffsetDateTime>,
}

/// A rotation's Update activity for one destination inbox.
#[derive(Debug, Clone)]
pub struct NewUpdateJob {
    pub id: i64,
    pub sender: ProfileId,
    pub activity_id: String,
    pub target_inbox: String,
    pub payload: String,
    pub operation_id: OperationId,
    pub unit_id: UnitId,
    pub signing_key_id: String,
    pub signing_key_revision: i64,
    pub owner_gen: i64,
    pub not_before: OffsetDateTime,
}

/// What the decision transaction reads of a claimed job (under its row lock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionJob {
    pub state: String,
    pub attempt_count: i32,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub operation_id: Option<OperationId>,
    pub unit_id: Option<UnitId>,
    pub signing_key_id: Option<String>,
    pub signing_key_revision: Option<i64>,
    pub owner_gen: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitJobCounts {
    /// Jobs of the unit that are not at an end (pending, in flight, retrying).
    pub open: i64,
    pub total: i64,
}

pub trait KeyOpsRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// `emumet_key_clock()`.
    fn now(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<OffsetDateTime, KernelError>> + Send;

    /// Lock point (1).
    fn lock_control(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn insert_operation(
        &self,
        executor: &mut Self::Connection,
        operation: &NewOperation,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<Operation, KernelError>> + Send;

    /// Lock point (2) when `lock` is `Update`.
    fn find_operation(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        lock: LockMode,
    ) -> impl Future<Output = error_stack::Result<Option<Operation>, KernelError>> + Send;

    /// Running and interrupted operations (the set S), oldest first. No lock.
    fn unfinished_operations(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<Operation>, KernelError>> + Send;

    /// Unfinished operations whose lease is empty, expired, or held by `worker`. No lock.
    fn runnable_operations(
        &self,
        executor: &mut Self::Connection,
        worker: &str,
    ) -> impl Future<Output = error_stack::Result<Vec<Operation>, KernelError>> + Send;

    /// Takes the lease of an unfinished operation whose lease is empty or expired (`lease_epoch` +1,
    /// which shuts a previous runner out) or that this worker already holds (epoch unchanged). The
    /// caller holds (2). Returns the operation as updated, or `None` when another runner holds a
    /// valid lease.
    fn take_lease(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        worker: &str,
        token: &str,
        duration: time::Duration,
    ) -> impl Future<Output = error_stack::Result<Option<Operation>, KernelError>> + Send;

    /// Locks the operation row (2) and checks that `token` / `epoch` is still the valid lease of an
    /// unfinished operation (E1-0 5.4). Returns the operation when it is.
    fn confirm_lease(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        token: &str,
        epoch: i64,
    ) -> impl Future<Output = error_stack::Result<Option<Operation>, KernelError>> + Send;

    /// Extends the lease when `token` / `epoch` still hold it. Takes (2).
    fn renew_lease(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        token: &str,
        epoch: i64,
        duration: time::Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    fn release_lease(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        token: &str,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn set_operation_stage(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        stage: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Marks the operation completed, clears its lease and stores `result`.
    fn complete_operation(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        completion: Completion,
        result: &serde_json::Value,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// The operation holding an unreleased reservation of `target`.
    fn target_holder(
        &self,
        executor: &mut Self::Connection,
        target: &str,
    ) -> impl Future<Output = error_stack::Result<Option<OperationId>, KernelError>> + Send;

    /// Takes a reservation; false when the target is already reserved. The caller holds (1).
    fn acquire_target(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
        kind: &str,
        target: &str,
        unit_id: Option<UnitId>,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    fn release_unit_targets(
        &self,
        executor: &mut Self::Connection,
        unit_id: UnitId,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    fn release_operation_targets(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    fn insert_batch(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
        seq: i32,
    ) -> impl Future<Output = error_stack::Result<Batch, KernelError>> + Send;

    fn insert_unit(
        &self,
        executor: &mut Self::Connection,
        unit: &NewUnit,
    ) -> impl Future<Output = error_stack::Result<Unit, KernelError>> + Send;

    fn batches(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<Vec<Batch>, KernelError>> + Send;

    fn units(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<Vec<Unit>, KernelError>> + Send;

    fn find_unit(
        &self,
        executor: &mut Self::Connection,
        id: UnitId,
    ) -> impl Future<Output = error_stack::Result<Option<Unit>, KernelError>> + Send;

    fn update_batch(
        &self,
        executor: &mut Self::Connection,
        id: BatchId,
        update: &BatchUpdate,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn update_unit(
        &self,
        executor: &mut Self::Connection,
        id: UnitId,
        update: &UnitUpdate,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Lock point (3) when `lock` is `Update` (every `FOR UPDATE` of the owner state is the
    /// serialisation point of locks, switches, marks and permissions; `Share` is the permission).
    fn owner_state(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        lock: LockMode,
    ) -> impl Future<Output = error_stack::Result<Option<OwnerState>, KernelError>> + Send;

    /// Locks the rows of `owners` FOR UPDATE in ascending order (owner kind, id) and returns them.
    fn lock_owner_states(
        &self,
        executor: &mut Self::Connection,
        owners: &[KeyOwner],
    ) -> impl Future<Output = error_stack::Result<Vec<OwnerState>, KernelError>> + Send;

    /// Sets the owner lock and bumps `gen`; returns the new `gen`. The caller holds (3) FOR UPDATE.
    fn lock_owner(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        operation_id: OperationId,
        locked_at: OffsetDateTime,
        deadline: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    /// Clears the owner lock and bumps `gen`.
    fn unlock_owner(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    /// Bumps `gen` without changing the lock (a switch of an unlocked owner).
    fn bump_owner_gen(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    /// All key rows of the owner in id order (lock point (4) when `lock` is `Update`).
    fn owner_keys(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        lock: LockMode,
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;

    /// The Profile's key rows and the operation that holds its owner lock, read by one statement so
    /// that a switch committed between two statements cannot mix the two (E1-R AD2). No lock.
    fn profile_actor_keys(
        &self,
        executor: &mut Self::Connection,
        profile: &ProfileId,
    ) -> impl Future<Output = error_stack::Result<(Option<OperationId>, Vec<KeyRecord>), KernelError>>
           + Send;

    fn find_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> impl Future<Output = error_stack::Result<Option<KeyRecord>, KernelError>> + Send;

    /// Changes the state of a key (revision +1). False when the key is not at `expected_revision`.
    fn transition_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        transition: KeyTransition,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// KeyMaterialStore `erase` (E1-0 section 4): the ciphertext becomes NULL with `erased_at` and
    /// revision +1. Only for a retired or revoked key; false when there is nothing to erase.
    fn erase_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// KeyMaterialStore `reencrypt_cas` (E1-0 section 4): writes `ciphertext` under `to_version` only
    /// if the row is still at `expected_revision`, written under `from_version`, has its ciphertext
    /// and no mark. Revision is not changed. A zero-row update is classified by reading the row again.
    fn reencrypt_cas(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        from_version: MasterKeyVersionId,
        to_version: MasterKeyVersionId,
        ciphertext: &EncryptedPrivateKey,
    ) -> impl Future<Output = error_stack::Result<CasOutcome, KernelError>> + Send;

    /// The Profile's rows when it has none, the sender's follow destinations, ... see the unit
    /// delivery methods below.
    fn create_update_job(
        &self,
        executor: &mut Self::Connection,
        job: &NewUpdateJob,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Locks the job row (lock point (7)) and reads what the decision needs.
    fn lock_job_for_decision(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
    ) -> impl Future<Output = error_stack::Result<Option<DecisionJob>, KernelError>> + Send;

    /// The owner restriction rule the claim applies (suspended, banned or deleted owner Account).
    fn owner_restricted(
        &self,
        executor: &mut Self::Connection,
        profile: &ProfileId,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Records a permitted send: extends the lease and writes the signing key and the time.
    fn permit_send(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
        lease_extension: time::Duration,
        key: &KeyRef,
        key_revision: i64,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// The distinct inboxes an Update of `sender` goes to (E1-R UP1): the inbox of the Follow job of
    /// each accepted follow of a remote actor the sender follows, and of the Accept job of each
    /// accepted follow by a remote actor. The second value is the number of such follows that have
    /// no inbox on record. Under the relationship lock the caller holds.
    fn update_destinations(
        &self,
        executor: &mut Self::Connection,
        sender: &ProfileId,
    ) -> impl Future<Output = error_stack::Result<(Vec<String>, i64), KernelError>> + Send;

    /// Cancels a job that is not at an end, clearing its lease (E1-R OC2). False when it is already
    /// at an end. Takes (7).
    fn cancel_job(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
        reason: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Cancels the unit's jobs that are not at an end. Returns how many were cancelled.
    fn cancel_unit_jobs(
        &self,
        executor: &mut Self::Connection,
        unit_id: UnitId,
        reason: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    /// Cancels the not-yet-ended Update jobs of a sender that belong to another unit (FS1).
    fn supersede_owner_updates(
        &self,
        executor: &mut Self::Connection,
        sender: &ProfileId,
        except_unit: Option<UnitId>,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    fn unit_job_counts(
        &self,
        executor: &mut Self::Connection,
        unit_id: UnitId,
    ) -> impl Future<Output = error_stack::Result<UnitJobCounts, KernelError>> + Send;

    fn unit_outcomes(
        &self,
        executor: &mut Self::Connection,
        unit_id: UnitId,
    ) -> impl Future<Output = error_stack::Result<Vec<DeliveryOutcomeRow>, KernelError>> + Send;

    /// Writes an audit row (`key_events`, append only).
    fn record_event(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        initiator: &str,
        operation_id: Option<OperationId>,
        reason: &str,
        detail: &serde_json::Value,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Every active key of both tables: the Profile keys in id order (also of Profiles without a
    /// row), then the instance key. No lock. The one query the snapshot of a bulk rotation and its
    /// digest are made from (E1-0 5.2).
    fn active_keys(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;

    /// The units of one batch in id order.
    fn batch_units(
        &self,
        executor: &mut Self::Connection,
        batch_id: BatchId,
    ) -> impl Future<Output = error_stack::Result<Vec<Unit>, KernelError>> + Send;

    /// How many units of the operation have not ended.
    fn unfinished_unit_count(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    /// The ended units of the operation by outcome.
    fn unit_outcome_counts(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<Vec<(String, i64)>, KernelError>> + Send;

    /// The Update jobs that were created for the operation (or one batch) and what was decided
    /// about them (E1-R CT3). Read from the decisions each time.
    fn delivery_summary(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
        batch_id: Option<BatchId>,
    ) -> impl Future<Output = error_stack::Result<DeliverySummary, KernelError>> + Send;

    /// Rows of the remaining set (a ciphertext that is marked or not under `write_version`) of both
    /// tables, Profile keys first, optionally of one class (E1-P RB3). No lock.
    fn remaining_keys(
        &self,
        executor: &mut Self::Connection,
        write_version: Option<MasterKeyVersionId>,
        class: Option<KeyStateClass>,
        limit: i64,
        offset: i64,
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;

    /// How many rows of the remaining set are in each class: (aead, version_lost, pending).
    fn remaining_key_counts(
        &self,
        executor: &mut Self::Connection,
        write_version: Option<MasterKeyVersionId>,
    ) -> impl Future<Output = error_stack::Result<(i64, i64, i64), KernelError>> + Send;

    /// The unfinished rebuild unit that is replacing `key`, if there is one: (operation, unit,
    /// planned opaque).
    fn open_rebuild_unit(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> impl Future<Output = error_stack::Result<Option<(OperationId, UnitId, String)>, KernelError>>
           + Send;

    /// Profile keys of the revoked-after sweeper: retired keys whose `revoke_after` has passed.
    fn keys_due_for_revoke(
        &self,
        executor: &mut Self::Connection,
        now: OffsetDateTime,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;

    /// Lock point (2): every unfinished operation FOR UPDATE, in ascending id order (the set S).
    fn lock_unfinished_operations(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<Operation>, KernelError>> + Send;

    /// Writes the interruption state of an operation (E1-0 1.3): `reason` `None` is `running`.
    /// Writes only what changed. The caller holds (1) and (2).
    fn set_interruption(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        reason: Option<&str>,
        causes: &serde_json::Value,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Starts a confirmation: `confirm_epoch` +1 and stage `confirming`. Returns the new epoch.
    fn begin_confirmation(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    fn set_held_versions(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        held: &serde_json::Value,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Completes the operation as `ended_by_recovery(recovery_id)`: lease cleared, `lease_epoch` +1
    /// (E1-0 2.4).
    fn end_operation_by_recovery(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        recovery_id: Option<OperationId>,
        result: &serde_json::Value,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Records the recovery operation on operations that were ended before it existed.
    fn link_ended_operations(
        &self,
        executor: &mut Self::Connection,
        ids: &[OperationId],
        recovery_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// A re-encryption becomes the recovery operation (E1-0 2.4): phase `recovery`, write version
    /// `version`, lease cleared and `lease_epoch` +1, held versions cleared, `running`.
    fn convert_to_recovery(
        &self,
        executor: &mut Self::Connection,
        id: OperationId,
        version: MasterKeyVersionId,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Releases one reservation of `operation_id`.
    fn release_target(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
        target: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    /// The operation's unreleased reservations: (kind, target, unit).
    fn operation_targets(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<Vec<(String, String, Option<UnitId>)>, KernelError>>
           + Send;

    fn insert_request(
        &self,
        executor: &mut Self::Connection,
        request: &NewKeyRequest,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<KeyRequest, KernelError>> + Send;

    fn requests(
        &self,
        executor: &mut Self::Connection,
        operation_id: OperationId,
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRequest>, KernelError>> + Send;

    fn resolve_request(
        &self,
        executor: &mut Self::Connection,
        unit_id: UnitId,
        state: &str,
        new_key_id_uri: Option<&str>,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// The open request that replaces `key`, if any.
    fn open_request_for_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> impl Future<Output = error_stack::Result<Option<KeyRequest>, KernelError>> + Send;

    /// The stored ciphertext of a key row (None when it has been erased or the key does not exist).
    fn key_ciphertext(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> impl Future<Output = error_stack::Result<Option<StoredCiphertext>, KernelError>> + Send;

    /// Puts the mark on a key (revision +1) when it is still at `expected_revision`, has its
    /// ciphertext and no mark. False otherwise.
    fn mark_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        reason: UndecryptableReason,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// The active, unmarked keys with ciphertext that are written under one of `versions`, in id
    /// order (the set a declaration marks). No lock.
    fn active_keys_of_versions(
        &self,
        executor: &mut Self::Connection,
        versions: &[MasterKeyVersionId],
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;

    /// Locks the given key rows FOR UPDATE in the order of E1-0 1.5 (Profile keys by id, then the
    /// instance key) and returns them as they are.
    fn lock_keys(
        &self,
        executor: &mut Self::Connection,
        keys: &[KeyRef],
    ) -> impl Future<Output = error_stack::Result<Vec<KeyRecord>, KernelError>> + Send;
}

#[derive(Debug, Clone)]
pub struct NewKeyRequest {
    pub operation_id: OperationId,
    pub unit_id: UnitId,
    pub owner: KeyOwner,
    pub old_key_id: String,
    pub planned_opaque: String,
}

pub trait DependOnKeyOpsRepository: Sync + Send + DependOnDatabaseConnection {
    type KeyOpsRepository: KeyOpsRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn key_ops_repository(&self) -> &Self::KeyOpsRepository;
}
