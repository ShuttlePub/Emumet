//! Persistence of the master key password versions, the write-version state row (lock point 5),
//! the per-process observations (lock point 6) and the key notifications (E1-P).
//!
//! A version is identified by a fingerprint (Argon2id of the password and the version's salt), never
//! by a file name. All methods run on a caller-provided connection, so a caller composes them into
//! its own transaction; the lock order is documented on each method that takes a lock.

use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::entity::MasterKeyVersionId;
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

/// Attached to a `Concurrency` error when the write gate (SQLSTATE `EKW01`) rejected a write
/// because the key was prepared under another write version than the current one. The whole
/// transaction must be rolled back and retried from the preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteVersionChanged;

/// Attached when the process is not eligible to write key material (no valid observation, or its
/// observation is behind the current generation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotEligible;

/// Attached (to a `Timeout` error) when key material cannot be written or read because the master
/// key password version it needs is not visible to this process, or because the write retries
/// (3 attempts) were exhausted. The caller has not changed anything and may try again later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionUnavailable;

pub fn is_version_unavailable(report: &error_stack::Report<KernelError>) -> bool {
    report.downcast_ref::<VersionUnavailable>().is_some()
}

pub fn is_write_version_changed(report: &error_stack::Report<KernelError>) -> bool {
    report.downcast_ref::<WriteVersionChanged>().is_some()
}

pub fn is_not_eligible(report: &error_stack::Report<KernelError>) -> bool {
    report.downcast_ref::<NotEligible>().is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterKeyVersionState {
    Live,
    Lost,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterKeyVersion {
    pub id: MasterKeyVersionId,
    pub salt: Vec<u8>,
    pub fingerprint: Vec<u8>,
    pub state: MasterKeyVersionState,
}

/// The single state row: the version new ciphertext is written under (`None` until the first
/// initialisation) and the generation counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterKeyState {
    pub write_version: Option<MasterKeyVersionId>,
    pub gen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitializeOutcome {
    /// The state row was uninitialised; version 1 was registered and set as the write version.
    Initialized(MasterKeyVersionId),
    /// Another process initialised it first (or it was initialised before); nothing was written.
    AlreadyInitialized(MasterKeyVersionId),
}

/// What a process verified at `t0` about the password files it can see (E1-P OB1 to OB3).
#[derive(Debug, Clone, PartialEq)]
pub struct ObservationResult {
    pub t0: OffsetDateTime,
    pub gen: i64,
    /// `(operation id, confirm epoch)` pairs the process saw; empty until re-encryption exists.
    pub epochs: Vec<(i64, i64)>,
    pub versions: Vec<MasterKeyVersionId>,
    /// `{"current": bool, "next": bool}`: which password file slots were usable.
    pub slots_current: bool,
    pub slots_next: bool,
    pub degraded: bool,
}

/// One process start's row in the observation table.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub boot_id: String,
    pub process_label: String,
    pub heartbeat_at: OffsetDateTime,
    pub result: Option<ObservationResult>,
}

pub trait MasterKeyRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// Reads the state row without locking it.
    fn state(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<MasterKeyState, KernelError>> + Send;

    fn versions(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<MasterKeyVersion>, KernelError>> + Send;

    /// The initialisation transaction (E1-P IN2). Takes the state row FOR UPDATE; when
    /// `write_version` is set it changes nothing and returns [`InitializeOutcome::AlreadyInitialized`].
    /// When ciphertext without a version exists in either key table it writes nothing and fails with
    /// `Rejected` (message `unversioned_ciphertext`). Otherwise registers version 1 and sets it as
    /// the write version (gen +1). Run it in a transaction.
    fn initialize(
        &self,
        executor: &mut Self::Connection,
        salt: &[u8],
        fingerprint: &[u8],
    ) -> impl Future<Output = error_stack::Result<InitializeOutcome, KernelError>> + Send;

    /// The degraded test (E1-P DG1) evaluated against the database right now: true when an active
    /// key with ciphertext exists and no unmarked active key with ciphertext is written under one of
    /// `visible`.
    fn is_degraded(
        &self,
        executor: &mut Self::Connection,
        visible: &[MasterKeyVersionId],
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// The distinct versions unmarked active keys with ciphertext are written under, and the number
    /// of such keys per version, for the version-unavailable notification (NT4).
    fn active_key_versions(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<(MasterKeyVersionId, i64)>, KernelError>> + Send;

    /// Records an observation. Takes the state row FOR SHARE first (lock point 5, before the
    /// observation row, point 6), so it serialises with a transaction that holds it FOR UPDATE.
    /// With `result` it also replaces the verified result; the generation in it must equal the
    /// current generation or nothing is written and `Ok(false)` is returned.
    fn record_observation(
        &self,
        executor: &mut Self::Connection,
        observation: &Observation,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// The database's clock (`clock_timestamp()`), the reference of every observation time.
    fn database_time(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<OffsetDateTime, KernelError>> + Send;

    /// O2 (E1-P OB7): whether the process `boot_id` may write key material now. True when its
    /// latest verified result is younger than 60 seconds (database time) and was verified at the
    /// current generation. Reads the observation row without locking it.
    fn is_eligible(
        &self,
        executor: &mut Self::Connection,
        boot_id: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Observations of processes that were alive (heartbeat within `alive_for_secs`) at the
    /// database's current time.
    fn live_observations(
        &self,
        executor: &mut Self::Connection,
        alive_for_secs: i64,
    ) -> impl Future<Output = error_stack::Result<Vec<Observation>, KernelError>> + Send;

    /// Deletes observations whose heartbeat is older than a day. Returns the number deleted.
    fn purge_observations(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    /// Opens a notification unless one with the same (kind, target) is already open.
    /// Returns whether a row was inserted.
    fn open_notification(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        target: &str,
        reason: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Resolves the open notification of (kind, target), if any. Returns whether one was resolved.
    fn resolve_notification(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        target: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Open notifications of a kind, as `(target, reason)`.
    fn open_notifications(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
    ) -> impl Future<Output = error_stack::Result<Vec<(String, String)>, KernelError>> + Send;

    /// Lock point (5) FOR UPDATE: the state row. A transaction that holds it waits for the
    /// in-flight writers of key ciphertext and fails the writers that start later under an older
    /// write version (E1-P G1).
    fn lock_state(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<MasterKeyState, KernelError>> + Send;

    /// Registers a version (the caller holds (5) FOR UPDATE).
    fn register_version(
        &self,
        executor: &mut Self::Connection,
        salt: &[u8],
        fingerprint: &[u8],
    ) -> impl Future<Output = error_stack::Result<MasterKeyVersionId, KernelError>> + Send;

    /// Sets the write version and bumps `gen`; returns the new generation (the caller holds (5)
    /// FOR UPDATE).
    fn set_write_version(
        &self,
        executor: &mut Self::Connection,
        version: MasterKeyVersionId,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    /// Declares versions lost.
    fn mark_versions_lost(
        &self,
        executor: &mut Self::Connection,
        versions: &[MasterKeyVersionId],
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// The `(operation id, confirm_epoch)` of every unfinished re-encryption that is in its
    /// confirmation stage (what O1 reads, E1-P OB2).
    fn confirming_epochs(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Vec<(i64, i64)>, KernelError>> + Send;

    /// Appends an audit event (`initiator` is `system`, `admin`, `cli` or `test`).
    fn append_event(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        initiator: &str,
        reason: &str,
        detail: serde_json::Value,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;
}

pub trait DependOnMasterKeyRepository: Sync + Send + DependOnDatabaseConnection {
    type MasterKeyRepository: MasterKeyRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn master_key_repository(&self) -> &Self::MasterKeyRepository;
}
