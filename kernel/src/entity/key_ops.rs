//! Rotation operations, their reservations, batches and units (E1-0 section 1.3 / 2, E1-R A1).
//!
//! These are plain data types: the rules (what may happen when) live in the application layer, the
//! SQL in the driver.

use crate::crypto::SigningAlgorithm;
use crate::entity::{
    InstanceSigningKeyId, KeyState, MasterKeyVersionId, ProfileId, SigningKeyId,
    UndecryptableReason,
};
use crate::KernelError;
use error_stack::Report;
use time::OffsetDateTime;

pub type OperationId = i64;
pub type BatchId = i64;
pub type UnitId = i64;

/// The owner of signing keys: one Profile, or the instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyOwner {
    Profile(ProfileId),
    Instance,
}

impl KeyOwner {
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Profile(_) => "profile",
            Self::Instance => "instance",
        }
    }

    /// 0 for the instance.
    pub fn id(&self) -> i64 {
        match self {
            Self::Profile(id) => *id.as_ref(),
            Self::Instance => 0,
        }
    }

    /// `profile:<id>` or `instance` (the reservation target).
    pub fn target(&self) -> String {
        match self {
            Self::Profile(id) => format!("profile:{}", id.as_ref()),
            Self::Instance => "instance".to_string(),
        }
    }

    pub fn from_parts(kind: &str, id: i64) -> error_stack::Result<Self, KernelError> {
        match (kind, id) {
            ("profile", id) => Ok(Self::Profile(ProfileId::new(id))),
            ("instance", 0) => Ok(Self::Instance),
            _ => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown key owner: {kind} {id}"))),
        }
    }
}

/// One key row of either table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyRef {
    Profile(SigningKeyId),
    Instance(InstanceSigningKeyId),
}

impl KeyRef {
    /// A Profile key id as decimal digits, an instance key id as its hex characters.
    pub fn text(&self) -> String {
        match self {
            Self::Profile(id) => id.as_ref().to_string(),
            Self::Instance(id) => id.as_str().to_string(),
        }
    }

    pub fn from_text(owner: &KeyOwner, text: &str) -> error_stack::Result<Self, KernelError> {
        match owner {
            KeyOwner::Profile(_) => text
                .parse::<i64>()
                .map(|id| Self::Profile(SigningKeyId::new(id)))
                .map_err(|_| {
                    Report::new(KernelError::Internal)
                        .attach_printable(format!("invalid Profile key id: {text}"))
                }),
            KeyOwner::Instance => Ok(Self::Instance(InstanceSigningKeyId::parse(text)?)),
        }
    }
}

/// A key row, seen the same way whichever table it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRecord {
    pub key: KeyRef,
    pub owner: KeyOwner,
    pub revision: i64,
    pub algorithm: SigningAlgorithm,
    pub scheme: String,
    pub key_id_uri: String,
    pub public_key_pem: String,
    pub created_at: OffsetDateTime,
    pub published_at: Option<OffsetDateTime>,
    pub activated_at: Option<OffsetDateTime>,
    pub retired_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub revoke_after: Option<OffsetDateTime>,
    pub erased_at: Option<OffsetDateTime>,
    pub pw_version: Option<MasterKeyVersionId>,
    pub undecryptable: Option<(OffsetDateTime, UndecryptableReason)>,
    pub has_ciphertext: bool,
}

impl KeyRecord {
    pub fn state(&self) -> KeyState {
        if self.revoked_at.is_some() {
            KeyState::Revoked
        } else if self.retired_at.is_some() {
            KeyState::Retired
        } else if self.activated_at.is_some() {
            KeyState::Active
        } else if self.published_at.is_some() {
            KeyState::Published
        } else {
            KeyState::Prepared
        }
    }

    pub fn is_marked(&self) -> bool {
        self.undecryptable.is_some()
    }
}

/// A change of a key's state (E1-0 1.1). `Retire` and `Revoke` leave the ciphertext to be erased by
/// the caller in the same transaction ([`KeyOpsRepository::erase_key`]).
///
/// [`KeyOpsRepository::erase_key`]: crate::repository::KeyOpsRepository::erase_key
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTransition {
    Publish(OffsetDateTime),
    Activate(OffsetDateTime),
    Retire {
        at: OffsetDateTime,
        revoke_after: Option<OffsetDateTime>,
    },
    Revoke(OffsetDateTime),
}

/// The result of the write-back CAS of a re-encrypted key, or why it was not written (E1-0 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasOutcome {
    Written,
    /// The ciphertext is NULL (erased by a transition): remove the row from the remaining set.
    Erased,
    /// `pw_version` is already the write version: processed.
    AlreadyWritten,
    /// The key carries an undecryptable mark: it waits for a rebuild.
    Marked,
    /// Only the revision moved: read again and retry (bounded by the caller).
    RevisionChanged,
    NotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    RotateProfile,
    RotateInstance,
    Bulk,
    Rebuild,
    Reencrypt,
}

impl OperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RotateProfile => "rotate_profile",
            Self::RotateInstance => "rotate_instance",
            Self::Bulk => "bulk",
            Self::Rebuild => "rebuild",
            Self::Reencrypt => "reencrypt",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        Ok(match raw {
            "rotate_profile" => Self::RotateProfile,
            "rotate_instance" => Self::RotateInstance,
            "bulk" => Self::Bulk,
            "rebuild" => Self::Rebuild,
            "reencrypt" => Self::Reencrypt,
            other => {
                return Err(Report::new(KernelError::Internal)
                    .attach_printable(format!("unknown operation kind: {other}")))
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationMode {
    Normal,
    Immediate,
}

impl OperationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Immediate => "immediate",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "normal" => Ok(Self::Normal),
            "immediate" => Ok(Self::Immediate),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown operation mode: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationClass {
    Primary,
    Emergency,
}

impl OperationClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Emergency => "emergency",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "primary" => Ok(Self::Primary),
            "emergency" => Ok(Self::Emergency),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown operation class: {other}"))),
        }
    }

    /// An immediate rotation is an emergency; everything else is primary (E1-0 1.3).
    pub const fn of(kind: OperationKind, mode: OperationMode) -> Self {
        match (kind, mode) {
            (
                OperationKind::RotateProfile | OperationKind::RotateInstance,
                OperationMode::Immediate,
            ) => Self::Emergency,
            _ => Self::Primary,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationState {
    Running,
    Interrupted,
    Completed,
}

impl OperationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Interrupted => "interrupted",
            Self::Completed => "completed",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "running" => Ok(Self::Running),
            "interrupted" => Ok(Self::Interrupted),
            "completed" => Ok(Self::Completed),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown operation state: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Completion {
    Done,
    EndedByRecovery,
}

impl Completion {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::EndedByRecovery => "ended_by_recovery",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "done" => Ok(Self::Done),
            "ended_by_recovery" => Ok(Self::EndedByRecovery),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown completion: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Initiator {
    System,
    Admin,
    Cli,
    Test,
}

impl Initiator {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Admin => "admin",
            Self::Cli => "cli",
            Self::Test => "test",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "system" => Ok(Self::System),
            "admin" => Ok(Self::Admin),
            "cli" => Ok(Self::Cli),
            "test" => Ok(Self::Test),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown initiator: {other}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    pub id: OperationId,
    pub kind: OperationKind,
    pub mode: OperationMode,
    pub class: OperationClass,
    pub state: OperationState,
    pub interrupt_reason: Option<String>,
    pub completion: Option<Completion>,
    pub stage: String,
    pub initiator: Initiator,
    pub reason: String,
    pub lease_owner: Option<String>,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<OffsetDateTime>,
    pub lease_epoch: i64,
    pub confirm_epoch: i64,
    pub result: serde_json::Value,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub finished_at: Option<OffsetDateTime>,
    /// `reencrypting` or `recovery` for a re-encryption (E1-0 1.3), else `None`.
    pub phase: Option<OperationPhase>,
    /// The version a re-encryption converts to (W; N in a recovery).
    pub write_version: Option<MasterKeyVersionId>,
    /// `[{"version": v, "lease_epoch": e}]`: C-25 values accepted (E1-P RE5). Never a password.
    pub held_versions: serde_json::Value,
    /// `[{"boot_id": ..., "version": ...}]`: what an interruption waits for (E1-P RE3).
    pub interrupt_causes: serde_json::Value,
}

impl Operation {
    pub fn is_unfinished(&self) -> bool {
        self.state != OperationState::Completed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationPhase {
    Reencrypting,
    Recovery,
}

impl OperationPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reencrypting => "reencrypting",
            Self::Recovery => "recovery",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "reencrypting" => Ok(Self::Reencrypting),
            "recovery" => Ok(Self::Recovery),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("unknown operation phase: {other}"))),
        }
    }
}

/// One request of a rebuild into a re-encryption (R4, E1-P RB1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRequest {
    pub id: i64,
    pub operation_id: OperationId,
    pub unit_id: UnitId,
    pub owner: KeyOwner,
    pub old_key_id: String,
    pub planned_opaque: String,
    /// `open`, `done` or `ended_by_recovery`.
    pub state: String,
    pub new_key_id_uri: Option<String>,
}

/// The ciphertext of a key row as stored, with what the write-back CAS needs (E1-0 section 4).
#[derive(Debug, Clone)]
pub struct StoredCiphertext {
    pub revision: i64,
    pub pw_version: Option<MasterKeyVersionId>,
    pub marked: bool,
    pub ciphertext: crate::crypto::EncryptedPrivateKey,
}

#[derive(Debug, Clone)]
pub struct NewOperation {
    pub kind: OperationKind,
    pub mode: OperationMode,
    pub initiator: Initiator,
    pub reason: String,
    pub stage: String,
    pub phase: Option<OperationPhase>,
    pub write_version: Option<MasterKeyVersionId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BatchStage {
    Pending,
    Preparing,
    Locked,
    Settled,
    Finished,
}

impl BatchStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Preparing => "preparing",
            Self::Locked => "locked",
            Self::Settled => "settled",
            Self::Finished => "finished",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        Ok(match raw {
            "pending" => Self::Pending,
            "preparing" => Self::Preparing,
            "locked" => Self::Locked,
            "settled" => Self::Settled,
            "finished" => Self::Finished,
            other => {
                return Err(Report::new(KernelError::Internal)
                    .attach_printable(format!("unknown batch stage: {other}")))
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Batch {
    pub id: BatchId,
    pub operation_id: OperationId,
    pub seq: i32,
    pub stage: BatchStage,
    pub locked_at: Option<OffsetDateTime>,
    pub deadline: Option<OffsetDateTime>,
    pub settled_at: Option<OffsetDateTime>,
    pub switch_due: Option<OffsetDateTime>,
    pub switched_at: Option<OffsetDateTime>,
    pub finished_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitStage {
    Pending,
    Prepared,
    Locked,
    Published,
    Ended,
}

impl UnitStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Prepared => "prepared",
            Self::Locked => "locked",
            Self::Published => "published",
            Self::Ended => "ended",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        Ok(match raw {
            "pending" => Self::Pending,
            "prepared" => Self::Prepared,
            "locked" => Self::Locked,
            "published" => Self::Published,
            "ended" => Self::Ended,
            other => {
                return Err(Report::new(KernelError::Internal)
                    .attach_printable(format!("unknown unit stage: {other}")))
            }
        })
    }
}

/// How a unit ended (E1-R SW3 / MK1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnitOutcome {
    Switched,
    Superseded,
    SkippedMarked,
    NoActor,
    Restricted,
    /// A declaration of loss ended the unit before it switched (E1-R DE2).
    OperationEnded,
}

impl UnitOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Switched => "switched",
            Self::Superseded => "superseded",
            Self::SkippedMarked => "skipped_marked",
            Self::NoActor => "no_actor",
            Self::Restricted => "restricted",
            Self::OperationEnded => "operation_ended",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        Ok(match raw {
            "switched" => Self::Switched,
            "superseded" => Self::Superseded,
            "skipped_marked" => Self::SkippedMarked,
            "no_actor" => Self::NoActor,
            "restricted" => Self::Restricted,
            "operation_ended" => Self::OperationEnded,
            other => {
                return Err(Report::new(KernelError::Internal)
                    .attach_printable(format!("unknown unit outcome: {other}")))
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Unit {
    pub id: UnitId,
    pub operation_id: OperationId,
    pub batch_id: BatchId,
    pub owner: KeyOwner,
    pub old_key: KeyRef,
    pub old_key_revision: i64,
    pub new_key: Option<KeyRef>,
    pub planned_opaque: String,
    pub activity_id: Option<String>,
    pub stage: UnitStage,
    pub outcome: Option<UnitOutcome>,
    pub frozen_b_u: Option<OffsetDateTime>,
    pub frozen_reason: Option<String>,
    pub settled_at: Option<OffsetDateTime>,
    pub switched_at: Option<OffsetDateTime>,
    pub revoke_after: Option<OffsetDateTime>,
    pub counts: serde_json::Value,
    pub ended_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone)]
pub struct NewUnit {
    pub operation_id: OperationId,
    pub batch_id: BatchId,
    pub owner: KeyOwner,
    pub old_key: KeyRef,
    pub old_key_revision: i64,
    pub planned_opaque: String,
}

/// The lock row of an owner (lock point 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerState {
    pub owner: KeyOwner,
    pub gen: i64,
    pub lock_op_id: Option<OperationId>,
    pub locked_at: Option<OffsetDateTime>,
    pub lock_deadline: Option<OffsetDateTime>,
}

impl OwnerState {
    pub fn is_locked(&self) -> bool {
        self.lock_op_id.is_some()
    }
}

/// What the delivery of one unit's Update activity came to (rows of `key_delivery_outcomes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryOutcomeRow {
    pub job_id: i64,
    pub outcome: String,
    pub reason: String,
    pub decided_at: OffsetDateTime,
}

/// The class of a key in the remaining set (E1-0 1.2, E1-P RB3): marked by a failed authentication,
/// marked because its master key version is lost, or not marked but not yet under the write version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyStateClass {
    Aead,
    VersionLost,
    Pending,
}

impl KeyStateClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aead => "aead",
            Self::VersionLost => "version_lost",
            Self::Pending => "pending",
        }
    }
}

/// What the delivery of the Update activities of an operation (or of one of its batches) came to:
/// the number of jobs that were created and the decisions made so far as `(outcome, reason, count)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeliverySummary {
    pub total: i64,
    pub decisions: Vec<(String, String, i64)>,
}

impl DeliverySummary {
    pub fn decided(&self) -> i64 {
        self.decisions.iter().map(|(_, _, count)| count).sum()
    }

    pub fn count_of(&self, outcome: &str) -> i64 {
        self.decisions
            .iter()
            .filter(|(candidate, _, _)| candidate == outcome)
            .map(|(_, _, count)| count)
            .sum()
    }
}

/// The delivery counts of a rotation unit (E1-R CT1 to CT3). The parts add up to `total`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveryCounts {
    pub total: i64,
    pub delivered: i64,
    pub failed: i64,
    pub deleted: i64,
    /// Cancelled by the deadline (`key_rotation_cutoff`) or by a marked old key (`key_marked`).
    pub cutoff: i64,
    pub operation_ended: i64,
    pub superseded: i64,
    pub in_progress: i64,
    /// Followers without an inbox (not in `total`).
    pub no_inbox: i64,
}

impl DeliveryCounts {
    pub fn parts_sum(&self) -> i64 {
        self.delivered
            + self.failed
            + self.deleted
            + self.cutoff
            + self.operation_ended
            + self.superseded
            + self.in_progress
    }
}
