//! PostgreSQL implementation of [`KeyOpsRepository`] (E1-R A1, B1). See the trait for the locks.

use super::master_key::map_key_write_error;
use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::crypto::{EncryptedPrivateKey, SigningAlgorithm};
use kernel::interfaces::repository::NewKeyRequest;
use kernel::interfaces::repository::{
    BatchUpdate, DecisionJob, DependOnKeyOpsRepository, KeyOpsRepository, LockMode, NewUpdateJob,
    UnitJobCounts, UnitUpdate,
};
use kernel::prelude::entity::KeyRequest;
use kernel::prelude::entity::{
    Batch, BatchStage, CasOutcome, Completion, DeliveryOutcomeRow, DeliverySummary, Initiator,
    InstanceSigningKeyId, KeyOwner, KeyRecord, KeyRef, KeyStateClass, KeyTransition,
    MasterKeyVersionId, NewOperation, NewUnit, Operation, OperationClass, OperationKind,
    OperationMode, OperationPhase, OperationState, OwnerState, ProfileId, SigningKeyId,
    StoredCiphertext, UndecryptableReason, Unit, UnitOutcome, UnitStage,
};
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

const OP_COLUMNS: &str = "id, kind, mode, class, state, interrupt_reason, completion, stage, initiator, reason, lease_owner, lease_token, lease_expires_at, lease_epoch, confirm_epoch, result, created_at, updated_at, finished_at, phase, write_version, held_versions, interrupt_causes";
const BATCH_COLUMNS: &str = "id, operation_id, seq, stage, locked_at, deadline, settled_at, switch_due, switched_at, finished_at";
const UNIT_COLUMNS: &str = "id, operation_id, batch_id, owner_kind, owner_id, old_key_id, old_key_revision, new_key_id, planned_opaque, activity_id, stage, outcome, frozen_b_u, frozen_reason, settled_at, switched_at, revoke_after, counts, ended_at";
const KEY_TAIL: &str = "algorithm, (encrypted_private_key IS NOT NULL) AS has_ciphertext, public_key_pem, key_id_uri, created_at, revoked_at, retired_at, revision, scheme, published_at, activated_at, revoke_after, erased_at, pw_version, undecryptable_at, undecryptable_reason";

fn lock_clause(lock: LockMode) -> &'static str {
    match lock {
        LockMode::None => "",
        LockMode::Share => " FOR SHARE",
        LockMode::Update => " FOR UPDATE",
    }
}

fn internal(message: String) -> Report<KernelError> {
    Report::new(KernelError::Internal).attach_printable(message)
}

#[derive(sqlx::FromRow)]
struct OpRow {
    id: i64,
    kind: String,
    mode: String,
    class: String,
    state: String,
    interrupt_reason: Option<String>,
    completion: Option<String>,
    stage: String,
    initiator: String,
    reason: String,
    lease_owner: Option<String>,
    lease_token: Option<String>,
    lease_expires_at: Option<OffsetDateTime>,
    lease_epoch: i64,
    confirm_epoch: i64,
    result: serde_json::Value,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    finished_at: Option<OffsetDateTime>,
    phase: Option<String>,
    write_version: Option<i64>,
    held_versions: serde_json::Value,
    interrupt_causes: serde_json::Value,
}

impl TryFrom<OpRow> for Operation {
    type Error = Report<KernelError>;
    fn try_from(r: OpRow) -> Result<Self, Self::Error> {
        Ok(Operation {
            id: r.id,
            kind: OperationKind::parse(&r.kind)?,
            mode: OperationMode::parse(&r.mode)?,
            class: OperationClass::parse(&r.class)?,
            state: OperationState::parse(&r.state)?,
            interrupt_reason: r.interrupt_reason,
            completion: r.completion.as_deref().map(Completion::parse).transpose()?,
            stage: r.stage,
            initiator: Initiator::parse(&r.initiator)?,
            reason: r.reason,
            lease_owner: r.lease_owner,
            lease_token: r.lease_token,
            lease_expires_at: r.lease_expires_at,
            lease_epoch: r.lease_epoch,
            confirm_epoch: r.confirm_epoch,
            result: r.result,
            created_at: r.created_at,
            updated_at: r.updated_at,
            finished_at: r.finished_at,
            phase: r.phase.as_deref().map(OperationPhase::parse).transpose()?,
            write_version: r.write_version.map(MasterKeyVersionId::new),
            held_versions: r.held_versions,
            interrupt_causes: r.interrupt_causes,
        })
    }
}

#[derive(sqlx::FromRow)]
struct BatchRow {
    id: i64,
    operation_id: i64,
    seq: i32,
    stage: String,
    locked_at: Option<OffsetDateTime>,
    deadline: Option<OffsetDateTime>,
    settled_at: Option<OffsetDateTime>,
    switch_due: Option<OffsetDateTime>,
    switched_at: Option<OffsetDateTime>,
    finished_at: Option<OffsetDateTime>,
}

impl TryFrom<BatchRow> for Batch {
    type Error = Report<KernelError>;
    fn try_from(r: BatchRow) -> Result<Self, Self::Error> {
        Ok(Batch {
            id: r.id,
            operation_id: r.operation_id,
            seq: r.seq,
            stage: BatchStage::parse(&r.stage)?,
            locked_at: r.locked_at,
            deadline: r.deadline,
            settled_at: r.settled_at,
            switch_due: r.switch_due,
            switched_at: r.switched_at,
            finished_at: r.finished_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct UnitRow {
    id: i64,
    operation_id: i64,
    batch_id: i64,
    owner_kind: String,
    owner_id: i64,
    old_key_id: String,
    old_key_revision: i64,
    new_key_id: Option<String>,
    planned_opaque: String,
    activity_id: Option<String>,
    stage: String,
    outcome: Option<String>,
    frozen_b_u: Option<OffsetDateTime>,
    frozen_reason: Option<String>,
    settled_at: Option<OffsetDateTime>,
    switched_at: Option<OffsetDateTime>,
    revoke_after: Option<OffsetDateTime>,
    counts: serde_json::Value,
    ended_at: Option<OffsetDateTime>,
}

impl TryFrom<UnitRow> for Unit {
    type Error = Report<KernelError>;
    fn try_from(r: UnitRow) -> Result<Self, Self::Error> {
        let owner = KeyOwner::from_parts(&r.owner_kind, r.owner_id)?;
        Ok(Unit {
            id: r.id,
            operation_id: r.operation_id,
            batch_id: r.batch_id,
            old_key: KeyRef::from_text(&owner, &r.old_key_id)?,
            old_key_revision: r.old_key_revision,
            new_key: r
                .new_key_id
                .as_deref()
                .map(|text| KeyRef::from_text(&owner, text))
                .transpose()?,
            owner,
            planned_opaque: r.planned_opaque,
            activity_id: r.activity_id,
            stage: UnitStage::parse(&r.stage)?,
            outcome: r.outcome.as_deref().map(UnitOutcome::parse).transpose()?,
            frozen_b_u: r.frozen_b_u,
            frozen_reason: r.frozen_reason,
            settled_at: r.settled_at,
            switched_at: r.switched_at,
            revoke_after: r.revoke_after,
            counts: r.counts,
            ended_at: r.ended_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct OwnerRow {
    owner_kind: String,
    owner_id: i64,
    gen: i64,
    lock_op_id: Option<i64>,
    locked_at: Option<OffsetDateTime>,
    lock_deadline: Option<OffsetDateTime>,
}

impl TryFrom<OwnerRow> for OwnerState {
    type Error = Report<KernelError>;
    fn try_from(r: OwnerRow) -> Result<Self, Self::Error> {
        Ok(OwnerState {
            owner: KeyOwner::from_parts(&r.owner_kind, r.owner_id)?,
            gen: r.gen,
            lock_op_id: r.lock_op_id,
            locked_at: r.locked_at,
            lock_deadline: r.lock_deadline,
        })
    }
}

#[derive(sqlx::FromRow)]
struct KeyRowWithLock {
    #[sqlx(flatten)]
    key: KeyRow,
    lock_op_id: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct KeyRow {
    id: String,
    owner_kind: String,
    owner_id: i64,
    algorithm: String,
    has_ciphertext: bool,
    public_key_pem: String,
    key_id_uri: String,
    created_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
    retired_at: Option<OffsetDateTime>,
    revision: i64,
    scheme: String,
    published_at: Option<OffsetDateTime>,
    activated_at: Option<OffsetDateTime>,
    revoke_after: Option<OffsetDateTime>,
    erased_at: Option<OffsetDateTime>,
    pw_version: Option<i64>,
    undecryptable_at: Option<OffsetDateTime>,
    undecryptable_reason: Option<String>,
}

impl TryFrom<KeyRow> for KeyRecord {
    type Error = Report<KernelError>;
    fn try_from(r: KeyRow) -> Result<Self, Self::Error> {
        let owner = KeyOwner::from_parts(&r.owner_kind, r.owner_id)?;
        let algorithm: SigningAlgorithm = serde_json::from_str(&format!("\"{}\"", r.algorithm))
            .map_err(|_| internal(format!("Invalid algorithm: {}", r.algorithm)))?;
        let undecryptable = match (r.undecryptable_at, r.undecryptable_reason) {
            (Some(at), Some(reason)) => Some((at, UndecryptableReason::parse(&reason)?)),
            _ => None,
        };
        Ok(KeyRecord {
            key: KeyRef::from_text(&owner, &r.id)?,
            owner,
            revision: r.revision,
            algorithm,
            scheme: r.scheme,
            key_id_uri: r.key_id_uri,
            public_key_pem: r.public_key_pem,
            created_at: r.created_at,
            published_at: r.published_at,
            activated_at: r.activated_at,
            retired_at: r.retired_at,
            revoked_at: r.revoked_at,
            revoke_after: r.revoke_after,
            erased_at: r.erased_at,
            pw_version: r.pw_version.map(MasterKeyVersionId::new),
            undecryptable,
            has_ciphertext: r.has_ciphertext,
        })
    }
}

fn profile_select() -> String {
    format!("SELECT id::text AS id, 'profile'::text AS owner_kind, profile_id AS owner_id, {KEY_TAIL} FROM profile_signing_keys")
}

fn instance_select() -> String {
    format!("SELECT id, 'instance'::text AS owner_kind, 0::bigint AS owner_id, {KEY_TAIL} FROM instance_signing_keys")
}

/// The table and id binding of a key.
fn key_table(key: &KeyRef) -> (&'static str, KeyBind) {
    match key {
        KeyRef::Profile(id) => ("profile_signing_keys", KeyBind::Number(*id.as_ref())),
        KeyRef::Instance(id) => (
            "instance_signing_keys",
            KeyBind::Text(id.as_str().to_string()),
        ),
    }
}

enum KeyBind {
    Number(i64),
    Text(String),
}

macro_rules! bind_key {
    ($query:expr, $bind:expr) => {
        match &$bind {
            KeyBind::Number(n) => $query.bind(*n),
            KeyBind::Text(t) => $query.bind(t.clone()),
        }
    };
}

pub struct PostgresKeyOpsRepository;

impl KeyOpsRepository for PostgresKeyOpsRepository {
    type Connection = PostgresConnection;

    async fn now(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<OffsetDateTime, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar("SELECT emumet_key_clock()")
            .fetch_one(con)
            .await
            .convert_error()
    }

    async fn lock_control(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("SELECT 1 FROM key_ops_control WHERE singleton FOR UPDATE")
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn insert_operation(
        &self,
        executor: &mut Self::Connection,
        operation: &NewOperation,
        now: OffsetDateTime,
    ) -> error_stack::Result<Operation, KernelError> {
        let con: &mut PgConnection = executor;
        let class = OperationClass::of(operation.kind, operation.mode);
        let result = sqlx::query_as::<_, OpRow>(&format!(
            "INSERT INTO key_operations (kind, mode, class, state, stage, initiator, reason, created_at, updated_at, phase, write_version) \
             VALUES ($1, $2, $3, 'running', $4, $5, $6, $7, $7, $8, $9) RETURNING {OP_COLUMNS}"
        ))
        .bind(operation.kind.as_str())
        .bind(operation.mode.as_str())
        .bind(class.as_str())
        .bind(&operation.stage)
        .bind(operation.initiator.as_str())
        .bind(&operation.reason)
        .bind(now)
        .bind(operation.phase.map(OperationPhase::as_str))
        .bind(operation.write_version.map(MasterKeyVersionId::get))
        .fetch_one(con)
        .await;
        match result {
            Ok(row) => Operation::try_from(row),
            Err(sqlx::Error::Database(e))
                if e.constraint() == Some("key_operations_one_primary") =>
            {
                Err(Report::new(KernelError::Concurrency)
                    .attach_printable("a primary key operation is already unfinished"))
            }
            Err(e) => Err::<Operation, sqlx::Error>(e).convert_error(),
        }
    }

    async fn find_operation(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        lock: LockMode,
    ) -> error_stack::Result<Option<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OpRow>(&format!(
            "SELECT {OP_COLUMNS} FROM key_operations WHERE id = $1{}",
            lock_clause(lock)
        ))
        .bind(id)
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(Operation::try_from)
        .transpose()
    }

    async fn unfinished_operations(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OpRow>(&format!(
            "SELECT {OP_COLUMNS} FROM key_operations WHERE state <> 'completed' ORDER BY id"
        ))
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Operation::try_from)
        .collect()
    }

    async fn runnable_operations(
        &self,
        executor: &mut Self::Connection,
        worker: &str,
    ) -> error_stack::Result<Vec<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OpRow>(&format!(
            "SELECT {OP_COLUMNS} FROM key_operations WHERE state <> 'completed' \
             AND (lease_owner IS NULL OR lease_expires_at <= emumet_key_clock() OR lease_owner = $1) ORDER BY id"
        ))
        .bind(worker)
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Operation::try_from)
        .collect()
    }

    async fn take_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        worker: &str,
        token: &str,
        duration: time::Duration,
    ) -> error_stack::Result<Option<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OpRow>(&format!(
            "UPDATE key_operations SET lease_owner = $2, lease_token = $3, \
               lease_expires_at = emumet_key_clock() + make_interval(secs => $4), \
               lease_epoch = CASE WHEN lease_owner IS NULL OR lease_expires_at <= emumet_key_clock() \
                                  THEN lease_epoch + 1 ELSE lease_epoch END, \
               updated_at = emumet_key_clock() \
             WHERE id = $1 AND state <> 'completed' \
               AND (lease_owner IS NULL OR lease_expires_at <= emumet_key_clock() OR lease_owner = $2) \
             RETURNING {OP_COLUMNS}"
        ))
        .bind(id)
        .bind(worker)
        .bind(token)
        .bind(duration.as_seconds_f64())
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(Operation::try_from)
        .transpose()
    }

    async fn confirm_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        token: &str,
        epoch: i64,
    ) -> error_stack::Result<Option<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        let row = sqlx::query_as::<_, OpRow>(&format!(
            "SELECT {OP_COLUMNS} FROM key_operations WHERE id = $1 FOR UPDATE"
        ))
        .bind(id)
        .fetch_optional(&mut *con)
        .await
        .convert_error()?;
        let Some(row) = row else { return Ok(None) };
        let valid_until: Option<OffsetDateTime> = row.lease_expires_at;
        let now: OffsetDateTime = sqlx::query_scalar("SELECT emumet_key_clock()")
            .fetch_one(con)
            .await
            .convert_error()?;
        let held = row.state != "completed"
            && row.lease_token.as_deref() == Some(token)
            && row.lease_epoch == epoch
            && valid_until.is_some_and(|at| at > now);
        if held {
            Ok(Some(Operation::try_from(row)?))
        } else {
            Ok(None)
        }
    }

    async fn renew_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        token: &str,
        epoch: i64,
        duration: time::Duration,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE key_operations SET lease_expires_at = emumet_key_clock() + make_interval(secs => $4) \
             WHERE id = $1 AND state <> 'completed' AND lease_token = $2 AND lease_epoch = $3 \
               AND lease_expires_at > emumet_key_clock()",
        )
        .bind(id)
        .bind(token)
        .bind(epoch)
        .bind(duration.as_seconds_f64())
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn release_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        token: &str,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operations SET lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL \
             WHERE id = $1 AND lease_token = $2",
        )
        .bind(id)
        .bind(token)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn set_operation_stage(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        stage: &str,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("UPDATE key_operations SET stage = $2, updated_at = $3 WHERE id = $1")
            .bind(id)
            .bind(stage)
            .bind(now)
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn complete_operation(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        completion: Completion,
        result: &serde_json::Value,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operations SET state = 'completed', completion = $2, result = $3, stage = 'done', \
               interrupt_reason = NULL, lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, \
               lease_epoch = lease_epoch + 1, finished_at = $4, updated_at = $4 \
             WHERE id = $1 AND state <> 'completed'",
        )
        .bind(id)
        .bind(completion.as_str())
        .bind(result)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn target_holder(
        &self,
        executor: &mut Self::Connection,
        target: &str,
    ) -> error_stack::Result<Option<i64>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar("SELECT operation_id FROM key_operation_targets WHERE target = $1 AND released_at IS NULL")
            .bind(target)
            .fetch_optional(con)
            .await
            .convert_error()
    }

    async fn acquire_target(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
        kind: &str,
        target: &str,
        unit_id: Option<i64>,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "INSERT INTO key_operation_targets (operation_id, kind, target, unit_id, acquired_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (target) WHERE released_at IS NULL DO NOTHING",
        )
        .bind(operation_id)
        .bind(kind)
        .bind(target)
        .bind(unit_id)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn release_unit_targets(
        &self,
        executor: &mut Self::Connection,
        unit_id: i64,
        now: OffsetDateTime,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query("UPDATE key_operation_targets SET released_at = $2 WHERE unit_id = $1 AND released_at IS NULL")
            .bind(unit_id)
            .bind(now)
            .execute(con)
            .await
            .convert_error()?;
        Ok(result.rows_affected())
    }

    async fn release_operation_targets(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
        now: OffsetDateTime,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query("UPDATE key_operation_targets SET released_at = $2 WHERE operation_id = $1 AND released_at IS NULL")
            .bind(operation_id)
            .bind(now)
            .execute(con)
            .await
            .convert_error()?;
        Ok(result.rows_affected())
    }

    async fn insert_batch(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
        seq: i32,
    ) -> error_stack::Result<Batch, KernelError> {
        let con: &mut PgConnection = executor;
        let row = sqlx::query_as::<_, BatchRow>(&format!(
            "INSERT INTO key_rotation_batches (operation_id, seq) VALUES ($1, $2) RETURNING {BATCH_COLUMNS}"
        ))
        .bind(operation_id)
        .bind(seq)
        .fetch_one(con)
        .await
        .convert_error()?;
        Batch::try_from(row)
    }

    async fn insert_unit(
        &self,
        executor: &mut Self::Connection,
        unit: &NewUnit,
    ) -> error_stack::Result<Unit, KernelError> {
        let con: &mut PgConnection = executor;
        let row = sqlx::query_as::<_, UnitRow>(&format!(
            "INSERT INTO key_rotation_units (operation_id, batch_id, owner_kind, owner_id, old_key_id, old_key_revision, planned_opaque) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {UNIT_COLUMNS}"
        ))
        .bind(unit.operation_id)
        .bind(unit.batch_id)
        .bind(unit.owner.kind())
        .bind(unit.owner.id())
        .bind(unit.old_key.text())
        .bind(unit.old_key_revision)
        .bind(&unit.planned_opaque)
        .fetch_one(con)
        .await
        .convert_error()?;
        Unit::try_from(row)
    }

    async fn batches(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<Vec<Batch>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, BatchRow>(&format!(
            "SELECT {BATCH_COLUMNS} FROM key_rotation_batches WHERE operation_id = $1 ORDER BY seq"
        ))
        .bind(operation_id)
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Batch::try_from)
        .collect()
    }

    async fn units(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<Vec<Unit>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, UnitRow>(&format!(
            "SELECT {UNIT_COLUMNS} FROM key_rotation_units WHERE operation_id = $1 ORDER BY id"
        ))
        .bind(operation_id)
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Unit::try_from)
        .collect()
    }

    async fn find_unit(
        &self,
        executor: &mut Self::Connection,
        id: i64,
    ) -> error_stack::Result<Option<Unit>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, UnitRow>(&format!(
            "SELECT {UNIT_COLUMNS} FROM key_rotation_units WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(Unit::try_from)
        .transpose()
    }

    async fn update_batch(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        update: &BatchUpdate,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_rotation_batches SET stage = COALESCE($2, stage), locked_at = COALESCE($3, locked_at), \
               deadline = COALESCE($4, deadline), settled_at = COALESCE($5, settled_at), \
               switch_due = COALESCE($6, switch_due), switched_at = COALESCE($7, switched_at), \
               finished_at = COALESCE($8, finished_at) WHERE id = $1",
        )
        .bind(id)
        .bind(update.stage.map(BatchStage::as_str))
        .bind(update.locked_at)
        .bind(update.deadline)
        .bind(update.settled_at)
        .bind(update.switch_due)
        .bind(update.switched_at)
        .bind(update.finished_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn update_unit(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        update: &UnitUpdate,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_rotation_units SET stage = COALESCE($2, stage), new_key_id = COALESCE($3, new_key_id), \
               activity_id = COALESCE($4, activity_id), outcome = COALESCE($5, outcome), \
               frozen_b_u = COALESCE($6, frozen_b_u), frozen_reason = COALESCE($7, frozen_reason), \
               settled_at = COALESCE($8, settled_at), switched_at = COALESCE($9, switched_at), \
               revoke_after = COALESCE($10, revoke_after), counts = COALESCE($11, counts), \
               ended_at = COALESCE($12, ended_at) WHERE id = $1",
        )
        .bind(id)
        .bind(update.stage.map(UnitStage::as_str))
        .bind(update.new_key.as_ref().map(KeyRef::text))
        .bind(update.activity_id.as_deref())
        .bind(update.outcome.map(UnitOutcome::as_str))
        .bind(update.frozen_b_u.as_ref().map(|(at, _)| *at))
        .bind(update.frozen_b_u.as_ref().map(|(_, reason)| reason.as_str()))
        .bind(update.settled_at)
        .bind(update.switched_at)
        .bind(update.revoke_after)
        .bind(update.counts.as_ref())
        .bind(update.ended_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn owner_state(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        lock: LockMode,
    ) -> error_stack::Result<Option<OwnerState>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OwnerRow>(&format!(
            "SELECT owner_kind, owner_id, gen, lock_op_id, locked_at, lock_deadline FROM key_owner_state \
             WHERE owner_kind = $1 AND owner_id = $2{}",
            lock_clause(lock)
        ))
        .bind(owner.kind())
        .bind(owner.id())
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(OwnerState::try_from)
        .transpose()
    }

    async fn lock_owner_states(
        &self,
        executor: &mut Self::Connection,
        owners: &[KeyOwner],
    ) -> error_stack::Result<Vec<OwnerState>, KernelError> {
        let mut sorted: Vec<&KeyOwner> = owners.iter().collect();
        sorted.sort_by(|a, b| (a.kind(), a.id()).cmp(&(b.kind(), b.id())));
        sorted.dedup();
        let mut states = Vec::new();
        for owner in sorted {
            if let Some(state) = self.owner_state(executor, owner, LockMode::Update).await? {
                states.push(state);
            }
        }
        Ok(states)
    }

    async fn lock_owner(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        operation_id: i64,
        locked_at: OffsetDateTime,
        deadline: OffsetDateTime,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            "UPDATE key_owner_state SET lock_op_id = $3, locked_at = $4, lock_deadline = $5, gen = gen + 1 \
             WHERE owner_kind = $1 AND owner_id = $2 RETURNING gen",
        )
        .bind(owner.kind())
        .bind(owner.id())
        .bind(operation_id)
        .bind(locked_at)
        .bind(deadline)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn unlock_owner(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            "UPDATE key_owner_state SET lock_op_id = NULL, locked_at = NULL, lock_deadline = NULL, gen = gen + 1 \
             WHERE owner_kind = $1 AND owner_id = $2 RETURNING gen",
        )
        .bind(owner.kind())
        .bind(owner.id())
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn bump_owner_gen(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar("UPDATE key_owner_state SET gen = gen + 1 WHERE owner_kind = $1 AND owner_id = $2 RETURNING gen")
            .bind(owner.kind())
            .bind(owner.id())
            .fetch_one(con)
            .await
            .convert_error()
    }

    async fn owner_keys(
        &self,
        executor: &mut Self::Connection,
        owner: &KeyOwner,
        lock: LockMode,
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows = match owner {
            KeyOwner::Profile(id) => {
                sqlx::query_as::<_, KeyRow>(&format!(
                    "{} WHERE profile_id = $1 ORDER BY id{}",
                    profile_select(),
                    lock_clause(lock)
                ))
                .bind(*id.as_ref())
                .fetch_all(con)
                .await
            }
            KeyOwner::Instance => {
                sqlx::query_as::<_, KeyRow>(&format!(
                    "{} ORDER BY created_at, id{}",
                    instance_select(),
                    lock_clause(lock)
                ))
                .fetch_all(con)
                .await
            }
        }
        .convert_error()?;
        rows.into_iter().map(KeyRecord::try_from).collect()
    }

    async fn profile_actor_keys(
        &self,
        executor: &mut Self::Connection,
        profile: &ProfileId,
    ) -> error_stack::Result<(Option<i64>, Vec<KeyRecord>), KernelError> {
        let con: &mut PgConnection = executor;
        let rows = sqlx::query_as::<_, KeyRowWithLock>(&format!(
            "SELECT id::text AS id, 'profile'::text AS owner_kind, profile_id AS owner_id, {KEY_TAIL}, \
             (SELECT lock_op_id FROM key_owner_state \
               WHERE owner_kind = 'profile' AND owner_id = $1) AS lock_op_id \
             FROM profile_signing_keys WHERE profile_id = $1 ORDER BY id"
        ))
        .bind(*profile.as_ref())
        .fetch_all(con)
        .await
        .convert_error()?;
        let lock = rows.first().and_then(|row| row.lock_op_id);
        let keys = rows
            .into_iter()
            .map(|row| KeyRecord::try_from(row.key))
            .collect::<Result<Vec<_>, _>>()?;
        Ok((lock, keys))
    }

    async fn find_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> error_stack::Result<Option<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let row = match key {
            KeyRef::Profile(id) => {
                sqlx::query_as::<_, KeyRow>(&format!("{} WHERE id = $1", profile_select()))
                    .bind(*id.as_ref())
                    .fetch_optional(con)
                    .await
            }
            KeyRef::Instance(id) => {
                sqlx::query_as::<_, KeyRow>(&format!("{} WHERE id = $1", instance_select()))
                    .bind(id.as_str())
                    .fetch_optional(con)
                    .await
            }
        }
        .convert_error()?;
        row.map(KeyRecord::try_from).transpose()
    }

    async fn transition_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        transition: KeyTransition,
    ) -> error_stack::Result<bool, KernelError> {
        let (table, bind) = key_table(key);
        let (set, guard, at, revoke_after) = match transition {
            KeyTransition::Publish(at) => (
                "published_at = $3",
                "activated_at IS NULL AND revoked_at IS NULL AND retired_at IS NULL",
                at,
                None,
            ),
            KeyTransition::Activate(at) => (
                "activated_at = $3",
                "activated_at IS NULL AND revoked_at IS NULL AND retired_at IS NULL",
                at,
                None,
            ),
            KeyTransition::Retire { at, revoke_after } => (
                "retired_at = $3, revoke_after = $4",
                "retired_at IS NULL AND revoked_at IS NULL",
                at,
                revoke_after,
            ),
            KeyTransition::Revoke(at) => ("revoked_at = $3", "revoked_at IS NULL", at, None),
        };
        let con: &mut PgConnection = executor;
        let sql = format!(
            "UPDATE {table} SET {set}, revision = revision + 1 WHERE id = $1 AND revision = $2 AND {guard}"
        );
        let query = bind_key!(sqlx::query(&sql), bind)
            .bind(expected_revision)
            .bind(at);
        let query = if matches!(transition, KeyTransition::Retire { .. }) {
            query.bind(revoke_after)
        } else {
            query
        };
        let result = query.execute(con).await.convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn erase_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let (table, bind) = key_table(key);
        let con: &mut PgConnection = executor;
        let sql = format!(
            "UPDATE {table} SET encrypted_private_key = NULL, erased_at = $2, revision = revision + 1 \
             WHERE id = $1 AND encrypted_private_key IS NOT NULL AND (retired_at IS NOT NULL OR revoked_at IS NOT NULL)"
        );
        let result = bind_key!(sqlx::query(&sql), bind)
            .bind(now)
            .execute(con)
            .await
            .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn reencrypt_cas(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        from_version: MasterKeyVersionId,
        to_version: MasterKeyVersionId,
        ciphertext: &EncryptedPrivateKey,
    ) -> error_stack::Result<CasOutcome, KernelError> {
        let (table, bind) = key_table(key);
        let json = serde_json::to_value(ciphertext).map_err(|e| {
            Report::from(e)
                .change_context(KernelError::Internal)
                .attach_printable("Failed to serialize the re-encrypted key")
        })?;
        let con: &mut PgConnection = executor;
        let sql = format!(
            "UPDATE {table} SET encrypted_private_key = $5, pw_version = $4 \
             WHERE id = $1 AND revision = $2 AND pw_version = $3 AND encrypted_private_key IS NOT NULL \
               AND undecryptable_at IS NULL"
        );
        let updated = bind_key!(sqlx::query(&sql), bind)
            .bind(expected_revision)
            .bind(from_version.get())
            .bind(to_version.get())
            .bind(&json)
            .execute(&mut *con)
            .await
            .map_err(map_key_write_error)?;
        if updated.rows_affected() == 1 {
            return Ok(CasOutcome::Written);
        }
        let sql = format!(
            "SELECT revision, pw_version, (encrypted_private_key IS NOT NULL) AS has_ct, (undecryptable_at IS NOT NULL) AS marked \
             FROM {table} WHERE id = $1"
        );
        let row: Option<(i64, Option<i64>, bool, bool)> = bind_key!(sqlx::query_as(&sql), bind)
            .fetch_optional(con)
            .await
            .convert_error()?;
        Ok(match row {
            None => CasOutcome::NotFound,
            Some((_, _, false, _)) => CasOutcome::Erased,
            Some((_, version, _, _)) if version == Some(to_version.get()) => {
                CasOutcome::AlreadyWritten
            }
            Some((_, _, _, true)) => CasOutcome::Marked,
            Some(_) => CasOutcome::RevisionChanged,
        })
    }

    async fn create_update_job(
        &self,
        executor: &mut Self::Connection,
        job: &NewUpdateJob,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, target_inbox, payload, \
               follow_id, state, attempt_count, next_attempt_at, created_at, updated_at, key_operation_id, key_unit_id, \
               signing_key_id, signing_key_revision, owner_gen) \
             VALUES ($1, $2, 'Update', $3, $4, $5, NULL, 'pending', 0, $6, $6, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (sender_profile_id, activity_id, target_inbox) DO NOTHING",
        )
        .bind(job.id)
        .bind(job.sender.as_ref())
        .bind(&job.activity_id)
        .bind(&job.target_inbox)
        .bind(&job.payload)
        .bind(job.not_before)
        .bind(job.operation_id)
        .bind(job.unit_id)
        .bind(&job.signing_key_id)
        .bind(job.signing_key_revision)
        .bind(job.owner_gen)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn update_destinations(
        &self,
        executor: &mut Self::Connection,
        sender: &ProfileId,
    ) -> error_stack::Result<(Vec<String>, i64), KernelError> {
        let con: &mut PgConnection = executor;
        let inboxes: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT j.target_inbox \
             FROM profile_follows f \
             JOIN profile_delivery_jobs j ON j.follow_id = f.id AND j.sender_profile_id = $1 \
             WHERE f.state = 'accepted' \
               AND ((f.follower_profile_id = $1 AND f.followee_actor_url IS NOT NULL \
                     AND j.activity_type = 'Follow') \
                 OR (f.followee_profile_id = $1 AND f.follower_actor_url IS NOT NULL \
                     AND j.activity_type = 'Accept')) \
             ORDER BY 1",
        )
        .bind(*sender.as_ref())
        .fetch_all(&mut *con)
        .await
        .convert_error()?;
        let without_inbox: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM profile_follows f \
             WHERE f.state = 'accepted' \
               AND ((f.follower_profile_id = $1 AND f.followee_actor_url IS NOT NULL) \
                 OR (f.followee_profile_id = $1 AND f.follower_actor_url IS NOT NULL)) \
               AND NOT EXISTS (SELECT 1 FROM profile_delivery_jobs j \
                                WHERE j.follow_id = f.id AND j.sender_profile_id = $1 \
                                  AND j.activity_type IN ('Follow', 'Accept'))",
        )
        .bind(*sender.as_ref())
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok((inboxes, without_inbox))
    }

    async fn lock_job_for_decision(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
    ) -> error_stack::Result<Option<DecisionJob>, KernelError> {
        let con: &mut PgConnection = executor;
        type Row = (
            String,
            i32,
            Option<String>,
            Option<OffsetDateTime>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<i64>,
            Option<i64>,
        );
        let row: Option<Row> =
            sqlx::query_as(
                "SELECT state, attempt_count, lease_token, lease_expires_at, key_operation_id, key_unit_id, \
                   signing_key_id, signing_key_revision, owner_gen \
                 FROM profile_delivery_jobs WHERE id = $1 FOR UPDATE",
            )
            .bind(job_id)
            .fetch_optional(con)
            .await
            .convert_error()?;
        Ok(row.map(|r| DecisionJob {
            state: r.0,
            attempt_count: r.1,
            lease_token: r.2,
            lease_expires_at: r.3,
            operation_id: r.4,
            unit_id: r.5,
            signing_key_id: r.6,
            signing_key_revision: r.7,
            owner_gen: r.8,
        }))
    }

    async fn owner_restricted(
        &self,
        executor: &mut Self::Connection,
        profile: &ProfileId,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let usable: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM profiles p JOIN accounts a ON a.id = p.account_id \
               WHERE p.id = $1 AND a.deleted_at IS NULL AND a.banned_at IS NULL \
                 AND (a.suspended_at IS NULL OR (a.suspend_expires_at IS NOT NULL AND a.suspend_expires_at <= emumet_key_clock())))",
        )
        .bind(profile.as_ref())
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(!usable)
    }

    async fn permit_send(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
        lease_extension: time::Duration,
        key: &KeyRef,
        key_revision: i64,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE profile_delivery_jobs SET lease_expires_at = $2::timestamptz + make_interval(secs => $3), \
               send_permitted_at = $2, signing_key_id = $4, signing_key_revision = $5, updated_at = $2 WHERE id = $1",
        )
        .bind(job_id)
        .bind(now)
        .bind(lease_extension.as_seconds_f64())
        .bind(key.text())
        .bind(key_revision)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn cancel_job(
        &self,
        executor: &mut Self::Connection,
        job_id: i64,
        reason: &str,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE profile_delivery_jobs SET state = 'cancelled', cancelled_at = $3, cancel_reason = $2, \
               lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = $3 \
             WHERE id = $1 AND state IN ('pending', 'in_flight', 'retrying')",
        )
        .bind(job_id)
        .bind(reason)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn cancel_unit_jobs(
        &self,
        executor: &mut Self::Connection,
        unit_id: i64,
        reason: &str,
        now: OffsetDateTime,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE profile_delivery_jobs SET state = 'cancelled', cancelled_at = $3, cancel_reason = $2, \
               lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = $3 \
             WHERE key_unit_id = $1 AND state IN ('pending', 'in_flight', 'retrying')",
        )
        .bind(unit_id)
        .bind(reason)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected())
    }

    async fn supersede_owner_updates(
        &self,
        executor: &mut Self::Connection,
        sender: &ProfileId,
        except_unit: Option<i64>,
        now: OffsetDateTime,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE profile_delivery_jobs SET state = 'cancelled', cancelled_at = $3, cancel_reason = 'superseded', \
               lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, updated_at = $3 \
             WHERE sender_profile_id = $1 AND activity_type = 'Update' AND key_unit_id IS DISTINCT FROM $2 \
               AND state IN ('pending', 'in_flight', 'retrying')",
        )
        .bind(sender.as_ref())
        .bind(except_unit)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected())
    }

    async fn unit_job_counts(
        &self,
        executor: &mut Self::Connection,
        unit_id: i64,
    ) -> error_stack::Result<UnitJobCounts, KernelError> {
        let con: &mut PgConnection = executor;
        let (open, total): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*) FILTER (WHERE state IN ('pending', 'in_flight', 'retrying')), COUNT(*) \
             FROM profile_delivery_jobs WHERE key_unit_id = $1",
        )
        .bind(unit_id)
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(UnitJobCounts { open, total })
    }

    async fn unit_outcomes(
        &self,
        executor: &mut Self::Connection,
        unit_id: i64,
    ) -> error_stack::Result<Vec<DeliveryOutcomeRow>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<(i64, String, String, OffsetDateTime)> = sqlx::query_as(
            "SELECT job_id, outcome, reason, decided_at FROM key_delivery_outcomes WHERE unit_id = $1 ORDER BY decided_at, job_id",
        )
        .bind(unit_id)
        .fetch_all(con)
        .await
        .convert_error()?;
        Ok(rows
            .into_iter()
            .map(|(job_id, outcome, reason, decided_at)| DeliveryOutcomeRow {
                job_id,
                outcome,
                reason,
                decided_at,
            })
            .collect())
    }

    async fn record_event(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        initiator: &str,
        operation_id: Option<i64>,
        reason: &str,
        detail: &serde_json::Value,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "INSERT INTO key_events (kind, initiator, operation_id, reason, detail, occurred_at) \
             VALUES ($1, $2, $3, $4, $5, emumet_key_clock())",
        )
        .bind(kind)
        .bind(initiator)
        .bind(operation_id)
        .bind(reason)
        .bind(detail)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn active_keys(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let mut out = Vec::new();
        for select in [profile_select(), instance_select()] {
            let rows = sqlx::query_as::<_, KeyRow>(&format!(
                "{select} WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL ORDER BY id"
            ))
            .fetch_all(&mut *con)
            .await
            .convert_error()?;
            for row in rows {
                out.push(KeyRecord::try_from(row)?);
            }
        }
        Ok(out)
    }

    async fn batch_units(
        &self,
        executor: &mut Self::Connection,
        batch_id: i64,
    ) -> error_stack::Result<Vec<Unit>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, UnitRow>(&format!(
            "SELECT {UNIT_COLUMNS} FROM key_rotation_units WHERE batch_id = $1 ORDER BY id"
        ))
        .bind(batch_id)
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Unit::try_from)
        .collect()
    }

    async fn unfinished_unit_count(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM key_rotation_units WHERE operation_id = $1 AND stage <> 'ended'",
        )
        .bind(operation_id)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn unit_outcome_counts(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<Vec<(String, i64)>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as(
            "SELECT outcome, COUNT(*) FROM key_rotation_units \
             WHERE operation_id = $1 AND outcome IS NOT NULL GROUP BY outcome ORDER BY outcome",
        )
        .bind(operation_id)
        .fetch_all(con)
        .await
        .convert_error()
    }

    async fn delivery_summary(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
        batch_id: Option<i64>,
    ) -> error_stack::Result<DeliverySummary, KernelError> {
        let con: &mut PgConnection = executor;
        let total: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM((counts->>'total')::bigint), 0)::bigint FROM key_rotation_units \
             WHERE operation_id = $1 AND ($2::bigint IS NULL OR batch_id = $2)",
        )
        .bind(operation_id)
        .bind(batch_id)
        .fetch_one(&mut *con)
        .await
        .convert_error()?;
        let decisions: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT o.outcome, o.reason, COUNT(*) FROM key_delivery_outcomes o \
             JOIN key_rotation_units u ON u.id = o.unit_id \
             WHERE u.operation_id = $1 AND ($2::bigint IS NULL OR u.batch_id = $2) \
             GROUP BY o.outcome, o.reason ORDER BY o.outcome, o.reason",
        )
        .bind(operation_id)
        .bind(batch_id)
        .fetch_all(con)
        .await
        .convert_error()?;
        Ok(DeliverySummary { total, decisions })
    }

    async fn remaining_keys(
        &self,
        executor: &mut Self::Connection,
        write_version: Option<MasterKeyVersionId>,
        class: Option<KeyStateClass>,
        limit: i64,
        offset: i64,
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let class_filter = match class {
            None => "",
            Some(KeyStateClass::Aead) => " AND undecryptable_reason = 'aead'",
            Some(KeyStateClass::VersionLost) => " AND undecryptable_reason = 'version_lost'",
            Some(KeyStateClass::Pending) => " AND undecryptable_at IS NULL",
        };
        let condition = format!(
            " WHERE encrypted_private_key IS NOT NULL \
              AND (undecryptable_at IS NOT NULL OR pw_version IS DISTINCT FROM $1){class_filter}"
        );
        let rows = sqlx::query_as::<_, KeyRow>(&format!(
            "SELECT * FROM ({}{condition} UNION ALL {}{condition}) AS k \
             ORDER BY owner_kind DESC, created_at, id LIMIT $2 OFFSET $3",
            profile_select(),
            instance_select()
        ))
        .bind(write_version.map(MasterKeyVersionId::get))
        .bind(limit)
        .bind(offset)
        .fetch_all(con)
        .await
        .convert_error()?;
        rows.into_iter().map(KeyRecord::try_from).collect()
    }

    async fn remaining_key_counts(
        &self,
        executor: &mut Self::Connection,
        write_version: Option<MasterKeyVersionId>,
    ) -> error_stack::Result<(i64, i64, i64), KernelError> {
        let con: &mut PgConnection = executor;
        let condition = "WHERE encrypted_private_key IS NOT NULL \
              AND (undecryptable_at IS NOT NULL OR pw_version IS DISTINCT FROM $1)";
        sqlx::query_as(&format!(
            "SELECT COUNT(*) FILTER (WHERE undecryptable_reason = 'aead'), \
                    COUNT(*) FILTER (WHERE undecryptable_reason = 'version_lost'), \
                    COUNT(*) FILTER (WHERE undecryptable_at IS NULL) \
             FROM (SELECT undecryptable_reason, undecryptable_at FROM profile_signing_keys {condition} \
                   UNION ALL SELECT undecryptable_reason, undecryptable_at FROM instance_signing_keys {condition}) AS k"
        ))
        .bind(write_version.map(MasterKeyVersionId::get))
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn open_rebuild_unit(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> error_stack::Result<Option<(i64, i64, String)>, KernelError> {
        let con: &mut PgConnection = executor;
        let kind = match key {
            KeyRef::Profile(_) => "profile",
            KeyRef::Instance(_) => "instance",
        };
        sqlx::query_as(
            "SELECT u.operation_id, u.id, u.planned_opaque FROM key_rotation_units u \
             JOIN key_operations o ON o.id = u.operation_id \
             WHERE o.kind = 'rebuild' AND o.state <> 'completed' AND u.stage <> 'ended' \
               AND u.owner_kind = $1 AND u.old_key_id = $2 ORDER BY u.id LIMIT 1",
        )
        .bind(kind)
        .bind(key.text())
        .fetch_optional(con)
        .await
        .convert_error()
    }

    async fn keys_due_for_revoke(
        &self,
        executor: &mut Self::Connection,
        now: OffsetDateTime,
        limit: i64,
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let mut out = Vec::new();
        for select in [profile_select(), instance_select()] {
            let rows = sqlx::query_as::<_, KeyRow>(&format!(
                "{select} WHERE retired_at IS NOT NULL AND revoked_at IS NULL AND revoke_after IS NOT NULL AND revoke_after <= $1 \
                 ORDER BY revoke_after, id LIMIT $2"
            ))
            .bind(now)
            .bind(limit)
            .fetch_all(&mut *con)
            .await
            .convert_error()?;
            for row in rows {
                out.push(KeyRecord::try_from(row)?);
            }
        }
        Ok(out)
    }

    async fn lock_unfinished_operations(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<Operation>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, OpRow>(&format!(
            "SELECT {OP_COLUMNS} FROM key_operations WHERE state <> 'completed' ORDER BY id FOR UPDATE"
        ))
        .fetch_all(con)
        .await
        .convert_error()?
        .into_iter()
        .map(Operation::try_from)
        .collect()
    }

    async fn set_interruption(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        reason: Option<&str>,
        causes: &serde_json::Value,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let state = if reason.is_some() {
            "interrupted"
        } else {
            "running"
        };
        let result = sqlx::query(
            "UPDATE key_operations SET state = $2, interrupt_reason = $3, interrupt_causes = $4, updated_at = $5 \
             WHERE id = $1 AND state <> 'completed' \
               AND (state <> $2 OR interrupt_reason IS DISTINCT FROM $3 OR interrupt_causes IS DISTINCT FROM $4)",
        )
        .bind(id)
        .bind(state)
        .bind(reason)
        .bind(causes)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn begin_confirmation(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        now: OffsetDateTime,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            "UPDATE key_operations SET confirm_epoch = confirm_epoch + 1, stage = 'confirming', updated_at = $2, \
               result = jsonb_set(result, '{confirm_started_at}', to_jsonb($2::timestamptz)) \
             WHERE id = $1 RETURNING confirm_epoch",
        )
        .bind(id)
        .bind(now)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn set_held_versions(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        held: &serde_json::Value,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("UPDATE key_operations SET held_versions = $2, updated_at = $3 WHERE id = $1")
            .bind(id)
            .bind(held)
            .bind(now)
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn end_operation_by_recovery(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        recovery_id: Option<i64>,
        result: &serde_json::Value,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operations SET state = 'completed', completion = 'ended_by_recovery', \
               ended_by_operation_id = $2, result = $3, stage = 'done', interrupt_reason = NULL, \
               interrupt_causes = '[]'::jsonb, held_versions = '[]'::jsonb, \
               lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, \
               lease_epoch = lease_epoch + 1, finished_at = $4, updated_at = $4 \
             WHERE id = $1 AND state <> 'completed'",
        )
        .bind(id)
        .bind(recovery_id)
        .bind(result)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn link_ended_operations(
        &self,
        executor: &mut Self::Connection,
        ids: &[i64],
        recovery_id: i64,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operations SET ended_by_operation_id = $2 \
             WHERE id = ANY($1) AND completion = 'ended_by_recovery'",
        )
        .bind(ids)
        .bind(recovery_id)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn convert_to_recovery(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        version: MasterKeyVersionId,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operations SET phase = 'recovery', write_version = $2, state = 'running', \
               interrupt_reason = NULL, interrupt_causes = '[]'::jsonb, held_versions = '[]'::jsonb, \
               stage = 'converting', lease_owner = NULL, lease_token = NULL, lease_expires_at = NULL, \
               lease_epoch = lease_epoch + 1, updated_at = $3 \
             WHERE id = $1 AND state <> 'completed'",
        )
        .bind(id)
        .bind(version.get())
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn release_target(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
        target: &str,
        now: OffsetDateTime,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE key_operation_targets SET released_at = $3 \
             WHERE operation_id = $1 AND target = $2 AND released_at IS NULL",
        )
        .bind(operation_id)
        .bind(target)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected())
    }

    async fn operation_targets(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<Vec<(String, String, Option<i64>)>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as(
            "SELECT kind, target, unit_id FROM key_operation_targets \
             WHERE operation_id = $1 AND released_at IS NULL ORDER BY id",
        )
        .bind(operation_id)
        .fetch_all(con)
        .await
        .convert_error()
    }

    async fn insert_request(
        &self,
        executor: &mut Self::Connection,
        request: &NewKeyRequest,
        now: OffsetDateTime,
    ) -> error_stack::Result<KeyRequest, KernelError> {
        let con: &mut PgConnection = executor;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO key_operation_requests \
               (operation_id, unit_id, owner_kind, owner_id, old_key_id, planned_opaque, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
        )
        .bind(request.operation_id)
        .bind(request.unit_id)
        .bind(request.owner.kind())
        .bind(request.owner.id())
        .bind(&request.old_key_id)
        .bind(&request.planned_opaque)
        .bind(now)
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(KeyRequest {
            id,
            operation_id: request.operation_id,
            unit_id: request.unit_id,
            owner: request.owner.clone(),
            old_key_id: request.old_key_id.clone(),
            planned_opaque: request.planned_opaque.clone(),
            state: "open".to_string(),
            new_key_id_uri: None,
        })
    }

    async fn requests(
        &self,
        executor: &mut Self::Connection,
        operation_id: i64,
    ) -> error_stack::Result<Vec<KeyRequest>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<RequestRow> = sqlx::query_as(&format!(
            "SELECT {REQUEST_COLUMNS} FROM key_operation_requests WHERE operation_id = $1 ORDER BY id"
        ))
        .bind(operation_id)
        .fetch_all(con)
        .await
        .convert_error()?;
        rows.into_iter().map(KeyRequest::try_from).collect()
    }

    async fn resolve_request(
        &self,
        executor: &mut Self::Connection,
        unit_id: i64,
        state: &str,
        new_key_id_uri: Option<&str>,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE key_operation_requests SET state = $2, new_key_id_uri = $3, resolved_at = $4 \
             WHERE unit_id = $1 AND state = 'open'",
        )
        .bind(unit_id)
        .bind(state)
        .bind(new_key_id_uri)
        .bind(now)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn open_request_for_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> error_stack::Result<Option<KeyRequest>, KernelError> {
        let con: &mut PgConnection = executor;
        let kind = match key {
            KeyRef::Profile(_) => "profile",
            KeyRef::Instance(_) => "instance",
        };
        let row: Option<RequestRow> = sqlx::query_as(&format!(
            "SELECT {REQUEST_COLUMNS} FROM key_operation_requests \
             WHERE state = 'open' AND owner_kind = $1 AND old_key_id = $2"
        ))
        .bind(kind)
        .bind(key.text())
        .fetch_optional(con)
        .await
        .convert_error()?;
        row.map(KeyRequest::try_from).transpose()
    }

    async fn key_ciphertext(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
    ) -> error_stack::Result<Option<StoredCiphertext>, KernelError> {
        let (table, bind) = key_table(key);
        let con: &mut PgConnection = executor;
        let sql = format!(
            "SELECT revision, pw_version, (undecryptable_at IS NOT NULL), encrypted_private_key \
             FROM {table} WHERE id = $1"
        );
        let row: Option<(i64, Option<i64>, bool, Option<serde_json::Value>)> =
            bind_key!(sqlx::query_as(&sql), bind)
                .fetch_optional(con)
                .await
                .convert_error()?;
        let Some((revision, version, marked, Some(json))) = row else {
            return Ok(None);
        };
        let ciphertext: EncryptedPrivateKey = serde_json::from_value(json).map_err(|e| {
            Report::from(e)
                .change_context(KernelError::Internal)
                .attach_printable("Failed to deserialize the stored encrypted key")
        })?;
        Ok(Some(StoredCiphertext {
            revision,
            pw_version: version.map(MasterKeyVersionId::new),
            marked,
            ciphertext,
        }))
    }

    async fn mark_key(
        &self,
        executor: &mut Self::Connection,
        key: &KeyRef,
        expected_revision: i64,
        reason: UndecryptableReason,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let (table, bind) = key_table(key);
        let con: &mut PgConnection = executor;
        let sql = format!(
            "UPDATE {table} SET undecryptable_at = $3, undecryptable_reason = $4, revision = revision + 1 \
             WHERE id = $1 AND revision = $2 AND undecryptable_at IS NULL AND encrypted_private_key IS NOT NULL"
        );
        let result = bind_key!(sqlx::query(&sql), bind)
            .bind(expected_revision)
            .bind(now)
            .bind(reason.as_str())
            .execute(con)
            .await
            .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn active_keys_of_versions(
        &self,
        executor: &mut Self::Connection,
        versions: &[MasterKeyVersionId],
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let ids: Vec<i64> = versions.iter().map(|version| version.get()).collect();
        let condition = " WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL \
             AND encrypted_private_key IS NOT NULL AND undecryptable_at IS NULL AND pw_version = ANY($1)";
        let rows = sqlx::query_as::<_, KeyRow>(&format!(
            "SELECT * FROM ({}{condition} UNION ALL {}{condition}) AS k ORDER BY owner_kind DESC, created_at, id",
            profile_select(),
            instance_select()
        ))
        .bind(&ids)
        .fetch_all(con)
        .await
        .convert_error()?;
        rows.into_iter().map(KeyRecord::try_from).collect()
    }

    async fn lock_keys(
        &self,
        executor: &mut Self::Connection,
        keys: &[KeyRef],
    ) -> error_stack::Result<Vec<KeyRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let mut profile_ids: Vec<i64> = Vec::new();
        let mut instance_ids: Vec<String> = Vec::new();
        for key in keys {
            match key {
                KeyRef::Profile(id) => profile_ids.push(*id.as_ref()),
                KeyRef::Instance(id) => instance_ids.push(id.as_str().to_string()),
            }
        }
        profile_ids.sort_unstable();
        profile_ids.dedup();
        let mut out = Vec::new();
        if !profile_ids.is_empty() {
            let rows = sqlx::query_as::<_, KeyRow>(&format!(
                "{} WHERE id = ANY($1) ORDER BY id FOR UPDATE",
                profile_select()
            ))
            .bind(&profile_ids)
            .fetch_all(&mut *con)
            .await
            .convert_error()?;
            for row in rows {
                out.push(KeyRecord::try_from(row)?);
            }
        }
        if !instance_ids.is_empty() {
            let rows = sqlx::query_as::<_, KeyRow>(&format!(
                "{} WHERE id = ANY($1) ORDER BY id FOR UPDATE",
                instance_select()
            ))
            .bind(&instance_ids)
            .fetch_all(&mut *con)
            .await
            .convert_error()?;
            for row in rows {
                out.push(KeyRecord::try_from(row)?);
            }
        }
        Ok(out)
    }
}

const REQUEST_COLUMNS: &str = "id, operation_id, unit_id, owner_kind, owner_id, old_key_id, planned_opaque, state, new_key_id_uri";

#[derive(sqlx::FromRow)]
struct RequestRow {
    id: i64,
    operation_id: i64,
    unit_id: i64,
    owner_kind: String,
    owner_id: i64,
    old_key_id: String,
    planned_opaque: String,
    state: String,
    new_key_id_uri: Option<String>,
}

impl TryFrom<RequestRow> for KeyRequest {
    type Error = Report<KernelError>;
    fn try_from(r: RequestRow) -> Result<Self, Self::Error> {
        Ok(KeyRequest {
            id: r.id,
            operation_id: r.operation_id,
            unit_id: r.unit_id,
            owner: KeyOwner::from_parts(&r.owner_kind, r.owner_id)?,
            old_key_id: r.old_key_id,
            planned_opaque: r.planned_opaque,
            state: r.state,
            new_key_id_uri: r.new_key_id_uri,
        })
    }
}

impl DependOnKeyOpsRepository for PostgresDatabase {
    type KeyOpsRepository = PostgresKeyOpsRepository;

    fn key_ops_repository(&self) -> &Self::KeyOpsRepository {
        &PostgresKeyOpsRepository
    }
}

#[allow(dead_code)]
fn _unused(_: SigningKeyId, _: InstanceSigningKeyId) {}
