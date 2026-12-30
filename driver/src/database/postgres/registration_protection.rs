use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::repository::{
    DependOnRegistrationProtectionRepository, RegistrationProtectionRepository,
};
use kernel::prelude::entity::{ConfigGeneration, KnownFailure, Protection, ReadinessRecord};
use kernel::KernelError;
use sqlx::types::time::OffsetDateTime;
use sqlx::PgConnection;

use super::registration_gate::{from_column, to_column};

const READINESS_COLUMNS: &str = "protection, provider, enabled, generation, fingerprint, \
    checked_at, check_outcome, check_reason, check_transport, last_success_at, \
    success_valid_until, status, reason, valid_until, delivery_failure_outcome, \
    delivery_failure_reason, delivery_failure_transport, delivery_failure_stage, \
    delivery_failure_at, connection_failure_outcome, connection_failure_reason, \
    connection_failure_transport, connection_failure_stage, connection_failure_at";

#[derive(sqlx::FromRow)]
struct ReadinessRow {
    protection: String,
    provider: String,
    enabled: bool,
    generation: String,
    fingerprint: String,
    checked_at: OffsetDateTime,
    check_outcome: String,
    check_reason: String,
    check_transport: String,
    last_success_at: Option<OffsetDateTime>,
    success_valid_until: Option<OffsetDateTime>,
    status: String,
    reason: String,
    valid_until: Option<OffsetDateTime>,
    delivery_failure_outcome: Option<String>,
    delivery_failure_reason: Option<String>,
    delivery_failure_transport: Option<String>,
    delivery_failure_stage: Option<String>,
    delivery_failure_at: Option<OffsetDateTime>,
    connection_failure_outcome: Option<String>,
    connection_failure_reason: Option<String>,
    connection_failure_transport: Option<String>,
    connection_failure_stage: Option<String>,
    connection_failure_at: Option<OffsetDateTime>,
}

#[derive(Default)]
struct FailureColumns {
    outcome: Option<String>,
    reason: Option<String>,
    transport: Option<String>,
    stage: Option<String>,
    at: Option<OffsetDateTime>,
}

impl FailureColumns {
    fn into_failure(self) -> Result<Option<KnownFailure>, Report<KernelError>> {
        match (
            self.outcome,
            self.reason,
            self.transport,
            self.stage,
            self.at,
        ) {
            (Some(outcome), Some(reason), Some(transport), Some(stage), Some(at)) => {
                Ok(Some(KnownFailure {
                    outcome: from_column(&outcome)?,
                    reason: from_column(&reason)?,
                    transport: from_column(&transport)?,
                    stage: from_column(&stage)?,
                    at,
                }))
            }
            (None, None, None, None, None) => Ok(None),
            _ => Err(Report::new(KernelError::Internal)
                .attach_printable("Inconsistent readiness known failure columns")),
        }
    }

    fn from_failure(failure: Option<KnownFailure>) -> Result<Self, Report<KernelError>> {
        Ok(match failure {
            Some(failure) => Self {
                outcome: Some(to_column(&failure.outcome)?),
                reason: Some(to_column(&failure.reason)?),
                transport: Some(to_column(&failure.transport)?),
                stage: Some(to_column(&failure.stage)?),
                at: Some(failure.at),
            },
            None => Self::default(),
        })
    }
}

impl TryFrom<ReadinessRow> for ReadinessRecord {
    type Error = Report<KernelError>;

    fn try_from(row: ReadinessRow) -> Result<Self, Self::Error> {
        Ok(ReadinessRecord {
            protection: from_column(&row.protection)?,
            provider: from_column(&row.provider)?,
            enabled: row.enabled,
            generation: ConfigGeneration::new(row.generation),
            fingerprint: row.fingerprint,
            checked_at: row.checked_at,
            check_outcome: from_column(&row.check_outcome)?,
            check_reason: from_column(&row.check_reason)?,
            check_transport: from_column(&row.check_transport)?,
            last_success_at: row.last_success_at,
            success_valid_until: row.success_valid_until,
            delivery_failure: FailureColumns {
                outcome: row.delivery_failure_outcome,
                reason: row.delivery_failure_reason,
                transport: row.delivery_failure_transport,
                stage: row.delivery_failure_stage,
                at: row.delivery_failure_at,
            }
            .into_failure()?,
            connection_failure: FailureColumns {
                outcome: row.connection_failure_outcome,
                reason: row.connection_failure_reason,
                transport: row.connection_failure_transport,
                stage: row.connection_failure_stage,
                at: row.connection_failure_at,
            }
            .into_failure()?,
            status: from_column(&row.status)?,
            reason: from_column(&row.reason)?,
            valid_until: row.valid_until,
        })
    }
}

pub struct PostgresRegistrationProtectionRepository;

impl RegistrationProtectionRepository for PostgresRegistrationProtectionRepository {
    type Connection = PostgresConnection;

    async fn begin_maintenance_cycle(
        &self,
        executor: &mut Self::Connection,
        at: OffsetDateTime,
        interval: time::Duration,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let locked: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('registration_protection_maintenance', 0))",
        ).fetch_one(&mut *con).await.convert_error()?;
        if !locked {
            return Ok(false);
        }
        let reserved = sqlx::query(
            "INSERT INTO registration_protection_schedule (id, next_run_at) VALUES (1, $1) \
             ON CONFLICT (id) DO UPDATE SET next_run_at = $1 \
             WHERE registration_protection_schedule.next_run_at <= $2",
        )
        .bind(at + interval)
        .bind(at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(reserved.rows_affected() == 1)
    }

    async fn find(
        &self,
        executor: &mut Self::Connection,
        protection: Protection,
    ) -> error_stack::Result<Option<ReadinessRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, ReadinessRow>(&format!(
            "SELECT {READINESS_COLUMNS} FROM registration_protection_readiness WHERE protection = $1"
        ))
        .bind(to_column(&protection)?)
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(ReadinessRecord::try_from)
        .transpose()
    }

    async fn find_for_update(
        &self,
        executor: &mut Self::Connection,
        protection: Protection,
    ) -> error_stack::Result<Option<ReadinessRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let key = to_column(&protection)?;
        // 行が未作成の初回でも read-modify-write を直列化するため advisory lock を使う。
        sqlx::query(
            //language=postgresql
            "SELECT pg_advisory_xact_lock(hashtextextended('registration_protection_readiness:' || $1, 0))",
        )
        .bind(&key)
        .execute(&mut *con)
        .await
        .convert_error()?;
        sqlx::query_as::<_, ReadinessRow>(&format!(
            "SELECT {READINESS_COLUMNS} FROM registration_protection_readiness \
             WHERE protection = $1 FOR UPDATE"
        ))
        .bind(key)
        .fetch_optional(con)
        .await
        .convert_error()?
        .map(ReadinessRecord::try_from)
        .transpose()
    }

    async fn upsert(
        &self,
        executor: &mut Self::Connection,
        record: &ReadinessRecord,
    ) -> error_stack::Result<(), KernelError> {
        let delivery = FailureColumns::from_failure(record.delivery_failure)?;
        let connection = FailureColumns::from_failure(record.connection_failure)?;
        let con: &mut PgConnection = executor;
        sqlx::query(
            //language=postgresql
            "INSERT INTO registration_protection_readiness (protection, provider, enabled, \
             generation, fingerprint, checked_at, check_outcome, check_reason, check_transport, \
             last_success_at, success_valid_until, status, reason, valid_until, \
             delivery_failure_outcome, delivery_failure_reason, delivery_failure_transport, \
             delivery_failure_stage, delivery_failure_at, connection_failure_outcome, \
             connection_failure_reason, connection_failure_transport, connection_failure_stage, \
             connection_failure_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, \
             $18, $19, $20, $21, $22, $23, $24) \
             ON CONFLICT (protection) DO UPDATE SET provider = EXCLUDED.provider, \
             enabled = EXCLUDED.enabled, generation = EXCLUDED.generation, \
             fingerprint = EXCLUDED.fingerprint, checked_at = EXCLUDED.checked_at, \
             check_outcome = EXCLUDED.check_outcome, check_reason = EXCLUDED.check_reason, \
             check_transport = EXCLUDED.check_transport, \
             last_success_at = EXCLUDED.last_success_at, \
             success_valid_until = EXCLUDED.success_valid_until, status = EXCLUDED.status, \
             reason = EXCLUDED.reason, valid_until = EXCLUDED.valid_until, \
             delivery_failure_outcome = EXCLUDED.delivery_failure_outcome, \
             delivery_failure_reason = EXCLUDED.delivery_failure_reason, \
             delivery_failure_transport = EXCLUDED.delivery_failure_transport, \
             delivery_failure_stage = EXCLUDED.delivery_failure_stage, \
             delivery_failure_at = EXCLUDED.delivery_failure_at, \
             connection_failure_outcome = EXCLUDED.connection_failure_outcome, \
             connection_failure_reason = EXCLUDED.connection_failure_reason, \
             connection_failure_transport = EXCLUDED.connection_failure_transport, \
             connection_failure_stage = EXCLUDED.connection_failure_stage, \
             connection_failure_at = EXCLUDED.connection_failure_at",
        )
        .bind(to_column(&record.protection)?)
        .bind(to_column(&record.provider)?)
        .bind(record.enabled)
        .bind(record.generation.as_str())
        .bind(&record.fingerprint)
        .bind(record.checked_at)
        .bind(to_column(&record.check_outcome)?)
        .bind(to_column(&record.check_reason)?)
        .bind(to_column(&record.check_transport)?)
        .bind(record.last_success_at)
        .bind(record.success_valid_until)
        .bind(to_column(&record.status)?)
        .bind(to_column(&record.reason)?)
        .bind(record.valid_until)
        .bind(delivery.outcome)
        .bind(delivery.reason)
        .bind(delivery.transport)
        .bind(delivery.stage)
        .bind(delivery.at)
        .bind(connection.outcome)
        .bind(connection.reason)
        .bind(connection.transport)
        .bind(connection.stage)
        .bind(connection.at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }
}

impl DependOnRegistrationProtectionRepository for PostgresDatabase {
    type RegistrationProtectionRepository = PostgresRegistrationProtectionRepository;

    fn registration_protection_repository(&self) -> &Self::RegistrationProtectionRepository {
        &PostgresRegistrationProtectionRepository
    }
}

#[cfg(test)]
mod tests;
