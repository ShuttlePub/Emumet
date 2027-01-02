use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use kernel::interfaces::auth_assurance::{AdminEntryRecord, AssuranceRecords, TotpChange};
use kernel::interfaces::auth_settings::{
    DependOnFirstRegistrationRepository, FirstRegistrationMethod, FirstRegistrationRepository,
    FirstRegistrationUse, PendingFirstRegistration,
};
use kernel::interfaces::database::DatabaseConnection;
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Default)]
pub struct PostgresFirstRegistrationRepository;

impl FirstRegistrationRepository for PostgresFirstRegistrationRepository {
    type Connection = PostgresConnection;

    async fn insert_pending(
        &self,
        executor: &mut Self::Connection,
        pending: &PendingFirstRegistration<'_>,
        now: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "DELETE FROM auth_first_registrations WHERE identity_id = $1 AND expires_at <= $2",
        )
        .bind(pending.identity_id)
        .bind(now)
        .execute(&mut *con)
        .await
        .convert_error()?;
        sqlx::query(
            "INSERT INTO auth_first_registrations \
             (identity_id, kratos_session_id, flow_id, method, as_admin, state, expires_at) \
             VALUES ($1, $2, $3, $4, $5, 'pending', $6) \
             ON CONFLICT (identity_id, kratos_session_id, flow_id) DO UPDATE SET \
             method = EXCLUDED.method, as_admin = EXCLUDED.as_admin, state = EXCLUDED.state, \
             expires_at = EXCLUDED.expires_at",
        )
        .bind(pending.identity_id)
        .bind(pending.session_id)
        .bind(pending.flow_id)
        .bind(pending.method.as_str())
        .bind(pending.as_admin)
        .bind(pending.expires_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn mark_registered(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        session_id: &str,
        flow_id: &str,
        method: FirstRegistrationMethod,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            "UPDATE auth_first_registrations SET state = 'registered' \
             WHERE identity_id = $1 AND kratos_session_id = $2 AND flow_id = $3 \
             AND method = $4 AND state = 'pending'",
        )
        .bind(identity_id)
        .bind(session_id)
        .bind(flow_id)
        .bind(method.as_str())
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() > 0)
    }

    async fn is_registered(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        session_id: &str,
        usage: FirstRegistrationUse,
        now: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let (as_admin_only, method) = match usage {
            FirstRegistrationUse::AdminEntry => (true, None),
            FirstRegistrationUse::Method(method) => (false, Some(method.as_str())),
        };
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM auth_first_registrations \
             WHERE identity_id = $1 AND kratos_session_id = $2 AND state = 'registered' \
             AND expires_at > $3 AND (as_admin OR NOT $4) AND ($5::text IS NULL OR method = $5))",
        )
        .bind(identity_id)
        .bind(session_id)
        .bind(now)
        .bind(as_admin_only)
        .bind(method)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn delete_by_identity(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("DELETE FROM auth_first_registrations WHERE identity_id = $1")
            .bind(identity_id)
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }
}

impl DependOnFirstRegistrationRepository for PostgresDatabase {
    type FirstRegistrationRepository = PostgresFirstRegistrationRepository;

    fn first_registration_repository(&self) -> &Self::FirstRegistrationRepository {
        &PostgresFirstRegistrationRepository
    }
}

/// The records the assurance evaluation reads. No unit writes a TOTP change, so none is in progress.
#[derive(Clone)]
pub struct PostgresAssuranceRecords {
    database: PostgresDatabase,
}

impl PostgresAssuranceRecords {
    pub fn new(database: PostgresDatabase) -> Self {
        Self { database }
    }
}

impl AssuranceRecords for PostgresAssuranceRecords {
    async fn permit_record(
        &self,
        identity_id: &str,
        session_id: &str,
    ) -> error_stack::Result<AdminEntryRecord, KernelError> {
        let mut executor = self.database.connection().await?;
        let registered = PostgresFirstRegistrationRepository
            .is_registered(
                &mut executor,
                identity_id,
                session_id,
                FirstRegistrationUse::AdminEntry,
                OffsetDateTime::now_utc(),
            )
            .await?;
        Ok(if registered {
            AdminEntryRecord::Valid
        } else {
            AdminEntryRecord::Absent
        })
    }

    async fn totp_change(
        &self,
        _identity_id: &str,
    ) -> error_stack::Result<TotpChange, KernelError> {
        Ok(TotpChange::None)
    }
}

#[cfg(test)]
#[path = "first_registration/tests.rs"]
mod tests;
