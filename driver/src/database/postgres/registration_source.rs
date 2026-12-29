use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use kernel::interfaces::repository::{
    DependOnRegistrationSourceRepository, RegistrationSourceRepository,
};
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

#[derive(Clone, Default)]
pub struct PostgresRegistrationSourceRepository;

impl RegistrationSourceRepository for PostgresRegistrationSourceRepository {
    type Connection = PostgresConnection;

    async fn lock_source(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
    ) -> error_stack::Result<OffsetDateTime, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('emumet/auth-mail/registration-source:' || $1, 0))",
        )
        .bind(source_hash)
        .execute(&mut *con)
        .await
        .convert_error()?;
        sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
            .fetch_one(con)
            .await
            .convert_error()
    }

    async fn count_passes(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
        since: OffsetDateTime,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM auth_registration_sources \
             WHERE source_hash = $1 AND passed_at > $2",
        )
        .bind(source_hash)
        .bind(since)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn insert_pass(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
        at: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "INSERT INTO auth_registration_sources (source_hash, passed_at) VALUES ($1, $2)",
        )
        .bind(source_hash)
        .bind(at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn purge_passes(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            "DELETE FROM auth_registration_sources WHERE ctid IN ( \
             SELECT ctid FROM auth_registration_sources \
             WHERE passed_at < clock_timestamp() - interval '2 hours' \
             ORDER BY passed_at LIMIT $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(limit)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }
}

impl DependOnRegistrationSourceRepository for PostgresDatabase {
    type RegistrationSourceRepository = PostgresRegistrationSourceRepository;

    fn registration_source_repository(&self) -> &Self::RegistrationSourceRepository {
        &PostgresRegistrationSourceRepository
    }
}
