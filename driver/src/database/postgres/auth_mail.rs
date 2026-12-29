use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::repository::{
    AuthMailContent, AuthMailFinish, AuthMailLeaseCandidate, AuthMailPermitRecord,
    AuthMailRepository, DependOnAuthMailRepository, NewAuthMailOutbox, NewAuthMailPermit,
    NewRegistrationNotice, OutboxInsert,
};
use kernel::prelude::entity::{AbandonReason, AuthMailPurpose, OutboxStatus};
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

#[cfg(test)]
mod tests;

#[derive(Clone, Default)]
pub struct PostgresAuthMailRepository;

#[derive(sqlx::FromRow)]
struct LeaseRow {
    id: i64,
    status: String,
    kind: String,
    purpose: Option<String>,
    recipient: Option<String>,
    code: Option<String>,
    attempts: i16,
    code_expires_at: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct PermitRow {
    recipient_hash: String,
    purpose: String,
    created_at: OffsetDateTime,
    consumed_at: Option<OffsetDateTime>,
}

#[derive(sqlx::FromRow)]
struct CapturedRow {
    id: i64,
    code: Option<String>,
}

impl AuthMailRepository for PostgresAuthMailRepository {
    type Connection = PostgresConnection;

    fn require_transaction(
        &self,
        executor: &Self::Connection,
    ) -> error_stack::Result<(), KernelError> {
        if executor.is_transaction() {
            Ok(())
        } else {
            Err(Report::new(KernelError::Internal)
                .attach_printable("auth mail operations require a caller-owned transaction"))
        }
    }

    async fn set_local_timeouts(
        &self,
        executor: &mut Self::Connection,
        remaining: std::time::Duration,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        let value = format!("{}ms", remaining.as_millis().max(1));
        sqlx::query("SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $1, true)")
            .bind(value)
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn lock_recipient(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
    ) -> error_stack::Result<OffsetDateTime, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('emumet/auth-mail/recipient:' || $1, 0))",
        )
        .bind(recipient_hash)
        .execute(&mut *con)
        .await
        .convert_error()?;
        sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
            .fetch_one(con)
            .await
            .convert_error()
    }

    async fn clock_now(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<OffsetDateTime, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar::<_, OffsetDateTime>("SELECT clock_timestamp()")
            .fetch_one(con)
            .await
            .convert_error()
    }

    async fn recent_permit_times(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
        now: OffsetDateTime,
    ) -> error_stack::Result<Vec<OffsetDateTime>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar::<_, OffsetDateTime>(
            "SELECT created_at FROM auth_mail_permits \
             WHERE recipient_hash = $1 AND created_at > $2 \
             ORDER BY created_at DESC LIMIT 15",
        )
        .bind(recipient_hash)
        .bind(now - kernel::prelude::entity::PERMIT_HOURLY_WINDOW)
        .fetch_all(con)
        .await
        .convert_error()
    }

    async fn insert_permit(
        &self,
        executor: &mut Self::Connection,
        permit: &NewAuthMailPermit,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at, consumed_at) \
             VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN $4 ELSE NULL END)",
        )
        .bind(&permit.permit_id)
        .bind(&permit.recipient_hash)
        .bind(permit.purpose.as_str())
        .bind(permit.created_at)
        .bind(permit.consumed)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn outbox_has_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM auth_mail_outbox WHERE permit_id = $1)",
        )
        .bind(permit_id)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn lock_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
    ) -> error_stack::Result<Option<AuthMailPermitRecord>, KernelError> {
        let con: &mut PgConnection = executor;
        let row = sqlx::query_as::<_, PermitRow>(
            "SELECT recipient_hash, purpose, created_at, consumed_at \
             FROM auth_mail_permits WHERE permit_id = $1 FOR UPDATE",
        )
        .bind(permit_id)
        .fetch_optional(con)
        .await
        .convert_error()?;
        row.map(|row| {
            Ok(AuthMailPermitRecord {
                recipient_hash: row.recipient_hash,
                purpose: AuthMailPurpose::parse(&row.purpose)
                    .ok_or_else(|| Report::new(KernelError::Internal))?,
                created_at: row.created_at,
                consumed_at: row.consumed_at,
            })
        })
        .transpose()
    }

    async fn consume_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
        at: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("UPDATE auth_mail_permits SET consumed_at = $2 WHERE permit_id = $1")
            .bind(permit_id)
            .bind(at)
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn insert_outbox(
        &self,
        executor: &mut Self::Connection,
        row: &NewAuthMailOutbox,
    ) -> error_stack::Result<OutboxInsert, KernelError> {
        let con: &mut PgConnection = executor;
        let inserted = sqlx::query(
            "INSERT INTO auth_mail_outbox \
             (permit_id, purpose, status, reason, recipient, code, recipient_hash, \
              code_expires_at, next_attempt_at, received_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (permit_id) DO NOTHING",
        )
        .bind(&row.permit_id)
        .bind(row.purpose.map(AuthMailPurpose::as_str))
        .bind(row.status.as_str())
        .bind(row.reason)
        .bind(&row.recipient)
        .bind(&row.code)
        .bind(&row.recipient_hash)
        .bind(row.code_expires_at)
        .bind(row.next_attempt_at)
        .bind(row.received_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(if inserted.rows_affected() == 1 {
            OutboxInsert::Inserted
        } else {
            OutboxInsert::Conflict
        })
    }

    async fn insert_registration_notice(
        &self,
        executor: &mut Self::Connection,
        notice: NewRegistrationNotice<'_>,
    ) -> error_stack::Result<OutboxInsert, KernelError> {
        let con: &mut PgConnection = executor;
        let inserted = sqlx::query(
            "INSERT INTO auth_mail_outbox \
             (kind, permit_id, purpose, status, recipient, recipient_hash, code_expires_at, \
              next_attempt_at, received_at) \
             VALUES ('registration_exists', $1, 'registration', 'pending', $2, $3, $4, $5, $5) \
             ON CONFLICT (permit_id) DO NOTHING",
        )
        .bind(notice.permit_id)
        .bind(notice.recipient)
        .bind(notice.recipient_hash)
        .bind(notice.expires_at)
        .bind(notice.received_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(if inserted.rows_affected() == 1 {
            OutboxInsert::Inserted
        } else {
            OutboxInsert::Conflict
        })
    }

    async fn insert_captured(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
        code: &str,
        ttl: time::Duration,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let inserted = sqlx::query(
            "INSERT INTO auth_mail_outbox \
             (status, code, recipient_hash, code_expires_at, received_at) \
             VALUES ('captured', $1, $2, clock_timestamp() + make_interval(secs => $3), clock_timestamp()) \
             ON CONFLICT DO NOTHING",
        )
        .bind(code)
        .bind(recipient_hash)
        .bind(ttl.as_seconds_f64())
        .execute(con)
        .await
        .convert_error()?;
        Ok(inserted.rows_affected() == 1)
    }

    async fn take_captured(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
    ) -> error_stack::Result<Option<String>, KernelError> {
        self.require_transaction(executor)?;
        let con: &mut PgConnection = executor;
        // 1 つ目の文は行 lock だけを取る (期限は条件に入れない)。lock を待つ間に期限をまたいでも、
        // 待つ前に評価した条件が残らないよう、期限は lock の後の次の文で DB 時刻と比べる。
        let Some(row) = sqlx::query_as::<_, CapturedRow>(
            "SELECT id, code FROM auth_mail_outbox \
             WHERE recipient_hash = $1 AND status = 'captured' AND code IS NOT NULL FOR UPDATE",
        )
        .bind(recipient_hash)
        .fetch_optional(&mut *con)
        .await
        .convert_error()?
        else {
            return Ok(None);
        };
        let taken = sqlx::query(
            "UPDATE auth_mail_outbox SET status = 'consumed', code = NULL, \
             finished_at = clock_timestamp() \
             WHERE id = $1 AND code_expires_at > clock_timestamp()",
        )
        .bind(row.id)
        .execute(con)
        .await
        .convert_error()?;
        Ok(if taken.rows_affected() == 1 {
            row.code
        } else {
            None
        })
    }

    async fn lease_candidate(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Option<AuthMailLeaseCandidate>, KernelError> {
        let con: &mut PgConnection = executor;
        let row = sqlx::query_as::<_, LeaseRow>(
            "SELECT id, status, kind, purpose, recipient, code, attempts, code_expires_at \
             FROM auth_mail_outbox \
             WHERE status IN ('pending', 'retry_wait', 'sending') \
               AND next_attempt_at <= clock_timestamp() \
             ORDER BY next_attempt_at, id LIMIT 1 FOR UPDATE SKIP LOCKED",
        )
        .fetch_optional(con)
        .await
        .convert_error()?;
        row.map(|row| {
            let invalid = || Report::new(KernelError::Internal);
            Ok(AuthMailLeaseCandidate {
                id: row.id,
                status: OutboxStatus::parse(&row.status).ok_or_else(invalid)?,
                purpose: row
                    .purpose
                    .as_deref()
                    .and_then(AuthMailPurpose::parse)
                    .ok_or_else(invalid)?,
                recipient: row.recipient.ok_or_else(invalid)?,
                content: match row.kind.as_str() {
                    "code" => AuthMailContent::Code(row.code.ok_or_else(invalid)?),
                    "registration_exists" => AuthMailContent::RegistrationExists,
                    _ => return Err(invalid()),
                },
                attempts: row.attempts,
                code_expires_at: row.code_expires_at.ok_or_else(invalid)?,
            })
        })
        .transpose()
    }

    async fn abandon(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        reason: AbandonReason,
        at: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE auth_mail_outbox SET status = 'abandoned', reason = $2, recipient = NULL, \
             code = NULL, lease_token = NULL, lease_until = NULL, next_attempt_at = NULL, \
             finished_at = $3 WHERE id = $1",
        )
        .bind(id)
        .bind(reason.as_str())
        .bind(at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn start_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        attempt: i16,
        lease_token: &str,
        lease_until: OffsetDateTime,
        next_attempt_at: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "UPDATE auth_mail_outbox SET status = 'sending', attempts = $2, lease_token = $3, \
             lease_until = $4, next_attempt_at = $5 WHERE id = $1",
        )
        .bind(id)
        .bind(attempt)
        .bind(lease_token)
        .bind(lease_until)
        .bind(next_attempt_at)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn finish(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        lease_token: &str,
        outcome: AuthMailFinish,
        at: OffsetDateTime,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let query = match outcome {
            AuthMailFinish::Sent => sqlx::query(
                "UPDATE auth_mail_outbox SET status = 'sent', recipient = NULL, code = NULL, \
                 lease_token = NULL, lease_until = NULL, next_attempt_at = NULL, finished_at = $3 \
                 WHERE id = $1 AND lease_token = $2 AND status = 'sending'",
            )
            .bind(id)
            .bind(lease_token)
            .bind(at),
            AuthMailFinish::Abandoned(reason) => sqlx::query(
                "UPDATE auth_mail_outbox SET status = 'abandoned', reason = $4, recipient = NULL, \
                 code = NULL, lease_token = NULL, lease_until = NULL, next_attempt_at = NULL, \
                 finished_at = $3 \
                 WHERE id = $1 AND lease_token = $2 AND status = 'sending'",
            )
            .bind(id)
            .bind(lease_token)
            .bind(at)
            .bind(reason.as_str()),
            AuthMailFinish::RetryWait { next_attempt_at } => sqlx::query(
                "UPDATE auth_mail_outbox SET status = 'retry_wait', lease_token = NULL, \
                 lease_until = NULL, next_attempt_at = $3 \
                 WHERE id = $1 AND lease_token = $2 AND status = 'sending'",
            )
            .bind(id)
            .bind(lease_token)
            .bind(next_attempt_at),
        };
        Ok(query.execute(con).await.convert_error()?.rows_affected() == 1)
    }

    async fn purge_permits(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            "DELETE FROM auth_mail_permits WHERE permit_id IN ( \
             SELECT permit_id FROM auth_mail_permits \
             WHERE created_at < clock_timestamp() - interval '24 hours' \
             ORDER BY created_at LIMIT $1)",
        )
        .bind(limit)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }

    async fn purge_outbox(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            "DELETE FROM auth_mail_outbox WHERE id IN ( \
             SELECT id FROM auth_mail_outbox \
             WHERE received_at < clock_timestamp() - interval '24 hours' \
             ORDER BY received_at LIMIT $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(limit)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }

    async fn expire_captured_codes(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            "UPDATE auth_mail_outbox SET code = NULL WHERE id IN ( \
             SELECT id FROM auth_mail_outbox \
             WHERE status = 'captured' AND code IS NOT NULL \
               AND code_expires_at <= clock_timestamp() \
             ORDER BY code_expires_at LIMIT $1 FOR UPDATE SKIP LOCKED)",
        )
        .bind(limit)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }

    async fn abandon_overdue(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            "WITH picked AS ( \
               SELECT id, status, attempts FROM auth_mail_outbox \
               WHERE (status IN ('pending', 'retry_wait') \
                      AND code_expires_at - interval '10 seconds' <= clock_timestamp()) \
                  OR (status = 'sending' AND next_attempt_at <= clock_timestamp() \
                      AND (attempts >= 5 \
                           OR code_expires_at - interval '10 seconds' <= clock_timestamp())) \
               ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED) \
             UPDATE auth_mail_outbox o SET status = 'abandoned', \
               reason = CASE WHEN p.status = 'sending' AND p.attempts >= 5 \
                             THEN 'attempts' ELSE 'expired' END, \
               recipient = NULL, code = NULL, lease_token = NULL, lease_until = NULL, \
               next_attempt_at = NULL, finished_at = clock_timestamp() \
             FROM picked p WHERE o.id = p.id",
        )
        .bind(limit)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }
}

impl DependOnAuthMailRepository for PostgresDatabase {
    type AuthMailRepository = PostgresAuthMailRepository;

    fn auth_mail_repository(&self) -> &Self::AuthMailRepository {
        &PostgresAuthMailRepository
    }
}
