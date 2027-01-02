use crate::database::PostgresDatabase;
use crate::ConvertError;
use kernel::interfaces::auth_settings::SecurityFreeze;
use kernel::interfaces::database::DatabaseConnection;
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

#[derive(Clone)]
pub struct PostgresSecurityFreeze {
    database: PostgresDatabase,
}

impl PostgresSecurityFreeze {
    pub fn new(database: PostgresDatabase) -> Self {
        Self { database }
    }
}

impl SecurityFreeze for PostgresSecurityFreeze {
    async fn frozen_until(
        &self,
        identity_id: &str,
    ) -> error_stack::Result<Option<OffsetDateTime>, KernelError> {
        let mut executor = self.database.connection().await?;
        let con: &mut PgConnection = &mut executor;
        sqlx::query_scalar("SELECT frozen_until FROM auth_security_freezes WHERE identity_id = $1")
            .bind(identity_id)
            .fetch_optional(con)
            .await
            .convert_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::isolated_db::IsolatedDatabase;
    use time::macros::datetime;

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn the_freeze_of_the_identity_alone_is_read() {
        let iso = IsolatedDatabase::create().await;
        let until = datetime!(2027-01-01 09:00:00 UTC);
        sqlx::query(
            "INSERT INTO auth_security_freezes (identity_id, frozen_until) VALUES ($1, $2)",
        )
        .bind("identity-1")
        .bind(until)
        .execute(&iso.pool)
        .await
        .unwrap();
        let freeze = PostgresSecurityFreeze::new(iso.database.clone());

        assert_eq!(
            freeze.frozen_until("identity-1").await.unwrap(),
            Some(until)
        );
        assert_eq!(freeze.frozen_until("identity-2").await.unwrap(), None);
    }
}
