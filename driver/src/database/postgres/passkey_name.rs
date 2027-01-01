use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use kernel::interfaces::auth_settings::{
    DependOnPasskeyNameRepository, PasskeyCredentialId, PasskeyName, PasskeyNameRepository,
};
use kernel::KernelError;
use sqlx::PgConnection;

#[derive(Clone, Default)]
pub struct PostgresPasskeyNameRepository;

impl PasskeyNameRepository for PostgresPasskeyNameRepository {
    type Connection = PostgresConnection;

    async fn upsert(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        credential_id: &PasskeyCredentialId,
        name: &PasskeyName,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            "INSERT INTO passkey_names (identity_id, credential_id, name) VALUES ($1, $2, $3) \
             ON CONFLICT (identity_id, credential_id) DO UPDATE SET name = EXCLUDED.name",
        )
        .bind(identity_id)
        .bind(credential_id.as_str())
        .bind(name.as_str())
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn find_by_identity(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
    ) -> error_stack::Result<Vec<(String, String)>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, (String, String)>(
            "SELECT credential_id, name FROM passkey_names WHERE identity_id = $1",
        )
        .bind(identity_id)
        .fetch_all(con)
        .await
        .convert_error()
    }
}

impl DependOnPasskeyNameRepository for PostgresDatabase {
    type PasskeyNameRepository = PostgresPasskeyNameRepository;

    fn passkey_name_repository(&self) -> &Self::PasskeyNameRepository {
        &PostgresPasskeyNameRepository
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::isolated_db::IsolatedDatabase;
    use kernel::interfaces::database::DatabaseConnection;

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn a_name_is_replaced_only_for_the_same_identity_and_credential() {
        let iso = IsolatedDatabase::create().await;
        let repository = PostgresPasskeyNameRepository;
        let mut executor = iso.database.connection().await.unwrap();
        let first = PasskeyCredentialId::from_bytes(b"first").unwrap();
        let second = PasskeyCredentialId::from_bytes(b"second").unwrap();
        for (identity, credential, name) in [
            ("identity-1", &first, "Phone"),
            ("identity-1", &second, "Laptop"),
            ("identity-2", &first, "Other"),
            ("identity-1", &first, "Renamed"),
        ] {
            let name = PasskeyName::parse(name).unwrap();
            repository
                .upsert(&mut executor, identity, credential, &name)
                .await
                .unwrap();
        }

        let mut names = repository
            .find_by_identity(&mut executor, "identity-1")
            .await
            .unwrap();
        names.sort();
        let mut expected = vec![
            (first.as_str().to_string(), "Renamed".to_string()),
            (second.as_str().to_string(), "Laptop".to_string()),
        ];
        expected.sort();
        assert_eq!(names, expected);
        assert_eq!(
            repository
                .find_by_identity(&mut executor, "identity-2")
                .await
                .unwrap(),
            [(first.as_str().to_string(), "Other".to_string())]
        );
    }
}
