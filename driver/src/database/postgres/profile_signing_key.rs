use super::master_key::map_key_write_error;
use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::crypto::{EncryptedPrivateKey, SigningAlgorithm};
use kernel::interfaces::repository::{
    DependOnProfileSigningKeyRepository, ProfileSigningKeyRepository,
};
use kernel::prelude::entity::{KeyLifecycle, MasterKeyVersionId, UndecryptableReason};
use kernel::prelude::entity::{ProfileId, ProfileSigningKey, SigningKeyId};
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

const ONE_ACTIVE_KEY_INDEX: &str = "profile_signing_keys_one_active_per_profile";
const ONE_UNACTIVATED_KEY_INDEX: &str = "profile_signing_keys_one_unactivated_per_profile";
const KEY_ID_URI_UNIQUE: &str = "profile_signing_keys_key_id_uri_key";

const COLUMNS: &str = "id, profile_id, algorithm, encrypted_private_key, public_key_pem, key_id_uri, created_at, revoked_at, retired_at, revision, scheme, published_at, activated_at, revoke_after, erased_at, pw_version, undecryptable_at, undecryptable_reason";

#[derive(sqlx::FromRow)]
struct ProfileSigningKeyRow {
    id: i64,
    profile_id: i64,
    algorithm: String,
    encrypted_private_key: Option<serde_json::Value>,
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

impl TryFrom<ProfileSigningKeyRow> for ProfileSigningKey {
    type Error = Report<KernelError>;

    fn try_from(value: ProfileSigningKeyRow) -> Result<Self, Self::Error> {
        let algorithm: SigningAlgorithm = serde_json::from_str(&format!("\"{}\"", value.algorithm))
            .map_err(|e| {
                Report::from(e)
                    .change_context(KernelError::Internal)
                    .attach_printable(format!("Invalid algorithm: {}", value.algorithm))
            })?;
        let encrypted_private_key = value
            .encrypted_private_key
            .map(serde_json::from_value::<EncryptedPrivateKey>)
            .transpose()
            .map_err(|e| {
                Report::from(e)
                    .change_context(KernelError::Internal)
                    .attach_printable("Failed to deserialize encrypted_private_key")
            })?;
        let undecryptable = match (value.undecryptable_at, value.undecryptable_reason) {
            (Some(at), Some(reason)) => Some((at, UndecryptableReason::parse(&reason)?)),
            _ => None,
        };
        Ok(ProfileSigningKey::new(
            SigningKeyId::new(value.id),
            ProfileId::new(value.profile_id),
            algorithm,
            encrypted_private_key,
            value.public_key_pem,
            value.key_id_uri,
            value.created_at,
            value.revoked_at,
            value.retired_at,
            value.revision,
            KeyLifecycle {
                scheme: value.scheme,
                published_at: value.published_at,
                activated_at: value.activated_at,
                revoke_after: value.revoke_after,
                erased_at: value.erased_at,
                pw_version: value.pw_version.map(MasterKeyVersionId::new),
                undecryptable,
            },
        ))
    }
}

pub struct PostgresProfileSigningKeyRepository;

impl ProfileSigningKeyRepository for PostgresProfileSigningKeyRepository {
    type Connection = PostgresConnection;

    async fn find_by_id(
        &self,
        executor: &mut Self::Connection,
        id: &SigningKeyId,
    ) -> error_stack::Result<ProfileSigningKey, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, ProfileSigningKeyRow>(&format!(
            "SELECT {COLUMNS} FROM profile_signing_keys WHERE id = $1"
        ))
        .bind(id.as_ref())
        .fetch_optional(con)
        .await
        .convert_error()?
        .ok_or_else(|| {
            Report::new(KernelError::NotFound)
                .attach_printable(format!("ProfileSigningKey not found: {}", id))
        })
        .and_then(ProfileSigningKey::try_from)
    }

    async fn find_by_profile_id(
        &self,
        executor: &mut Self::Connection,
        profile_id: &ProfileId,
    ) -> error_stack::Result<Vec<ProfileSigningKey>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, ProfileSigningKeyRow>(&format!(
            "SELECT {COLUMNS} FROM profile_signing_keys WHERE profile_id = $1 ORDER BY created_at, id"
        ))
        .bind(profile_id.as_ref())
        .fetch_all(con)
        .await
        .convert_error()
        .and_then(|rows| {
            rows.into_iter()
                .map(ProfileSigningKey::try_from)
                .collect::<Result<_, _>>()
        })
    }

    async fn find_active_by_profile_id(
        &self,
        executor: &mut Self::Connection,
        profile_id: &ProfileId,
    ) -> error_stack::Result<Vec<ProfileSigningKey>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as::<_, ProfileSigningKeyRow>(&format!(
            "SELECT {COLUMNS} FROM profile_signing_keys \
             WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL"
        ))
        .bind(profile_id.as_ref())
        .fetch_all(con)
        .await
        .convert_error()
        .and_then(|rows| {
            rows.into_iter()
                .map(ProfileSigningKey::try_from)
                .collect::<Result<_, _>>()
        })
    }

    async fn create(
        &self,
        executor: &mut Self::Connection,
        signing_key: &ProfileSigningKey,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        let encrypted_private_key_json = signing_key
            .encrypted_private_key()
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|e| {
                Report::from(e)
                    .change_context(KernelError::Internal)
                    .attach_printable("Failed to serialize encrypted_private_key")
            })?;
        let lifecycle = &signing_key.lifecycle;

        let result = sqlx::query(
            //language=postgresql
            r#"
            INSERT INTO profile_signing_keys
                (id, profile_id, algorithm, encrypted_private_key, public_key_pem, key_id_uri, created_at,
                 revoked_at, retired_at, revision, scheme, published_at, activated_at, revoke_after,
                 erased_at, pw_version, undecryptable_at, undecryptable_reason)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
            "#,
        )
        .bind(signing_key.id().as_ref())
        .bind(signing_key.profile_id().as_ref())
        .bind(signing_key.algorithm().to_string())
        .bind(encrypted_private_key_json)
        .bind(&signing_key.public_key_pem)
        .bind(&signing_key.key_id_uri)
        .bind(signing_key.created_at)
        .bind(signing_key.revoked_at)
        .bind(signing_key.retired_at)
        .bind(signing_key.revision)
        .bind(&lifecycle.scheme)
        .bind(lifecycle.published_at)
        .bind(lifecycle.activated_at)
        .bind(lifecycle.revoke_after)
        .bind(lifecycle.erased_at)
        .bind(lifecycle.pw_version.map(|v| v.get()))
        .bind(lifecycle.undecryptable.map(|(at, _)| at))
        .bind(lifecycle.undecryptable.map(|(_, reason)| reason.as_str()))
        .execute(con)
        .await;
        match result {
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(db_error))
                if matches!(
                    db_error.constraint(),
                    Some(ONE_ACTIVE_KEY_INDEX | ONE_UNACTIVATED_KEY_INDEX | KEY_ID_URI_UNIQUE)
                ) =>
            {
                Err(Report::new(KernelError::Concurrency)
                    .attach_printable("Profile already has such a signing key"))
            }
            Err(e) => Err(map_key_write_error(e)),
        }
    }

    async fn revoke(
        &self,
        executor: &mut Self::Connection,
        id: &SigningKeyId,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            //language=postgresql
            r#"
            UPDATE profile_signing_keys
            SET revoked_at = NOW(), revision = revision + 1
            WHERE id = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(id.as_ref())
        .execute(con)
        .await
        .convert_error()?;
        if result.rows_affected() == 0 {
            return Err(Report::new(KernelError::NotFound).attach_printable(format!(
                "ProfileSigningKey not found or already revoked: {}",
                id
            )));
        }
        Ok(())
    }

    async fn mark_undecryptable(
        &self,
        executor: &mut Self::Connection,
        id: &SigningKeyId,
        expected_revision: i64,
        reason: UndecryptableReason,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let result = sqlx::query(
            //language=postgresql
            r#"
            UPDATE profile_signing_keys
            SET undecryptable_at = clock_timestamp(), undecryptable_reason = $3, revision = revision + 1
            WHERE id = $1 AND revision = $2 AND undecryptable_at IS NULL AND encrypted_private_key IS NOT NULL
            "#,
        )
        .bind(id.as_ref())
        .bind(expected_revision)
        .bind(reason.as_str())
        .execute(con)
        .await
        .convert_error()?;
        Ok(result.rows_affected() == 1)
    }

    async fn lock_provisioning(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('emumet.profile_signing_keys.provisioning', 0))")
            .execute(con)
            .await
            .convert_error()?;
        Ok(())
    }

    async fn find_profiles_without_active_key(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> error_stack::Result<Vec<(ProfileId, String)>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<(i64, String)> = sqlx::query_as(
            //language=postgresql
            r#"
            -- A deactivated Account has no Profile projection row. Created events retain the
            -- immutable actor identity (id/nanoid), even across transfers and UsernameSet.
            WITH existing_profiles AS (
                SELECT id, nanoid FROM profiles
                UNION ALL
                SELECT e.id, e.data ->> 'nanoid' AS nanoid
                FROM profile_events e
                WHERE e.data ->> 'type' = 'created'
                  AND NOT EXISTS (SELECT 1 FROM profiles p WHERE p.id = e.id)
            )
            SELECT p.id, p.nanoid
            FROM existing_profiles p
            WHERE NOT EXISTS (
                SELECT 1 FROM profile_signing_keys k
                WHERE k.profile_id = p.id
                  AND k.activated_at IS NOT NULL AND k.retired_at IS NULL AND k.revoked_at IS NULL
            )
            ORDER BY p.id
            LIMIT $1
            "#,
        )
        .bind(limit)
        .fetch_all(con)
        .await
        .convert_error()?;
        Ok(rows
            .into_iter()
            .map(|(id, nanoid)| (ProfileId::new(id), nanoid))
            .collect())
    }
}

impl DependOnProfileSigningKeyRepository for PostgresDatabase {
    type ProfileSigningKeyRepository = PostgresProfileSigningKeyRepository;

    fn profile_signing_key_repository(&self) -> &Self::ProfileSigningKeyRepository {
        &PostgresProfileSigningKeyRepository
    }
}

#[cfg(test)]
mod test {
    use crate::crypto::{Argon2Encryptor, RsaRawGenerator};
    use crate::database::postgres::isolated_db::IsolatedDatabase;
    use crate::database::PostgresDatabase;
    use crate::http_signing::{HttpSignatureVerifierImpl, HttpSignerImpl};
    use base64::{engine::general_purpose, Engine as _};
    use kernel::activitypub::ActorUrlBuilder;
    use kernel::interfaces::crypto::{
        EncryptedPrivateKey, KeyEncryptor, RawKeyGenerator, SigningAlgorithm,
    };
    use kernel::interfaces::database::DatabaseConnection;
    use kernel::interfaces::http_signing::{
        HttpSignatureVerificationInput, HttpSignatureVerifier, HttpSigner, HttpSigningRequest,
        SignatureVerificationResult,
    };
    use kernel::interfaces::read_model::{
        AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
    };
    use kernel::interfaces::repository::{
        DependOnProfileSigningKeyRepository, ProfileSigningKeyRepository,
    };
    use kernel::prelude::entity::{
        AccountId, KeyLifecycle, KeyOpaque, MasterKeyVersionId, ProfileId, ProfileSigningKey,
        SigningKeyId,
    };
    use kernel::test_utils::{AccountBuilder, ProfileBuilder};
    use kernel::KernelError;
    use sha2::Digest;
    use std::collections::HashMap;
    use time::OffsetDateTime;

    async fn seed_profile(db: &PostgresDatabase) -> (ProfileId, String) {
        kernel::ensure_generator_initialized();
        let mut conn = db.connection().await.unwrap();
        crate::database::postgres::master_key::seed_write_version(&mut conn).await;
        let account_id = AccountId::default();
        let account = AccountBuilder::new()
            .id(account_id.clone())
            .name(format!("profile-key-test-{}", account_id.as_ref()))
            .build();
        db.account_read_model()
            .create(&mut conn, &account)
            .await
            .unwrap();
        let profile = ProfileBuilder::new().account_id(account_id).build();
        db.profile_read_model()
            .create_initial_personal_account_profile(&mut conn, &profile)
            .await
            .unwrap();
        (profile.id().clone(), profile.nanoid().as_ref().to_string())
    }

    fn key_for(profile_id: &ProfileId, nanoid: &str) -> ProfileSigningKey {
        let now = OffsetDateTime::now_utc();
        ProfileSigningKey::new(
            SigningKeyId::default(),
            profile_id.clone(),
            SigningAlgorithm::Rsa3072,
            Some(EncryptedPrivateKey {
                ciphertext: "c".to_string(),
                nonce: "n".to_string(),
                salt: "s".to_string(),
                algorithm: SigningAlgorithm::Rsa3072,
            }),
            "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----".to_string(),
            ActorUrlBuilder::for_profile("https://example.com", nanoid)
                .key_id(&KeyOpaque::generate()),
            now,
            None,
            None,
            1,
            KeyLifecycle::new_active(now, MasterKeyVersionId::new(1)),
        )
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn one_active_key_per_profile_and_revocation_allows_rotation() {
        let iso = IsolatedDatabase::create().await;
        let db = iso.database.clone();
        let mut conn = db.connection().await.unwrap();
        let repository = db.profile_signing_key_repository();
        let (profile_id, nanoid) = seed_profile(&db).await;

        let first = key_for(&profile_id, &nanoid);
        repository.create(&mut conn, &first).await.unwrap();
        let loaded = repository.find_by_id(&mut conn, first.id()).await.unwrap();
        assert_eq!(loaded.profile_id(), &profile_id);
        assert_eq!(loaded.key_id_uri, first.key_id_uri);
        assert_eq!(loaded.public_key_pem, first.public_key_pem);
        assert_eq!(
            repository
                .find_active_by_profile_id(&mut conn, &profile_id)
                .await
                .unwrap()
                .len(),
            1
        );

        let second = key_for(&profile_id, &nanoid);
        let error = repository.create(&mut conn, &second).await.unwrap_err();
        assert_eq!(error.current_context(), &KernelError::Concurrency);

        repository.revoke(&mut conn, first.id()).await.unwrap();
        assert!(repository
            .find_active_by_profile_id(&mut conn, &profile_id)
            .await
            .unwrap()
            .is_empty());
        repository.create(&mut conn, &second).await.unwrap();
        assert_eq!(
            repository
                .find_by_profile_id(&mut conn, &profile_id)
                .await
                .unwrap()
                .len(),
            2
        );
        let error = repository.revoke(&mut conn, first.id()).await.unwrap_err();
        assert_eq!(error.current_context(), &KernelError::NotFound);
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn provisioning_pages_over_dormant_event_identities_without_replacing_existing_keys() {
        let iso = crate::database::isolated_db::IsolatedDatabase::create().await;
        let db = &iso.database;
        let (profile_id, nanoid) = seed_profile(db).await;
        let mut conn = db.connection().await.unwrap();
        let repository = db.profile_signing_key_repository();
        let retained = key_for(&profile_id, &nanoid);
        repository.create(&mut conn, &retained).await.unwrap();
        // The same identity in a row and its event stream must not appear twice. Its active key
        // must also exclude it from every page. The remaining 502 exist ONLY in the event log.
        sqlx::query(
            "INSERT INTO profile_events (id, version, event_name, data) VALUES \
             ($1, 1, 'profile_created', jsonb_build_object('type', 'created', 'nanoid', $2::text))",
        )
        .bind(profile_id.as_ref())
        .bind(&nanoid)
        .execute(&iso.pool)
        .await
        .unwrap();
        let base = kernel::generate_id();
        sqlx::query(
            "INSERT INTO profile_events (id, version, event_name, data) \
             SELECT $1::bigint + n, 1, 'profile_created', \
               jsonb_build_object('type', 'created', 'nanoid', 'dormant-' || n) \
             FROM generate_series(1, 502) n",
        )
        .bind(base)
        .execute(&iso.pool)
        .await
        .unwrap();
        let first = repository
            .find_profiles_without_active_key(&mut conn, 500)
            .await
            .unwrap();
        assert_eq!(first.len(), 500);
        for (id, nanoid) in first {
            repository
                .create(&mut conn, &key_for(&id, &nanoid))
                .await
                .unwrap();
        }
        let second = repository
            .find_profiles_without_active_key(&mut conn, 500)
            .await
            .unwrap();
        assert_eq!(second.len(), 2);
        for (id, nanoid) in second {
            repository
                .create(&mut conn, &key_for(&id, &nanoid))
                .await
                .unwrap();
        }
        assert!(repository
            .find_profiles_without_active_key(&mut conn, 500)
            .await
            .unwrap()
            .is_empty());
        let loaded = repository
            .find_by_id(&mut conn, retained.id())
            .await
            .unwrap();
        assert_eq!(loaded.public_key_pem, retained.public_key_pem);
        assert_eq!(loaded.key_id_uri, retained.key_id_uri);
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn keys_survive_the_deletion_of_the_profile_row_and_reattach() {
        let iso = IsolatedDatabase::create().await;
        let db = iso.database.clone();
        let mut conn = db.connection().await.unwrap();
        let repository = db.profile_signing_key_repository();
        let (profile_id, nanoid) = seed_profile(&db).await;
        let key = key_for(&profile_id, &nanoid);
        repository.create(&mut conn, &key).await.unwrap();
        // Deactivating the Account deletes the Profile projection row.
        let profile = db
            .profile_read_model()
            .find_by_id_unfiltered(&mut conn, &profile_id)
            .await
            .unwrap()
            .unwrap();
        sqlx::query("DELETE FROM profiles WHERE id=$1")
            .bind(profile_id.as_ref())
            .execute(&mut *conn)
            .await
            .unwrap();
        let retained = repository
            .find_active_by_profile_id(&mut conn, &profile_id)
            .await
            .unwrap();
        assert_eq!(retained.len(), 1, "the key must survive the Profile row");
        assert_eq!(retained[0].id(), key.id());
        // The projector re-materializes the same Profile id: the key is attached again.
        db.profile_read_model()
            .create_initial_personal_account_profile(
                &mut conn,
                &kernel::prelude::entity::Profile::from(profile),
            )
            .await
            .unwrap();
        assert_eq!(
            repository
                .find_active_by_profile_id(&mut conn, &profile_id)
                .await
                .unwrap()[0]
                .public_key_pem,
            key.public_key_pem
        );
        // A second active key is still refused (one active key per Profile).
        let error = repository
            .create(&mut conn, &key_for(&profile_id, &nanoid))
            .await
            .unwrap_err();
        assert_eq!(error.current_context(), &KernelError::Concurrency);
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn a_signature_made_with_the_stored_profile_key_verifies() {
        let iso = IsolatedDatabase::create().await;
        let db = iso.database.clone();
        let mut conn = db.connection().await.unwrap();
        let repository = db.profile_signing_key_repository();
        let (profile_id, nanoid) = seed_profile(&db).await;

        // Generate and store exactly like the Profile key use case does.
        let password = b"profile-key-test-password";
        let raw = RsaRawGenerator.generate_raw().unwrap();
        let encrypted = Argon2Encryptor::default()
            .encrypt(&raw.private_key_pem, password, raw.algorithm)
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let key = ProfileSigningKey::new(
            SigningKeyId::default(),
            profile_id.clone(),
            raw.algorithm,
            Some(encrypted),
            raw.public_key_pem.clone(),
            ActorUrlBuilder::for_profile("https://example.com", &nanoid)
                .key_id(&KeyOpaque::generate()),
            now,
            None,
            None,
            1,
            KeyLifecycle::new_active(now, MasterKeyVersionId::new(1)),
        );
        repository.create(&mut conn, &key).await.unwrap();

        // Load, decrypt and sign with the stored key.
        let stored = repository
            .find_active_by_profile_id(&mut conn, &profile_id)
            .await
            .unwrap()
            .remove(0);
        let private_key_pem = Argon2Encryptor::default()
            .decrypt(stored.encrypted_private_key().as_ref().unwrap(), password)
            .unwrap();
        let body = b"{\"type\":\"Follow\"}";
        let mut headers = HashMap::new();
        headers.insert("host".to_string(), "remote.example".to_string());
        headers.insert(
            "date".to_string(),
            httpdate::fmt_http_date(std::time::SystemTime::now()),
        );
        headers.insert(
            "digest".to_string(),
            format!(
                "SHA-256={}",
                general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
            ),
        );
        let request = HttpSigningRequest {
            method: "POST".to_string(),
            url: "https://remote.example/inbox".to_string(),
            headers,
            body: Some(body.to_vec()),
        };
        let signed = HttpSignerImpl
            .sign(
                &request,
                &private_key_pem,
                &stored.key_id_uri,
                stored.algorithm(),
            )
            .await
            .unwrap();

        let mut verifier = HttpSignatureVerifierImpl::new().unwrap();
        verifier.cache_actor_key(&stored.key_id_uri, stored.public_key_pem.clone());
        let input = HttpSignatureVerificationInput {
            method: request.method.clone(),
            url: request.url.clone(),
            headers: signed.cavage_headers.clone(),
            body: request.body.clone(),
        };
        assert_eq!(
            verifier.verify(&input).await.unwrap(),
            SignatureVerificationResult::Valid {
                key_id: stored.key_id_uri.clone()
            }
        );

        // A tampered body no longer verifies.
        let mut tampered = input;
        tampered.body = Some(b"{\"type\":\"Undo\"}".to_vec());
        assert!(matches!(
            verifier.verify(&tampered).await.unwrap(),
            SignatureVerificationResult::Invalid(_)
        ));
    }
}
