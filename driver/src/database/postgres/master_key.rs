use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::repository::{
    DependOnMasterKeyRepository, InitializeOutcome, MasterKeyRepository, MasterKeyState,
    MasterKeyVersion, MasterKeyVersionState, Observation, ObservationResult,
};
use kernel::prelude::entity::MasterKeyVersionId;
use kernel::KernelError;
use sqlx::PgConnection;
use time::OffsetDateTime;

/// SQLSTATE the write gate (`key_write_gate`) raises.
pub(crate) const WRITE_GATE_SQLSTATE: &str = "EKW01";

/// Maps a database error of a key ciphertext write: the write gate becomes a `Concurrency` error
/// carrying [`kernel::interfaces::repository::WriteVersionChanged`], everything else the generic
/// conversion.
pub(crate) fn map_key_write_error(error: sqlx::Error) -> Report<KernelError> {
    if let sqlx::Error::Database(db_error) = &error {
        if db_error.code().as_deref() == Some(WRITE_GATE_SQLSTATE) {
            return Report::new(KernelError::Concurrency)
                .attach(kernel::interfaces::repository::WriteVersionChanged)
                .attach_printable("The master key write version changed (EKW01)");
        }
    }
    match Err::<(), sqlx::Error>(error).convert_error() {
        Err(report) => report,
        Ok(()) => Report::new(KernelError::Internal),
    }
}

#[derive(sqlx::FromRow)]
struct VersionRow {
    id: i64,
    salt: Vec<u8>,
    fingerprint: Vec<u8>,
    state: String,
}

#[derive(sqlx::FromRow)]
struct ObservationRow {
    boot_id: String,
    process_label: String,
    heartbeat_at: OffsetDateTime,
    t0: Option<OffsetDateTime>,
    v_gen: Option<i64>,
    v_epochs: serde_json::Value,
    v_versions: Vec<i64>,
    v_slots: serde_json::Value,
    v_degraded: bool,
}

impl TryFrom<ObservationRow> for Observation {
    type Error = Report<KernelError>;

    fn try_from(row: ObservationRow) -> Result<Self, Self::Error> {
        let result = match (row.t0, row.v_gen) {
            (Some(t0), Some(gen)) => {
                let epochs: Vec<(i64, i64)> =
                    serde_json::from_value(row.v_epochs).map_err(|e| {
                        Report::from(e)
                            .change_context(KernelError::Internal)
                            .attach_printable("Invalid observation epochs")
                    })?;
                Some(ObservationResult {
                    t0,
                    gen,
                    epochs,
                    versions: row
                        .v_versions
                        .into_iter()
                        .map(MasterKeyVersionId::new)
                        .collect(),
                    slots_current: row.v_slots["current"].as_bool().unwrap_or(false),
                    slots_next: row.v_slots["next"].as_bool().unwrap_or(false),
                    degraded: row.v_degraded,
                })
            }
            _ => None,
        };
        Ok(Observation {
            boot_id: row.boot_id,
            process_label: row.process_label,
            heartbeat_at: row.heartbeat_at,
            result,
        })
    }
}

pub struct PostgresMasterKeyRepository;

const ACTIVE_WITH_CIPHERTEXT: &str = "activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL AND encrypted_private_key IS NOT NULL";

impl MasterKeyRepository for PostgresMasterKeyRepository {
    type Connection = PostgresConnection;

    async fn state(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<MasterKeyState, KernelError> {
        let con: &mut PgConnection = executor;
        let (write_version, gen): (Option<i64>, i64) = sqlx::query_as(
            //language=postgresql
            "SELECT write_version, gen FROM master_key_state WHERE singleton",
        )
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(MasterKeyState {
            write_version: write_version.map(MasterKeyVersionId::new),
            gen,
        })
    }

    async fn versions(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<MasterKeyVersion>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<VersionRow> = sqlx::query_as(
            //language=postgresql
            "SELECT id, salt, fingerprint, state FROM master_key_versions ORDER BY id",
        )
        .fetch_all(con)
        .await
        .convert_error()?;
        rows.into_iter()
            .map(|row| {
                Ok(MasterKeyVersion {
                    id: MasterKeyVersionId::new(row.id),
                    salt: row.salt,
                    fingerprint: row.fingerprint,
                    state: match row.state.as_str() {
                        "live" => MasterKeyVersionState::Live,
                        "lost" => MasterKeyVersionState::Lost,
                        other => {
                            return Err(Report::new(KernelError::Internal)
                                .attach_printable(format!("Unknown version state: {other}")))
                        }
                    },
                })
            })
            .collect()
    }

    async fn initialize(
        &self,
        executor: &mut Self::Connection,
        salt: &[u8],
        fingerprint: &[u8],
    ) -> error_stack::Result<InitializeOutcome, KernelError> {
        let con: &mut PgConnection = executor;
        let existing: Option<i64> = sqlx::query_scalar(
            //language=postgresql
            "SELECT write_version FROM master_key_state WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *con)
        .await
        .convert_error()?;
        if let Some(version) = existing {
            return Ok(InitializeOutcome::AlreadyInitialized(
                MasterKeyVersionId::new(version),
            ));
        }
        let unversioned: bool = sqlx::query_scalar(
            //language=postgresql
            r#"
            SELECT EXISTS (SELECT 1 FROM profile_signing_keys WHERE encrypted_private_key IS NOT NULL)
                OR EXISTS (SELECT 1 FROM instance_signing_keys WHERE encrypted_private_key IS NOT NULL)
            "#,
        )
        .fetch_one(&mut *con)
        .await
        .convert_error()?;
        if unversioned {
            return Err(Report::new(KernelError::Rejected).attach_printable(
                "unversioned_ciphertext: key ciphertext exists without a master key version",
            ));
        }
        sqlx::query(
            //language=postgresql
            "INSERT INTO master_key_versions (id, salt, fingerprint) VALUES (1, $1, $2)",
        )
        .bind(salt)
        .bind(fingerprint)
        .execute(&mut *con)
        .await
        .convert_error()?;
        sqlx::query(
            //language=postgresql
            "UPDATE master_key_state SET write_version = 1, gen = gen + 1 WHERE singleton",
        )
        .execute(&mut *con)
        .await
        .convert_error()?;
        Ok(InitializeOutcome::Initialized(MasterKeyVersionId::new(1)))
    }

    async fn is_degraded(
        &self,
        executor: &mut Self::Connection,
        visible: &[MasterKeyVersionId],
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let visible: Vec<i64> = visible.iter().map(|v| v.get()).collect();
        let degraded: bool = sqlx::query_scalar(&format!(
            //language=postgresql
            r#"
            SELECT (EXISTS (SELECT 1 FROM profile_signing_keys WHERE {ACTIVE_WITH_CIPHERTEXT})
                    OR EXISTS (SELECT 1 FROM instance_signing_keys WHERE {ACTIVE_WITH_CIPHERTEXT}))
               AND NOT (EXISTS (SELECT 1 FROM profile_signing_keys
                                WHERE {ACTIVE_WITH_CIPHERTEXT} AND undecryptable_at IS NULL
                                  AND pw_version = ANY($1))
                        OR EXISTS (SELECT 1 FROM instance_signing_keys
                                   WHERE {ACTIVE_WITH_CIPHERTEXT} AND undecryptable_at IS NULL
                                     AND pw_version = ANY($1)))
            "#
        ))
        .bind(&visible)
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(degraded)
    }

    async fn active_key_versions(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<(MasterKeyVersionId, i64)>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<(i64, i64)> = sqlx::query_as(&format!(
            //language=postgresql
            r#"
            SELECT pw_version, COUNT(*)::bigint FROM (
                SELECT pw_version FROM profile_signing_keys
                WHERE {ACTIVE_WITH_CIPHERTEXT} AND undecryptable_at IS NULL AND pw_version IS NOT NULL
                UNION ALL
                SELECT pw_version FROM instance_signing_keys
                WHERE {ACTIVE_WITH_CIPHERTEXT} AND undecryptable_at IS NULL AND pw_version IS NOT NULL
            ) k
            GROUP BY pw_version ORDER BY pw_version
            "#
        ))
        .fetch_all(con)
        .await
        .convert_error()?;
        Ok(rows
            .into_iter()
            .map(|(version, count)| (MasterKeyVersionId::new(version), count))
            .collect())
    }

    async fn record_observation(
        &self,
        executor: &mut Self::Connection,
        observation: &Observation,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        let current_gen: i64 = sqlx::query_scalar(
            //language=postgresql
            "SELECT gen FROM master_key_state WHERE singleton FOR SHARE",
        )
        .fetch_one(&mut *con)
        .await
        .convert_error()?;
        let Some(result) = &observation.result else {
            sqlx::query(
                //language=postgresql
                r#"
                INSERT INTO master_key_observations (boot_id, process_label, heartbeat_at)
                VALUES ($1, $2, clock_timestamp())
                ON CONFLICT (boot_id) DO UPDATE SET heartbeat_at = clock_timestamp()
                "#,
            )
            .bind(&observation.boot_id)
            .bind(&observation.process_label)
            .execute(&mut *con)
            .await
            .convert_error()?;
            return Ok(true);
        };
        if result.gen != current_gen {
            return Ok(false);
        }
        let mut seen = result.epochs.clone();
        seen.sort_unstable();
        let mut now_confirming: Vec<(i64, i64)> = sqlx::query_as(
            //language=postgresql
            "SELECT id, confirm_epoch FROM key_operations \
             WHERE kind = 'reencrypt' AND state <> 'completed' AND stage = 'confirming'",
        )
        .fetch_all(&mut *con)
        .await
        .convert_error()?;
        now_confirming.sort_unstable();
        if seen != now_confirming {
            return Ok(false);
        }
        let epochs = serde_json::to_value(&result.epochs).map_err(|e| {
            Report::from(e)
                .change_context(KernelError::Internal)
                .attach_printable("Failed to serialize observation epochs")
        })?;
        let slots = serde_json::json!({"current": result.slots_current, "next": result.slots_next});
        let versions: Vec<i64> = result.versions.iter().map(|v| v.get()).collect();
        sqlx::query(
            //language=postgresql
            r#"
            INSERT INTO master_key_observations
                (boot_id, process_label, heartbeat_at, t0, v_gen, v_epochs, v_versions, v_slots, v_degraded)
            VALUES ($1, $2, clock_timestamp(), $3, $4, $5, $6, $7, $8)
            ON CONFLICT (boot_id) DO UPDATE SET
                heartbeat_at = clock_timestamp(), t0 = EXCLUDED.t0, v_gen = EXCLUDED.v_gen,
                v_epochs = EXCLUDED.v_epochs, v_versions = EXCLUDED.v_versions,
                v_slots = EXCLUDED.v_slots, v_degraded = EXCLUDED.v_degraded
            "#,
        )
        .bind(&observation.boot_id)
        .bind(&observation.process_label)
        .bind(result.t0)
        .bind(result.gen)
        .bind(epochs)
        .bind(&versions)
        .bind(slots)
        .bind(result.degraded)
        .execute(&mut *con)
        .await
        .convert_error()?;
        Ok(true)
    }

    async fn database_time(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<OffsetDateTime, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            //language=postgresql
            "SELECT clock_timestamp()",
        )
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn is_eligible(
        &self,
        executor: &mut Self::Connection,
        boot_id: &str,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            //language=postgresql
            r#"
            SELECT EXISTS (
                SELECT 1 FROM master_key_observations o, master_key_state s
                WHERE o.boot_id = $1 AND o.t0 IS NOT NULL AND o.v_gen = s.gen
                  AND clock_timestamp() - o.t0 < interval '60 seconds'
            )
            "#,
        )
        .bind(boot_id)
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn live_observations(
        &self,
        executor: &mut Self::Connection,
        alive_for_secs: i64,
    ) -> error_stack::Result<Vec<Observation>, KernelError> {
        let con: &mut PgConnection = executor;
        let rows: Vec<ObservationRow> = sqlx::query_as(
            //language=postgresql
            r#"
            SELECT boot_id, process_label, heartbeat_at, t0, v_gen, v_epochs, v_versions, v_slots, v_degraded
            FROM master_key_observations
            WHERE heartbeat_at > clock_timestamp() - make_interval(secs => $1::double precision)
            ORDER BY boot_id
            "#,
        )
        .bind(alive_for_secs as f64)
        .fetch_all(con)
        .await
        .convert_error()?;
        rows.into_iter().map(Observation::try_from).collect()
    }

    async fn purge_observations(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<u64, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            //language=postgresql
            "DELETE FROM master_key_observations WHERE heartbeat_at < clock_timestamp() - interval '1 day'",
        )
        .execute(con)
        .await
        .convert_error()?
        .rows_affected())
    }

    async fn open_notification(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        target: &str,
        reason: &str,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            //language=postgresql
            r#"
            INSERT INTO key_notifications (kind, target, reason) VALUES ($1, $2, $3)
            ON CONFLICT (kind, target) WHERE resolved_at IS NULL DO NOTHING
            "#,
        )
        .bind(kind)
        .bind(target)
        .bind(reason)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected()
            > 0)
    }

    async fn resolve_notification(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        target: &str,
    ) -> error_stack::Result<bool, KernelError> {
        let con: &mut PgConnection = executor;
        Ok(sqlx::query(
            //language=postgresql
            "UPDATE key_notifications SET resolved_at = clock_timestamp() WHERE kind = $1 AND target = $2 AND resolved_at IS NULL",
        )
        .bind(kind)
        .bind(target)
        .execute(con)
        .await
        .convert_error()?
        .rows_affected()
            > 0)
    }

    async fn open_notifications(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
    ) -> error_stack::Result<Vec<(String, String)>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as(
            //language=postgresql
            "SELECT target, reason FROM key_notifications WHERE kind = $1 AND resolved_at IS NULL ORDER BY id",
        )
        .bind(kind)
        .fetch_all(con)
        .await
        .convert_error()
    }

    async fn lock_state(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<MasterKeyState, KernelError> {
        let con: &mut PgConnection = executor;
        let (write_version, gen): (Option<i64>, i64) = sqlx::query_as(
            //language=postgresql
            "SELECT write_version, gen FROM master_key_state WHERE singleton FOR UPDATE",
        )
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(MasterKeyState {
            write_version: write_version.map(MasterKeyVersionId::new),
            gen,
        })
    }

    async fn register_version(
        &self,
        executor: &mut Self::Connection,
        salt: &[u8],
        fingerprint: &[u8],
    ) -> error_stack::Result<MasterKeyVersionId, KernelError> {
        let con: &mut PgConnection = executor;
        let id: i64 = sqlx::query_scalar(
            //language=postgresql
            "INSERT INTO master_key_versions (id, salt, fingerprint) \
             VALUES ((SELECT COALESCE(MAX(id), 0) + 1 FROM master_key_versions), $1, $2) RETURNING id",
        )
        .bind(salt)
        .bind(fingerprint)
        .fetch_one(con)
        .await
        .convert_error()?;
        Ok(MasterKeyVersionId::new(id))
    }

    async fn set_write_version(
        &self,
        executor: &mut Self::Connection,
        version: MasterKeyVersionId,
    ) -> error_stack::Result<i64, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_scalar(
            //language=postgresql
            "UPDATE master_key_state SET write_version = $1, gen = gen + 1 WHERE singleton RETURNING gen",
        )
        .bind(version.get())
        .fetch_one(con)
        .await
        .convert_error()
    }

    async fn mark_versions_lost(
        &self,
        executor: &mut Self::Connection,
        versions: &[MasterKeyVersionId],
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        let ids: Vec<i64> = versions.iter().map(|version| version.get()).collect();
        sqlx::query(
            //language=postgresql
            "UPDATE master_key_versions SET state = 'lost' WHERE id = ANY($1)",
        )
        .bind(&ids)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn confirming_epochs(
        &self,
        executor: &mut Self::Connection,
    ) -> error_stack::Result<Vec<(i64, i64)>, KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query_as(
            //language=postgresql
            "SELECT id, confirm_epoch FROM key_operations \
             WHERE kind = 'reencrypt' AND state <> 'completed' AND stage = 'confirming' ORDER BY id",
        )
        .fetch_all(con)
        .await
        .convert_error()
    }

    async fn append_event(
        &self,
        executor: &mut Self::Connection,
        kind: &str,
        initiator: &str,
        reason: &str,
        detail: serde_json::Value,
    ) -> error_stack::Result<(), KernelError> {
        let con: &mut PgConnection = executor;
        sqlx::query(
            //language=postgresql
            "INSERT INTO key_events (kind, initiator, reason, detail) VALUES ($1, $2, $3, $4)",
        )
        .bind(kind)
        .bind(initiator)
        .bind(reason)
        .bind(detail)
        .execute(con)
        .await
        .convert_error()?;
        Ok(())
    }
}

impl DependOnMasterKeyRepository for PostgresDatabase {
    type MasterKeyRepository = PostgresMasterKeyRepository;

    fn master_key_repository(&self) -> &Self::MasterKeyRepository {
        &PostgresMasterKeyRepository
    }
}

/// Test fixture: registers master key version 1 and makes it the write version when the database
/// has none yet, so that tests which insert key ciphertext directly pass the write gate. Idempotent
/// and safe against concurrent callers.
#[cfg(test)]
pub(crate) async fn seed_write_version(con: &mut PgConnection) {
    sqlx::query(
        "INSERT INTO master_key_versions (id, salt, fingerprint) \
         VALUES (1, decode('00112233445566778899aabbccddeeff', 'hex'), \
                 decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex')) \
         ON CONFLICT DO NOTHING",
    )
    .execute(&mut *con)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE master_key_state SET write_version = 1, gen = gen + 1 WHERE write_version IS NULL",
    )
    .execute(&mut *con)
    .await
    .unwrap();
}

/// TP-5 (E1-P G1 to G3): the write gate of key ciphertext, in both key tables.
#[cfg(test)]
mod gate_tests {
    use crate::database::postgres::isolated_db::IsolatedDatabase;
    use kernel::interfaces::database::DatabaseConnection;
    use kernel::interfaces::read_model::{
        AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
    };
    use kernel::prelude::entity::AccountId;
    use kernel::test_utils::{AccountBuilder, ProfileBuilder};
    use sqlx::{Pool, Postgres};

    const CIPHERTEXT: &str = r#"{"ciphertext":"c","nonce":"n","salt":"s","algorithm":"Rsa3072"}"#;
    const OTHER_CIPHERTEXT: &str =
        r#"{"ciphertext":"d","nonce":"n","salt":"s","algorithm":"Rsa3072"}"#;

    #[derive(Clone, Copy, PartialEq)]
    enum Table {
        Profile,
        Instance,
    }

    fn is_gate_error(error: &sqlx::Error) -> bool {
        error
            .as_database_error()
            .and_then(|database| database.code())
            .is_some_and(|code| code == "EKW01")
    }

    async fn seed_profile(iso: &IsolatedDatabase) -> i64 {
        kernel::ensure_generator_initialized();
        let mut conn = iso.database.connection().await.unwrap();
        let account_id = AccountId::default();
        let account = AccountBuilder::new()
            .id(account_id.clone())
            .name(format!("gate-test-{}", account_id.as_ref()))
            .build();
        iso.database
            .account_read_model()
            .create(&mut conn, &account)
            .await
            .unwrap();
        let profile = ProfileBuilder::new().account_id(account_id).build();
        iso.database
            .profile_read_model()
            .create_initial_personal_account_profile(&mut conn, &profile)
            .await
            .unwrap();
        *profile.id().as_ref()
    }

    /// Inserts an active key of `table` with ciphertext written under `version`. A Profile key
    /// belongs to `profile_id`; there is one instance.
    async fn insert(
        pool: &Pool<Postgres>,
        table: Table,
        profile_id: i64,
        version: Option<i64>,
    ) -> Result<(), sqlx::Error> {
        let opaque = kernel::generate_id();
        match table {
            Table::Profile => sqlx::query(
                "INSERT INTO profile_signing_keys (id, profile_id, algorithm, encrypted_private_key, \
                 public_key_pem, key_id_uri, activated_at, pw_version) \
                 VALUES ($1, $2, 'Rsa3072', $3::jsonb, 'public', $4, NOW(), $5)",
            )
            .bind(opaque)
            .bind(profile_id)
            .bind(CIPHERTEXT)
            .bind(format!("https://emumet.example/ap/profiles/p#key-{opaque}"))
            .bind(version)
            .execute(pool)
            .await
            .map(|_| ()),
            Table::Instance => {
                sqlx::query(
                    "INSERT INTO instance_identity (public_origin) VALUES ('https://emumet.example') \
                     ON CONFLICT DO NOTHING",
                )
                .execute(pool)
                .await?;
                sqlx::query(
                    "INSERT INTO instance_signing_keys (id, algorithm, encrypted_private_key, \
                     public_key_pem, key_id_uri, activated_at, pw_version) \
                     VALUES ($1, 'Rsa3072', $2::jsonb, 'public', $3, NOW(), $4)",
                )
                .bind(format!("{:032x}", opaque))
                .bind(CIPHERTEXT)
                .bind(format!("https://emumet.example/ap/instance#key-{opaque}"))
                .bind(version)
                .execute(pool)
                .await
                .map(|_| ())
            }
        }
    }

    fn name(table: Table) -> &'static str {
        match table {
            Table::Profile => "profile_signing_keys",
            Table::Instance => "instance_signing_keys",
        }
    }

    async fn rows(pool: &Pool<Postgres>, table: Table) -> i64 {
        sqlx::query_scalar(&format!("SELECT count(*) FROM {}", name(table)))
            .fetch_one(pool)
            .await
            .unwrap()
    }

    #[test_with::env(DATABASE_URL)]
    #[tokio::test]
    async fn ciphertext_is_saved_only_under_the_current_write_version_in_both_key_tables() {
        for table in [Table::Profile, Table::Instance] {
            let iso = IsolatedDatabase::create().await;
            let pool = &iso.pool;
            let profile_id = seed_profile(&iso).await;
            let table_name = name(table);

            // Not initialised (write_version NULL): refused whatever the key says.
            for version in [None, Some(1)] {
                if version.is_some() {
                    for id in [1, 2] {
                        sqlx::query(
                            "INSERT INTO master_key_versions (id, salt, fingerprint) VALUES ($1, \
                             decode('00112233445566778899aabbccddeeff', 'hex'), \
                             decode(repeat('0' || $1::text, 32), 'hex')) ON CONFLICT DO NOTHING",
                        )
                        .bind(id as i64)
                        .execute(pool)
                        .await
                        .unwrap();
                    }
                }
                let error = insert(pool, table, profile_id, version).await.unwrap_err();
                assert!(is_gate_error(&error), "{table_name} {version:?}: {error:?}");
            }

            // The state row (lock point 5) is missing: refused.
            sqlx::query("DELETE FROM master_key_state")
                .execute(pool)
                .await
                .unwrap();
            let error = insert(pool, table, profile_id, Some(1)).await.unwrap_err();
            assert!(
                is_gate_error(&error),
                "{table_name} without state: {error:?}"
            );
            sqlx::query("INSERT INTO master_key_state (singleton) VALUES (TRUE)")
                .execute(pool)
                .await
                .unwrap();

            // Initialised at version 1: an older or other version is refused, the current passes.
            sqlx::query("UPDATE master_key_state SET write_version = 1, gen = gen + 1")
                .execute(pool)
                .await
                .unwrap();
            let error = insert(pool, table, profile_id, Some(2)).await.unwrap_err();
            assert!(
                is_gate_error(&error),
                "{table_name} other version: {error:?}"
            );
            assert_eq!(rows(pool, table).await, 0, "a refused write leaves no row");
            insert(pool, table, profile_id, Some(1)).await.unwrap();
            assert_eq!(rows(pool, table).await, 1);

            // The write version moves to 2: rewriting under 1 is refused, re-encryption under 2
            // passes, and erasing passes under any version.
            sqlx::query("UPDATE master_key_state SET write_version = 2, gen = gen + 1")
                .execute(pool)
                .await
                .unwrap();
            let stale = sqlx::query(&format!(
                "UPDATE {table_name} SET encrypted_private_key = encrypted_private_key, pw_version = 1"
            ))
            .execute(pool)
            .await
            .unwrap_err();
            assert!(
                is_gate_error(&stale),
                "{table_name} stale rewrite: {stale:?}"
            );
            sqlx::query(&format!(
                "UPDATE {table_name} SET encrypted_private_key = $1::jsonb, pw_version = 2, \
                 revision = revision + 1"
            ))
            .bind(OTHER_CIPHERTEXT)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("UPDATE master_key_state SET write_version = 1, gen = gen + 1")
                .execute(pool)
                .await
                .unwrap();
            sqlx::query(&format!(
                "UPDATE {table_name} SET encrypted_private_key = NULL, erased_at = NOW(), \
                 retired_at = NOW(), revision = revision + 1"
            ))
            .execute(pool)
            .await
            .unwrap();
        }
    }
}
