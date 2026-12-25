//! Repository-level tests of the key operation tables (E1-R A1, K-1 to K-4 in S3 form, P5R).

use super::isolated_db::IsolatedDatabase;
use super::master_key::seed_write_version;
use crate::database::PostgresDatabase;
use kernel::activitypub::ActorUrlBuilder;
use kernel::interfaces::crypto::{EncryptedPrivateKey, SigningAlgorithm};
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::read_model::{
    AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
};
use kernel::interfaces::repository::{
    DependOnKeyOpsRepository, DependOnProfileSigningKeyRepository, KeyOpsRepository, LockMode,
    ProfileSigningKeyRepository,
};
use kernel::prelude::entity::{
    AccountId, CasOutcome, Initiator, KeyLifecycle, KeyOpaque, KeyOwner, KeyRef, KeyState,
    KeyTransition, MasterKeyVersionId, NewOperation, OperationKind, OperationMode, ProfileId,
    ProfileSigningKey, SigningKeyId,
};
use kernel::test_utils::{AccountBuilder, ProfileBuilder};
use kernel::KernelError;
use time::OffsetDateTime;

async fn seed_profile(db: &PostgresDatabase) -> (ProfileId, String) {
    kernel::ensure_generator_initialized();
    let mut conn = db.connection().await.unwrap();
    seed_write_version(&mut conn).await;
    let account_id = AccountId::default();
    let account = AccountBuilder::new()
        .id(account_id.clone())
        .name(format!("key-ops-test-{}", account_id.as_ref()))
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

fn key(profile: &ProfileId, nanoid: &str, active: bool) -> ProfileSigningKey {
    let now = OffsetDateTime::now_utc();
    let mut lifecycle = KeyLifecycle::new_active(now, MasterKeyVersionId::new(1));
    if !active {
        lifecycle.activated_at = None;
    }
    ProfileSigningKey::new(
        SigningKeyId::default(),
        profile.clone(),
        SigningAlgorithm::Rsa3072,
        Some(EncryptedPrivateKey {
            ciphertext: "c".to_string(),
            nonce: "n".to_string(),
            salt: "s".to_string(),
            algorithm: SigningAlgorithm::Rsa3072,
        }),
        "-----BEGIN PUBLIC KEY-----\ntest\n-----END PUBLIC KEY-----".to_string(),
        ActorUrlBuilder::for_profile("https://example.com", nanoid).key_id(&KeyOpaque::generate()),
        now,
        None,
        None,
        1,
        lifecycle,
    )
}

fn operation(kind: OperationKind, mode: OperationMode) -> NewOperation {
    NewOperation {
        kind,
        mode,
        initiator: Initiator::Test,
        reason: "test".to_string(),
        stage: "preparing".to_string(),
        phase: None,
        write_version: None,
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn one_unfinished_primary_operation_and_any_number_of_emergencies() {
    let iso = IsolatedDatabase::create().await;
    let db = iso.database.clone();
    let mut conn = db.connection().await.unwrap();
    let repo = db.key_ops_repository();
    let now = repo.now(&mut conn).await.unwrap();

    repo.insert_operation(
        &mut conn,
        &operation(OperationKind::RotateProfile, OperationMode::Normal),
        now,
    )
    .await
    .unwrap();
    let second = repo
        .insert_operation(
            &mut conn,
            &operation(OperationKind::RotateInstance, OperationMode::Normal),
            now,
        )
        .await;
    assert_eq!(
        second.unwrap_err().current_context(),
        &KernelError::Concurrency
    );
    for _ in 0..3 {
        let emergency = repo
            .insert_operation(
                &mut conn,
                &operation(OperationKind::RotateProfile, OperationMode::Immediate),
                now,
            )
            .await
            .unwrap();
        assert_eq!(emergency.class.as_str(), "emergency");
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_target_has_one_unreleased_reservation_and_is_free_after_release() {
    let iso = IsolatedDatabase::create().await;
    let db = iso.database.clone();
    let mut conn = db.connection().await.unwrap();
    let repo = db.key_ops_repository();
    let now = repo.now(&mut conn).await.unwrap();
    let a = repo
        .insert_operation(
            &mut conn,
            &operation(OperationKind::RotateProfile, OperationMode::Immediate),
            now,
        )
        .await
        .unwrap();
    let b = repo
        .insert_operation(
            &mut conn,
            &operation(OperationKind::RotateProfile, OperationMode::Immediate),
            now,
        )
        .await
        .unwrap();
    assert!(repo
        .acquire_target(&mut conn, a.id, "operation", "profile:7", None, now)
        .await
        .unwrap());
    assert!(!repo
        .acquire_target(&mut conn, b.id, "operation", "profile:7", None, now)
        .await
        .unwrap());
    assert_eq!(
        repo.target_holder(&mut conn, "profile:7").await.unwrap(),
        Some(a.id)
    );
    repo.release_operation_targets(&mut conn, a.id, now)
        .await
        .unwrap();
    assert!(repo
        .acquire_target(&mut conn, b.id, "operation", "profile:7", None, now)
        .await
        .unwrap());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_key_walks_prepared_published_active_retired_erased_and_the_cache_token_moves() {
    let iso = IsolatedDatabase::create().await;
    let db = iso.database.clone();
    let mut conn = db.connection().await.unwrap();
    let repo = db.key_ops_repository();
    let keys = db.profile_signing_key_repository();
    let (profile, nanoid) = seed_profile(&db).await;
    let old = key(&profile, &nanoid, true);
    let new = key(&profile, &nanoid, false);
    keys.create(&mut conn, &old).await.unwrap();
    keys.create(&mut conn, &new).await.unwrap();
    let owner = KeyOwner::Profile(profile.clone());
    let now = repo.now(&mut conn).await.unwrap();

    let new_ref = KeyRef::Profile(new.id().clone());
    let old_ref = KeyRef::Profile(old.id().clone());
    let record = repo.find_key(&mut conn, &new_ref).await.unwrap().unwrap();
    assert_eq!(record.state(), KeyState::Prepared);
    assert!(repo
        .transition_key(
            &mut conn,
            &new_ref,
            record.revision,
            KeyTransition::Publish(now)
        )
        .await
        .unwrap());
    let published = repo.find_key(&mut conn, &new_ref).await.unwrap().unwrap();
    assert_eq!(published.state(), KeyState::Published);
    assert_eq!(published.revision, record.revision + 1);
    assert!(
        !repo
            .transition_key(
                &mut conn,
                &new_ref,
                record.revision,
                KeyTransition::Publish(now)
            )
            .await
            .unwrap(),
        "a stale revision changes nothing"
    );

    // Retire the old key before activating the new one (K-1: one active key per owner and scheme).
    let old_record = repo.find_key(&mut conn, &old_ref).await.unwrap().unwrap();
    assert!(repo
        .transition_key(
            &mut conn,
            &old_ref,
            old_record.revision,
            KeyTransition::Retire {
                at: now,
                revoke_after: Some(now + time::Duration::days(1))
            }
        )
        .await
        .unwrap());
    assert!(repo.erase_key(&mut conn, &old_ref, now).await.unwrap());
    assert!(
        !repo.erase_key(&mut conn, &old_ref, now).await.unwrap(),
        "erasing twice does nothing"
    );
    assert!(repo
        .transition_key(
            &mut conn,
            &new_ref,
            published.revision,
            KeyTransition::Activate(now)
        )
        .await
        .unwrap());

    let erased = repo.find_key(&mut conn, &old_ref).await.unwrap().unwrap();
    assert_eq!(erased.state(), KeyState::Retired);
    assert!(!erased.has_ciphertext);
    assert_eq!(
        erased.revision,
        old_record.revision + 2,
        "the transition and the erasure each move it"
    );
    let all = repo
        .owner_keys(&mut conn, &owner, LockMode::None)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.iter().filter(|k| k.state() == KeyState::Active).count(),
        1
    );
    assert!(
        !repo
            .erase_key(&mut conn, &KeyRef::Profile(new.id().clone()), now)
            .await
            .unwrap(),
        "an active key is never erased"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_write_back_cas_is_classified_after_a_concurrent_change() {
    let iso = IsolatedDatabase::create().await;
    let db = iso.database.clone();
    let mut conn = db.connection().await.unwrap();
    let repo = db.key_ops_repository();
    let keys = db.profile_signing_key_repository();
    let (profile, nanoid) = seed_profile(&db).await;
    let now = repo.now(&mut conn).await.unwrap();

    // Keys are written under version 1, before the write version moves to 2.
    let ended = key(&profile, &nanoid, true);
    keys.create(&mut conn, &ended).await.unwrap();
    let ended_ref = KeyRef::Profile(ended.id().clone());
    let ended_read = repo.find_key(&mut conn, &ended_ref).await.unwrap().unwrap();
    repo.transition_key(
        &mut conn,
        &ended_ref,
        ended_read.revision,
        KeyTransition::Retire {
            at: now,
            revoke_after: None,
        },
    )
    .await
    .unwrap();
    repo.erase_key(&mut conn, &ended_ref, now).await.unwrap();
    let live = key(&profile, &nanoid, true);
    keys.create(&mut conn, &live).await.unwrap();
    let marked = key(&profile, &nanoid, false);
    keys.create(&mut conn, &marked).await.unwrap();
    sqlx::query(
        "INSERT INTO master_key_versions (id, salt, fingerprint) \
         VALUES (2, decode('00112233445566778899aabbccddeeff', 'hex'), \
                 decode('ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex'))",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    sqlx::query("UPDATE master_key_state SET write_version = 2, gen = gen + 1")
        .execute(&mut *conn)
        .await
        .unwrap();
    let ciphertext = EncryptedPrivateKey {
        ciphertext: "new".to_string(),
        nonce: "n".to_string(),
        salt: "s".to_string(),
        algorithm: SigningAlgorithm::Rsa3072,
    };
    let (v1, v2) = (MasterKeyVersionId::new(1), MasterKeyVersionId::new(2));

    // (a) The row was read at its old revision and a transition erased it afterwards.
    assert_eq!(
        repo.reencrypt_cas(
            &mut conn,
            &ended_ref,
            ended_read.revision,
            v1,
            v2,
            &ciphertext
        )
        .await
        .unwrap(),
        CasOutcome::Erased
    );

    // (b) Written once; the revision does not move; a second write finds it processed.
    let live_ref = KeyRef::Profile(live.id().clone());
    let live_read = repo.find_key(&mut conn, &live_ref).await.unwrap().unwrap();
    assert_eq!(
        repo.reencrypt_cas(
            &mut conn,
            &live_ref,
            live_read.revision,
            v1,
            v2,
            &ciphertext
        )
        .await
        .unwrap(),
        CasOutcome::Written
    );
    let after = repo.find_key(&mut conn, &live_ref).await.unwrap().unwrap();
    assert_eq!(after.revision, live_read.revision);
    assert_eq!(after.pw_version, Some(v2));
    assert_eq!(
        repo.reencrypt_cas(
            &mut conn,
            &live_ref,
            live_read.revision,
            v1,
            v2,
            &ciphertext
        )
        .await
        .unwrap(),
        CasOutcome::AlreadyWritten
    );

    // (c) A mark waits for a rebuild; (d) a revision-only change is retried by the caller.
    let marked_ref = KeyRef::Profile(marked.id().clone());
    let before = repo
        .find_key(&mut conn, &marked_ref)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE profile_signing_keys SET undecryptable_at = now(), undecryptable_reason = 'aead', revision = revision + 1 WHERE id = $1")
        .bind(marked.id().as_ref())
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        repo.reencrypt_cas(&mut conn, &marked_ref, before.revision, v1, v2, &ciphertext)
            .await
            .unwrap(),
        CasOutcome::Marked
    );
    sqlx::query("UPDATE profile_signing_keys SET undecryptable_at = NULL, undecryptable_reason = NULL WHERE id = $1")
        .bind(marked.id().as_ref())
        .execute(&mut *conn)
        .await
        .unwrap();
    assert_eq!(
        repo.reencrypt_cas(&mut conn, &marked_ref, before.revision, v1, v2, &ciphertext)
            .await
            .unwrap(),
        CasOutcome::RevisionChanged
    );
}
