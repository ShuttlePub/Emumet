//! TI and TP-3 (E1-P IN2, IN3): the initialisation of the master key versions.

use super::support::Env;
use kernel::activitypub::ActorUrlBuilder;
use kernel::interfaces::crypto::EncryptedPrivateKey;
use kernel::interfaces::crypto::SigningAlgorithm;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    DependOnProfileSigningKeyRepository, ProfileSigningKeyRepository,
};
use kernel::prelude::entity::{KeyLifecycle, KeyOpaque, ProfileSigningKey, SigningKeyId};

const A: &[u8] = b"password-a";
const B: &[u8] = b"password-b";

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_empty_database_gets_its_first_version_from_current() {
    let env = Env::new().await;
    assert_eq!(env.write_version().await, None);

    let first = env.started(Some(A), None).await;

    assert_eq!(env.write_version().await, Some(1));
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        1
    );
    assert_eq!(env.count("SELECT gen FROM master_key_state").await, 1);
    assert_eq!(first.visible(), vec![1]);

    // A second start does not register another version.
    let second = env.started(Some(A), None).await;
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        1
    );
    assert_eq!(env.count("SELECT gen FROM master_key_state").await, 1);
    assert_eq!(second.visible(), vec![1]);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_uninitialised_database_without_a_current_password_stops_and_writes_nothing() {
    let env = Env::new().await;
    let module = env.process(None, Some(B));

    assert!(module.start().await.is_err());

    assert_eq!(env.write_version().await, None);
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        0
    );
    assert_eq!(env.count("SELECT gen FROM master_key_state").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_initialised_database_starts_without_current_and_a_missing_password_only_degrades() {
    let env = Env::new().await;
    env.started(Some(A), None).await;

    // No `current` file, but `next` holds the version's password: it starts and sees the version.
    let from_next = env.started(None, Some(A)).await;
    assert_eq!(from_next.visible(), vec![1]);

    // Neither file: the start does not stop, the process just sees no version.
    let blind = env.started(None, None).await;
    assert!(blind.visible().is_empty());
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn ciphertext_without_a_version_stops_the_initialisation_and_writes_nothing() {
    let env = Env::new().await;
    let module = env.process(Some(A), None);
    let (profile_id, nanoid) = env.seed_profile(&module).await;

    // A key written before versions existed: ciphertext, no version. The write gate would refuse
    // it, so it is put in with the gate and its check constraint switched off.
    let now = time::OffsetDateTime::now_utc();
    let key = ProfileSigningKey::new(
        SigningKeyId::default(),
        profile_id,
        SigningAlgorithm::Rsa3072,
        Some(EncryptedPrivateKey {
            ciphertext: "c".to_string(),
            nonce: "n".to_string(),
            salt: "s".to_string(),
            algorithm: SigningAlgorithm::Rsa3072,
        }),
        "public".to_string(),
        ActorUrlBuilder::for_profile("https://emumet.example", &nanoid)
            .key_id(&KeyOpaque::generate()),
        now,
        None,
        None,
        1,
        KeyLifecycle {
            pw_version: None,
            ..KeyLifecycle::new_active(now, kernel::prelude::entity::MasterKeyVersionId::new(1))
        },
    );
    for statement in [
        "ALTER TABLE profile_signing_keys DISABLE TRIGGER key_20_write_gate",
        "ALTER TABLE profile_signing_keys DROP CONSTRAINT profile_signing_keys_ciphertext_has_version",
    ] {
        sqlx::query(statement).execute(&env.iso.pool).await.unwrap();
    }
    {
        let mut conn = module.database_connection().connection().await.unwrap();
        module
            .profile_signing_key_repository()
            .create(&mut conn, &key)
            .await
            .unwrap();
    }
    for statement in [
        "ALTER TABLE profile_signing_keys ENABLE TRIGGER key_20_write_gate",
        "ALTER TABLE profile_signing_keys ADD CONSTRAINT profile_signing_keys_ciphertext_has_version \
         CHECK (encrypted_private_key IS NULL OR pw_version IS NOT NULL) NOT VALID",
    ] {
        sqlx::query(statement).execute(&env.iso.pool).await.unwrap();
    }

    let error = module.start().await.unwrap_err();
    assert!(
        format!("{error:?}").contains("unversioned_ciphertext"),
        "{error:?}"
    );

    assert_eq!(env.write_version().await, None);
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        0
    );
    assert_eq!(env.count("SELECT gen FROM master_key_state").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn simultaneous_starts_with_different_current_passwords_agree_on_one_first_version() {
    let env = Env::new().await;
    let first = env.process(Some(A), None);
    let second = env.process(Some(B), None);

    let (a, b) = tokio::join!(first.start(), second.start());
    a.expect("the first process starts");
    b.expect("the second process starts");

    // Whoever took the state row first set the version; the other only observes that it does not
    // match its own password.
    assert_eq!(
        env.count("SELECT count(*) FROM master_key_versions").await,
        1
    );
    assert_eq!(env.write_version().await, Some(1));
    let sees: Vec<usize> = [&first, &second]
        .iter()
        .map(|m| m.visible().len())
        .collect();
    assert_eq!(
        sees.iter().sum::<usize>(),
        1,
        "exactly one process sees version 1: {sees:?}"
    );
}
