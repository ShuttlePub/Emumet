//! Wa (type a), TI, #4, #40, #41, #45 (E1-P G4, G6, G7, IN6): the saves of key material.

use super::support::{Env, FixedRawGenerator, TestModule};
use crate::instance_identity::EnsureInstanceIdentityUseCase;
use crate::key_ops::signing::SigningUnavailable;
use crate::key_ops::write::{retry_key_write, write_ticket};
use crate::profile_signing_key::{CreateProfileSigningKeyUseCase, EnsureProfileSigningKeysUseCase};
use kernel::interfaces::crypto::SigningAlgorithm;
use kernel::interfaces::database::{DependOnTransactionManager, TransactionManager};
use kernel::interfaces::repository::{is_version_unavailable, is_write_version_changed};
use kernel::prelude::entity::{Nanoid, Profile, ProfileId};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const A: &[u8] = b"password-a";
const B: &[u8] = b"password-b";

/// One attempt of the product's save of a Profile key: prepare under the ticket's version, then
/// store in a transaction of its own. `before_store` runs between the two (a competing writer).
async fn attempt(
    module: &TestModule,
    profile_id: ProfileId,
    nanoid: String,
    ticket: crate::key_ops::write::WriteTicket,
    before_store: impl std::future::Future<Output = ()>,
) -> error_stack::Result<bool, kernel::KernelError> {
    let prepared = module.prepare_profile_key(ticket).await?;
    before_store.await;
    let deps = module.clone();
    module
        .transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                deps.store_profile_signing_key(
                    executor,
                    profile_id,
                    &Nanoid::<Profile>::new(nanoid),
                    SigningAlgorithm::Rsa3072,
                    prepared,
                )
                .await?;
                Ok(true)
            })
        })
        .await
}

/// A started process that sees versions 1 (A) and 2 (B) with write version 1, and a Profile.
async fn with_two_visible_versions(env: &Env) -> (TestModule, ProfileId, String) {
    let p = env.started(Some(A), Some(B)).await;
    assert_eq!(env.register_version(&p, B).await, 2);
    p.observe().await;
    let (profile, nanoid) = env.seed_profile(&p).await;
    (p, profile, nanoid)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_save_prepared_under_an_older_version_is_rejected_and_redone_as_a_whole() {
    let env = Env::new().await;
    let (p, profile, nanoid) = with_two_visible_versions(&env).await;
    let attempts = Arc::new(AtomicUsize::new(0));

    // The first attempt prepares under version 1; before it stores, another writer makes version 2
    // the write version. The gate (EKW01) rejects the row, the attempt is redone from the start.
    let saved = retry_key_write(&p, |ticket| {
        let number = attempts.fetch_add(1, Ordering::SeqCst);
        let competing = env.set_write_version(2);
        let (module, profile, nanoid) = (p.clone(), profile.clone(), nanoid.clone());
        async move {
            let before = async {
                if number == 0 {
                    competing.await;
                }
            };
            attempt(&module, profile, nanoid, ticket, before).await
        }
    })
    .await
    .unwrap();

    assert!(saved);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        1
    );
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys WHERE pw_version = 2")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_gate_rejects_the_stale_row_itself_and_three_failed_attempts_leave_nothing_saved() {
    let env = Env::new().await;
    let (p, profile, nanoid) = with_two_visible_versions(&env).await;

    // The write version moves under every attempt (1, 2, 1, 2 ...): all three are rejected.
    let flips = Arc::new(AtomicUsize::new(0));
    let error = retry_key_write(&p, |ticket| {
        let number = flips.fetch_add(1, Ordering::SeqCst);
        let next = if number.is_multiple_of(2) { 2 } else { 1 };
        let competing = env.set_write_version(next);
        let (module, profile, nanoid) = (p.clone(), profile.clone(), nanoid.clone());
        async move { attempt(&module, profile, nanoid, ticket, competing).await }
    })
    .await
    .unwrap_err();

    assert!(is_version_unavailable(&error), "{error:?}");
    assert_eq!(flips.load(Ordering::SeqCst), 3);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        0
    );
    assert_eq!(env.count("SELECT count(*) FROM key_events").await, 0);

    // The single attempt's error is the gate's own (so that the whole save is redone).
    p.observe().await;
    let ticket = write_ticket(&p).await.unwrap();
    let prepared = p.prepare_profile_key(ticket).await.unwrap();
    let current = env.write_version().await.unwrap();
    env.set_write_version(if current == 1 { 2 } else { 1 })
        .await;
    let deps = p.clone();
    let rejected = p
        .transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                deps.store_profile_signing_key(
                    executor,
                    profile,
                    &Nanoid::<Profile>::new(nanoid),
                    SigningAlgorithm::Rsa3072,
                    prepared,
                )
                .await
            })
        })
        .await
        .unwrap_err();
    assert!(is_write_version_changed(&rejected), "{rejected:?}");
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_save_is_refused_until_the_versions_are_initialised_and_goes_through_after() {
    let env = Env::new().await;
    let p = env.process(Some(A), None);

    // Before the initialisation there is no write version: no ticket, nothing is written.
    let error = write_ticket(&p).await.err().expect("no ticket yet");
    assert!(is_version_unavailable(&error), "{error:?}");

    p.start().await.unwrap();
    let (profile, nanoid) = env.seed_profile(&p).await;
    let saved = retry_key_write(&p, |ticket| {
        attempt(&p, profile.clone(), nanoid.clone(), ticket, async {})
    })
    .await
    .unwrap();
    assert!(saved);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn no_transaction_is_held_while_a_key_is_generated() {
    let env = Env::new().await;
    let (generator, generating, release) = FixedRawGenerator::held();
    let p = env.process_with(Some(A), None, generator);
    p.start().await.unwrap();
    let (_profile, _) = env.seed_profile(&p).await;

    let worker = p.clone();
    let mut repair = tokio::spawn(async move { worker.ensure_profile_signing_keys().await });
    // Every generation is held until it is released, so each look is taken during one.
    let mut generations = 0;
    let report = loop {
        tokio::select! {
            () = generating.notified() => {}
            ended = &mut repair => break ended.unwrap().unwrap(),
        }
        let idle_in_transaction: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
             AND state LIKE 'idle in transaction%'",
        )
        .fetch_one(&env.iso.pool)
        .await
        .unwrap();
        assert_eq!(
            idle_in_transaction, 0,
            "a transaction is open during generation"
        );
        generations += 1;
        release.send(()).unwrap();
    };
    assert!(generations >= 1, "no generation was observed");
    assert_eq!(report.created, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_self_repair_saves_one_key_for_a_profile_without_one_and_nothing_else() {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    env.seed_profile(&p).await;
    env.seed_profile(&p).await;
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 2);

    // A new Profile without a key: only it gets one; a repeat creates nothing.
    let (lonely, lonely_nanoid) = env.seed_profile(&p).await;
    let repaired = p.ensure_profile_signing_keys().await.unwrap();
    assert_eq!(repaired.created, 1);
    assert!(!repaired.skipped_degraded);
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 0);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        3
    );

    // One system audit event and one notification for the repair, and no Update was queued.
    assert_eq!(
        env.count(
            "SELECT count(*) FROM key_events WHERE kind = 'key_self_repaired' AND initiator = 'system'"
        )
        .await,
        3
    );
    assert_eq!(
        env.open_notifications("key_self_repaired")
            .await
            .iter()
            .filter(|(target, _)| *target == format!("profile:{}", lonely.as_ref()))
            .count(),
        1
    );
    assert_eq!(
        env.count("SELECT count(*) FROM profile_delivery_jobs")
            .await,
        0
    );
    let key_id: String = sqlx::query_scalar(&format!(
        "SELECT key_id_uri FROM profile_signing_keys WHERE profile_id = {}",
        lonely.as_ref()
    ))
    .fetch_one(&env.iso.pool)
    .await
    .unwrap();
    assert!(
        key_id.contains(&format!("/ap/profiles/{lonely_nanoid}#key-")),
        "{key_id}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_instance_identity_that_cannot_be_written_yet_is_deferred_when_key_ciphertext_exists() {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    env.seed_profile(&p).await;
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);
    // Versioned ciphertext exists but no instance key (as when W4 never ran).
    assert_eq!(
        env.count("SELECT count(*) FROM instance_signing_keys")
            .await,
        0
    );

    // A process that cannot see any version: W4 is put off, the start-up does not stop.
    let blind = env.started(Some(b"password-other"), None).await;
    let report = blind.ensure_instance_identity().await.unwrap();
    assert!(report.deferred);
    assert!(!report.created);
    assert_eq!(report.unavailable, Some(SigningUnavailable::NoActiveKey));
    assert_eq!(env.count("SELECT count(*) FROM instance_identity").await, 0);

    // When a version becomes visible the identity is created.
    blind.ring.set_current(Some(A.to_vec()));
    blind.observe().await;
    let report = blind.ensure_instance_identity().await.unwrap();
    assert!(!report.deferred);
    assert!(report.created);
    assert_eq!(
        env.count("SELECT count(*) FROM instance_signing_keys")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_instance_identity_stops_the_start_when_there_is_neither_key_nor_a_visible_version() {
    let env = Env::new().await;
    env.started(Some(A), None).await;

    // Initialised, no key ciphertext anywhere, and this process sees no version: a configuration
    // error, not a deferral.
    let blind = env.started(Some(B), None).await;
    let error = blind.ensure_instance_identity().await.unwrap_err();
    assert!(is_version_unavailable(&error), "{error:?}");
    assert_eq!(env.count("SELECT count(*) FROM instance_identity").await, 0);
}
