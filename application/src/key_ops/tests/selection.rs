//! SEL (T25) and #38, #45 (E1-R SG1/SG2, E1-P NT2): the choice of the signing key reads the
//! database every time, whatever the cache holds.

use super::degraded::{select, why};
use super::support::{Env, TestModule};
use crate::key_ops::signing::{SigningOwner, SigningUnavailable};
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::prelude::entity::ProfileId;

const A: &[u8] = b"password-a";

/// A process, a Profile with a key, and a second Profile with a usable key, so that marking or
/// retiring the first key does not leave the process without any usable key (which would be the
/// degraded state, not a per-key refusal).
async fn with_key(env: &Env) -> (TestModule, ProfileId) {
    let p = env.started(Some(A), None).await;
    let (profile, _) = env.seed_profile(&p).await;
    env.seed_profile(&p).await;
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 2);
    (p, profile)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_choice_follows_the_database_even_when_the_key_is_warm_in_the_cache() {
    let env = Env::new().await;
    let (p, profile) = with_key(&env).await;
    let owner = SigningOwner::Profile(profile.clone());
    let first = select(&p, &owner).await.unwrap();

    // A new revision of the row is a different cache entry: the key is read and unlocked again.
    sqlx::query("UPDATE profile_signing_keys SET revision = revision + 1 WHERE profile_id = $1")
        .bind(*profile.as_ref())
        .execute(&env.iso.pool)
        .await
        .unwrap();
    let reloaded = select(&p, &owner).await.unwrap();
    assert_eq!(reloaded.key_id_uri, first.key_id_uri);
    assert_eq!(reloaded.revision, first.revision + 1);

    // A mark set by another process stops signing at once (warm cache or not).
    sqlx::query(
        "UPDATE profile_signing_keys SET undecryptable_at = NOW(), undecryptable_reason = 'aead', \
         revision = revision + 1 WHERE profile_id = $1",
    )
    .bind(*profile.as_ref())
    .execute(&env.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        why(&p, &owner).await,
        Some(SigningUnavailable::Undecryptable)
    );

    // Retiring the key (ciphertext erased) leaves no active key.
    sqlx::query(
        "UPDATE profile_signing_keys SET retired_at = NOW(), encrypted_private_key = NULL, \
         erased_at = NOW(), revision = revision + 1 WHERE profile_id = $1",
    )
    .bind(*profile.as_ref())
    .execute(&env.iso.pool)
    .await
    .unwrap();
    assert_eq!(why(&p, &owner).await, Some(SigningUnavailable::NoActiveKey));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_ciphertext_that_does_not_authenticate_is_marked_once_and_never_regenerated() {
    let env = Env::new().await;
    let (p, profile) = with_key(&env).await;
    let owner = SigningOwner::Profile(profile.clone());
    env.damage(
        "profile_signing_keys",
        &format!(
            "UPDATE profile_signing_keys SET encrypted_private_key = \
             jsonb_set(encrypted_private_key, '{{ciphertext}}', '\"AAAA\"') WHERE profile_id = {}",
            profile.as_ref()
        ),
    )
    .await;

    // The first attempt finds the failure under a version the process can see: it marks the key and
    // opens one notification. Every later choice is refused without another.
    assert_eq!(
        why(&p, &owner).await,
        Some(SigningUnavailable::Undecryptable)
    );
    assert_eq!(
        why(&p, &owner).await,
        Some(SigningUnavailable::Undecryptable)
    );
    assert_eq!(env.open_notifications("key_undecryptable").await.len(), 1);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys WHERE undecryptable_reason = 'aead'")
            .await,
        1
    );

    // A second process sees the mark too (without opening anything), and the self-repair does not
    // treat a marked key as a missing one.
    let q = env.started(Some(A), None).await;
    assert_eq!(
        why(&q, &owner).await,
        Some(SigningUnavailable::Undecryptable)
    );
    assert_eq!(q.ensure_profile_signing_keys().await.unwrap().created, 0);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        2
    );
    assert_eq!(env.open_notifications("key_undecryptable").await.len(), 1);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_delivery_jobs")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_owner_state_row_exists_with_its_initial_generation_and_no_lock_is_ever_reported() {
    let env = Env::new().await;
    let (p, profile) = with_key(&env).await;

    assert_eq!(
        env.count(&format!(
            "SELECT count(*) FROM key_owner_state WHERE owner_kind = 'profile' \
             AND owner_id = {} AND gen = 0 AND lock_op_id IS NULL AND locked_at IS NULL",
            profile.as_ref()
        ))
        .await,
        1
    );
    // The lock itself arrives with the rotation (S3): nothing locks an owner in S2.
    assert!(select(&p, &SigningOwner::Profile(profile)).await.is_ok());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_save_neither_waits_for_nor_deadlocks_with_a_holder_of_the_owner_row() {
    let env = Env::new().await;
    let (p, profile) = with_key(&env).await;
    // The Profile loses its key (revoked, ciphertext erased), so the self-repair has to save one
    // while the owner row (lock point 3) exists and is held by someone else.
    sqlx::query(
        "UPDATE profile_signing_keys SET revoked_at = NOW(), encrypted_private_key = NULL, \
         erased_at = NOW(), revision = revision + 1 WHERE profile_id = $1",
    )
    .bind(*profile.as_ref())
    .execute(&env.iso.pool)
    .await
    .unwrap();

    // B takes (3) FOR UPDATE and then (5) FOR UPDATE, in the permitted order.
    let mut holder = env.iso.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM key_owner_state WHERE owner_kind = 'profile' AND owner_id = $1 FOR UPDATE",
    )
    .bind(*profile.as_ref())
    .execute(&mut *holder)
    .await
    .unwrap();

    // A saves a key meanwhile: it must not wait for (3).
    let saver = p.clone();
    let save = tokio::spawn(async move { saver.ensure_profile_signing_keys().await });
    let created = tokio::time::timeout(std::time::Duration::from_secs(20), save)
        .await
        .expect("the save did not wait for the owner row")
        .unwrap()
        .unwrap();
    assert_eq!(created.created, 1);

    sqlx::query("SELECT 1 FROM master_key_state FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    holder.commit().await.unwrap();

    // The two keys of the Profile have different opaque parts (U-5) and the key id is unique.
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT key_id_uri FROM profile_signing_keys WHERE profile_id = $1 ORDER BY created_at",
    )
    .bind(*profile.as_ref())
    .fetch_all(&env.iso.pool)
    .await
    .unwrap();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    assert!(ids.iter().all(|id| id.contains("#key-")), "{ids:?}");
    assert_eq!(
        env.count(
            "SELECT count(*) FROM pg_constraint WHERE conname = 'profile_signing_keys_key_id_uri_key' AND contype = 'u'"
        )
        .await,
        1,
        "a key id is never reused"
    );
}
