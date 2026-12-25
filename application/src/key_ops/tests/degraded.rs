//! DG and #38, #39, #41, #43 to #45 (E1-P DG1 to DG3, NT3, NT4): what a process that cannot see
//! the password of a version does. Nothing is regenerated, nothing is marked, nothing is sent.

use super::support::{Env, TestModule};
use crate::instance_identity::{EnsureInstanceIdentityUseCase, UnlockInstanceSigningKeyUseCase};
use crate::key_ops::signing::{
    select_signing_key, unavailable, Selection, SigningOwner, SigningUnavailable, SCHEME,
};
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::database::DependOnDatabaseConnection;
use kernel::prelude::entity::ProfileId;
use kernel::KernelError;

const A: &[u8] = b"password-a";
const B: &[u8] = b"password-b";
const OTHER: &[u8] = b"password-other";

pub async fn select(
    module: &TestModule,
    owner: &SigningOwner,
) -> error_stack::Result<Selection, KernelError> {
    let mut conn = module.database_connection().connection().await.unwrap();
    select_signing_key(module, &mut conn, owner, SCHEME).await
}

pub async fn why(module: &TestModule, owner: &SigningOwner) -> Option<SigningUnavailable> {
    match select(module, owner).await {
        Ok(_) => None,
        Err(report) => Some(unavailable(&report).expect("a signing refusal, not an error")),
    }
}

/// A database where the instance and one Profile have a key under version 1 (password A).
async fn world_with_keys(env: &Env) -> (TestModule, ProfileId) {
    let p = env.started(Some(A), None).await;
    let (profile, _) = env.seed_profile(&p).await;
    p.ensure_instance_identity().await.unwrap();
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);
    (p, profile)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_process_that_sees_no_version_of_an_active_key_is_degraded_and_changes_nothing() {
    let env = Env::new().await;
    let (p, profile) = world_with_keys(&env).await;
    let (second_profile, _) = env.seed_profile(&p).await;
    let before = env.count("SELECT count(*) FROM profile_signing_keys").await;

    let q = env.started(Some(OTHER), None).await;

    // O1: the result says degraded and one notification exists for this start.
    assert_eq!(env.open_notifications("key_degraded").await.len(), 1);
    assert_eq!(
        env.open_notifications("key_degraded").await[0].0,
        q.key_runtime.boot_id()
    );
    // Repeating O1 does not open another.
    q.observe().await;
    q.observe().await;
    assert_eq!(env.open_notifications("key_degraded").await.len(), 1);

    // Signing, instance unlock and the self-repair all stop.
    assert_eq!(
        why(&q, &SigningOwner::Profile(profile.clone())).await,
        Some(SigningUnavailable::Degraded)
    );
    assert_eq!(
        why(&q, &SigningOwner::Instance).await,
        Some(SigningUnavailable::Degraded)
    );
    let unlock = q.unlock_instance_signing_key().await.unwrap_err();
    assert_eq!(unavailable(&unlock), Some(SigningUnavailable::Degraded));
    let repair = q.ensure_profile_signing_keys().await.unwrap();
    assert!(repair.skipped_degraded);
    assert_eq!(repair.created, 0);

    // Nothing was regenerated or marked; the Profile that has no key still has none.
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys").await,
        before
    );
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys WHERE undecryptable_at IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        env.count(&format!(
            "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {}",
            second_profile.as_ref()
        ))
        .await,
        0
    );
    assert_eq!(
        env.count("SELECT count(*) FROM instance_signing_keys")
            .await,
        1
    );

    // Once the password is back the state resolves: not degraded, the notification closes.
    q.ring.set_current(Some(A.to_vec()));
    q.observe().await;
    assert!(env.open_notifications("key_degraded").await.is_empty());
    assert!(why(&q, &SigningOwner::Profile(profile)).await.is_none());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn no_key_at_all_is_not_a_degraded_state() {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let (profile, _) = env.seed_profile(&p).await;

    let q = env.started(Some(OTHER), None).await;

    assert!(env.open_notifications("key_degraded").await.is_empty());
    assert_eq!(
        why(&q, &SigningOwner::Profile(profile)).await,
        Some(SigningUnavailable::NoActiveKey)
    );
}

/// Version 1 (A) and version 2 (B); the instance and the first Profile are under 1, the second
/// Profile under 2. Returns the process that sees both and the two Profiles.
async fn two_versions(env: &Env) -> (TestModule, ProfileId, ProfileId) {
    let p = env.started(Some(A), Some(B)).await;
    let (first, _) = env.seed_profile(&p).await;
    p.ensure_instance_identity().await.unwrap();
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);

    let version = env.register_version(&p, B).await;
    assert_eq!(version, 2);
    env.set_write_version(2).await;
    p.observe().await;
    assert_eq!(p.visible(), vec![1, 2]);
    let (second, _) = env.seed_profile(&p).await;
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys WHERE pw_version = 2")
            .await,
        1
    );
    (p, first, second)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_process_that_misses_only_some_versions_signs_with_the_rest_and_notifies_once() {
    let env = Env::new().await;
    let (_p, first, second) = two_versions(&env).await;

    // Q sees only version 2.
    let q = env.started(Some(B), None).await;
    assert_eq!(q.visible(), vec![2]);

    assert!(why(&q, &SigningOwner::Profile(second.clone()))
        .await
        .is_none());
    assert_eq!(
        why(&q, &SigningOwner::Profile(first.clone())).await,
        Some(SigningUnavailable::VersionUnavailable)
    );
    // Not degraded: a usable key exists. No notification of that kind, one of the other.
    assert!(env.open_notifications("key_degraded").await.is_empty());
    let target = format!("{}:1", q.key_runtime.boot_id());
    assert_eq!(
        env.open_notifications("key_version_unavailable").await,
        vec![(target.clone(), "version_not_visible".to_string())]
    );
    // Repeating O1 neither adds a notification nor changes any key or mark.
    q.observe().await;
    q.observe().await;
    assert_eq!(
        env.open_notifications("key_version_unavailable")
            .await
            .len(),
        1
    );
    assert_eq!(
        env.count("SELECT count(*) FROM profile_signing_keys WHERE undecryptable_at IS NOT NULL")
            .await,
        0
    );

    // The version comes back: the notification closes.
    q.ring.set_next(Some(A.to_vec()));
    q.observe().await;
    assert!(env
        .open_notifications("key_version_unavailable")
        .await
        .is_empty());
    assert!(why(&q, &SigningOwner::Profile(first)).await.is_none());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_key_in_the_warm_cache_of_a_process_that_lost_its_version_signs_until_no_usable_key_is_left(
) {
    let env = Env::new().await;
    let (p, first, second) = two_versions(&env).await;
    // Both keys are warm in P's cache.
    let warm = select(&p, &SigningOwner::Profile(first.clone()))
        .await
        .unwrap();
    select(&p, &SigningOwner::Profile(second.clone()))
        .await
        .unwrap();

    // P loses version 1; the key of version 2 is still usable, so P is not degraded, and the
    // cached key of version 1 keeps signing.
    p.ring.set_current(None);
    p.observe().await;
    assert_eq!(p.visible(), vec![2]);
    let still = select(&p, &SigningOwner::Profile(first.clone()))
        .await
        .unwrap();
    assert_eq!(still.key_id_uri, warm.key_id_uri);

    // P loses the last usable version: degraded, even for keys that are in the cache.
    p.ring.set_next(None);
    p.observe().await;
    assert!(p.visible().is_empty());
    assert_eq!(
        why(&p, &SigningOwner::Profile(first)).await,
        Some(SigningUnavailable::Degraded)
    );
    assert_eq!(
        why(&p, &SigningOwner::Profile(second)).await,
        Some(SigningUnavailable::Degraded)
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_version_that_only_next_holds_is_enough_to_start_and_sign() {
    let env = Env::new().await;
    let (_p, profile) = world_with_keys(&env).await;

    // No current file; next holds the password of the only version.
    let q = env.started(None, Some(A)).await;

    assert!(env.open_notifications("key_degraded").await.is_empty());
    assert!(why(&q, &SigningOwner::Profile(profile)).await.is_none());
}
