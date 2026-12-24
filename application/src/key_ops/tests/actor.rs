//! AD1 and AD2 (E1-R, T19): the Profile actor document follows the states of the keys and the owner
//! lock, whatever process asks.

use super::support::{Env, TestModule};
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use crate::service::activitypub::build_profile_actor;
use kernel::activitypub::Actor;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::read_model::{DependOnProfileQuery, ProfileQuery};
use kernel::interfaces::repository::{DependOnKeyOpsRepository, KeyOpsRepository};
use kernel::prelude::entity::{
    Initiator, KeyOwner, KeyRef, KeyTransition, NewOperation, OperationKind, OperationMode,
    ProfileId, SigningKeyId,
};
use kernel::KernelError;
use time::{Duration, OffsetDateTime};

const A: &[u8] = b"password-a";

async fn document(p: &TestModule, profile: &ProfileId) -> error_stack::Result<Actor, KernelError> {
    let mut conn = p.database_connection().connection().await.unwrap();
    let projection = p
        .profile_query()
        .find_by_id(&mut conn, profile)
        .await
        .unwrap()
        .unwrap();
    build_profile_actor(p, &mut conn, &projection).await
}

async fn key_id_uris(env: &Env, profile: &ProfileId) -> Vec<(i64, String)> {
    sqlx::query_as(
        "SELECT id, key_id_uri FROM profile_signing_keys WHERE profile_id = $1 ORDER BY id",
    )
    .bind(*profile.as_ref())
    .fetch_all(&env.iso.pool)
    .await
    .unwrap()
}

/// A second key row for the Profile in the given state column, copying the first key's material.
async fn add_key(env: &Env, profile: &ProfileId, column: &str) -> (i64, String) {
    sqlx::query(&format!(
        "INSERT INTO profile_signing_keys \
         (id, profile_id, algorithm, encrypted_private_key, public_key_pem, key_id_uri, created_at, \
          revision, scheme, {column}, pw_version) \
         SELECT (SELECT max(id) + 1 FROM profile_signing_keys), profile_id, algorithm, \
                encrypted_private_key, public_key_pem, key_id_uri || '-next', now(), 1, scheme, \
                now(), pw_version \
         FROM profile_signing_keys WHERE profile_id = $1 ORDER BY id LIMIT 1"
    ))
    .bind(*profile.as_ref())
    .execute(&env.iso.pool)
    .await
    .unwrap();
    key_id_uris(env, profile).await.pop().unwrap()
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_document_follows_the_key_states_and_the_lock() {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let (profile, _) = env.seed_profile(&p).await;
    sqlx::query("UPDATE profiles SET username = 'alice' WHERE id = $1")
        .bind(*profile.as_ref())
        .execute(&env.iso.pool)
        .await
        .unwrap();

    // No key: not an actor yet.
    let error = document(&p, &profile).await.unwrap_err();
    assert_eq!(error.current_context(), &KernelError::NotFound);

    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);
    let (old_id, old_uri) = key_id_uris(&env, &profile).await.remove(0);
    let actor = document(&p, &profile).await.unwrap();
    assert_eq!(actor.public_key.id, old_uri);
    assert!(actor.assertion_method.is_empty());
    let json = serde_json::to_value(&actor).unwrap();
    assert!(json.get("assertionMethod").is_none());

    // A published key is not shown while the Profile is not locked.
    let (new_id, new_uri) = add_key(&env, &profile, "published_at").await;
    let actor = document(&p, &profile).await.unwrap();
    assert_eq!(actor.public_key.id, old_uri);
    assert!(actor.assertion_method.is_empty());

    // Locked by a rotation: the new key is the publicKey and the previous one is an assertionMethod.
    let repository = p.key_ops_repository();
    let mut conn = p.database_connection().connection().await.unwrap();
    let now = OffsetDateTime::now_utc();
    let operation = repository
        .insert_operation(
            &mut conn,
            &NewOperation {
                kind: OperationKind::RotateProfile,
                mode: OperationMode::Normal,
                initiator: Initiator::Test,
                reason: "ad1".to_string(),
                stage: "preparing".to_string(),
                phase: None,
                write_version: None,
            },
            now,
        )
        .await
        .unwrap();
    let owner = KeyOwner::Profile(profile.clone());
    repository
        .lock_owner(
            &mut conn,
            &owner,
            operation.id,
            now,
            now + Duration::minutes(30),
        )
        .await
        .unwrap();
    drop(conn);
    let actor = document(&p, &profile).await.unwrap();
    assert_eq!(actor.public_key.id, new_uri);
    assert_eq!(actor.assertion_method.len(), 1);
    let method = &actor.assertion_method[0];
    assert_eq!(method.id, old_uri);
    assert_eq!(method.type_, "Multikey");
    assert_eq!(method.controller, actor.id);
    assert!(method.public_key_multibase.starts_with('z'));
    let json = serde_json::to_value(&actor).unwrap();
    assert!(json["@context"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry == "https://w3id.org/security/multikey/v1"));

    // Switched: the new key is the publicKey, the old one is retired and still listed.
    let old = KeyRef::Profile(SigningKeyId::new(old_id));
    let new = KeyRef::Profile(SigningKeyId::new(new_id));
    let mut conn = p.database_connection().connection().await.unwrap();
    assert!(repository
        .transition_key(
            &mut conn,
            &old,
            1,
            KeyTransition::Retire {
                at: now,
                revoke_after: Some(now + Duration::hours(24)),
            },
        )
        .await
        .unwrap());
    repository.erase_key(&mut conn, &old, now).await.unwrap();
    assert!(repository
        .transition_key(&mut conn, &new, 1, KeyTransition::Activate(now))
        .await
        .unwrap());
    repository.unlock_owner(&mut conn, &owner).await.unwrap();
    drop(conn);
    let actor = document(&p, &profile).await.unwrap();
    assert_eq!(actor.public_key.id, new_uri);
    assert_eq!(actor.assertion_method.len(), 1);
    assert_eq!(actor.assertion_method[0].id, old_uri);

    // Revoked keys are not published at all.
    let mut conn = p.database_connection().connection().await.unwrap();
    let retired = repository.find_key(&mut conn, &old).await.unwrap().unwrap();
    assert!(repository
        .transition_key(
            &mut conn,
            &old,
            retired.revision,
            KeyTransition::Revoke(now)
        )
        .await
        .unwrap());
    drop(conn);
    let actor = document(&p, &profile).await.unwrap();
    assert!(actor.assertion_method.is_empty());
}
