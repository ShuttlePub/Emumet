//! G1 to G9, OC1 to OC3, CL1 (E1-R B5, B6, B3; E1-V P2R): the decision transaction of a delivery job.

use super::support::{Env, TestModule};
use crate::key_ops::decision::{decide_send, Decision, SigningInput};
use crate::key_ops::signing::SigningUnavailable;
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    DependOnKeyOpsRepository, DependOnProfileDeliveryJobRepository, KeyOpsRepository, LockMode,
    NewUpdateJob, ProfileDeliveryJobRepository,
};
use kernel::prelude::entity::{
    ClaimedProfileDeliveryJob, DeliveryClaimPolicy, Initiator, KeyOwner, KeyRecord, KeyRef,
    KeyState, NewOperation, NewUnit, OperationKind, OperationMode, ProfileId,
};
use time::Duration;

const A: &[u8] = b"password-a";
const LEASE: Duration = Duration::seconds(120);

struct Fx {
    env: Env,
    p: TestModule,
    profile: ProfileId,
    key: KeyRecord,
}

async fn fixture() -> Fx {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let (profile, _) = env.seed_profile(&p).await;
    env.seed_profile(&p).await;
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 2);
    let mut conn = p.database_connection().connection().await.unwrap();
    let keys = p
        .key_ops_repository()
        .owner_keys(
            &mut conn,
            &KeyOwner::Profile(profile.clone()),
            LockMode::None,
        )
        .await
        .unwrap();
    let key = keys
        .into_iter()
        .find(|k| k.state() == KeyState::Active)
        .unwrap();
    Fx {
        env,
        p,
        profile,
        key,
    }
}

impl Fx {
    fn signed(&self) -> SigningInput {
        SigningInput::Signed {
            key: self.key.key.clone(),
            revision: self.key.revision,
        }
    }

    async fn plain_job(&self) -> i64 {
        let id = kernel::generate_id();
        sqlx::query(
            "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, target_inbox, payload, \
               state, attempt_count, next_attempt_at, created_at, updated_at) \
             VALUES ($1, $2, 'Follow', $3, 'https://peer.example/inbox', '{}', 'pending', 0, now(), now(), now())",
        )
        .bind(id)
        .bind(*self.profile.as_ref())
        .bind(format!("https://emumet.example/a/{id}"))
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
        id
    }

    async fn claim(&self) -> Vec<ClaimedProfileDeliveryJob> {
        let mut conn = self.p.database_connection().connection().await.unwrap();
        let now = self.p.key_ops_repository().now(&mut conn).await.unwrap();
        self.p
            .profile_delivery_job_repository()
            .claim_due(
                &mut conn,
                "w1",
                now,
                &DeliveryClaimPolicy {
                    lease_duration: LEASE,
                    limit: 10,
                    max_attempts: 12,
                },
            )
            .await
            .unwrap()
    }

    async fn decide(&self, claim: &ClaimedProfileDeliveryJob, input: &SigningInput) -> Decision {
        decide_send(&self.p, claim, input, LEASE, true)
            .await
            .unwrap()
    }

    /// A rotation operation with one unit of this Profile and an Update job fixed to `key`.
    async fn update_job(
        &self,
        mode: OperationMode,
        lock: bool,
        deadline_offset: Duration,
    ) -> (i64, i64, i64) {
        let mut conn = self.p.database_connection().connection().await.unwrap();
        let ops = self.p.key_ops_repository();
        let now = ops.now(&mut conn).await.unwrap();
        let owner = KeyOwner::Profile(self.profile.clone());
        let op = ops
            .insert_operation(
                &mut conn,
                &NewOperation {
                    kind: OperationKind::RotateProfile,
                    mode,
                    initiator: Initiator::Test,
                    reason: "test".into(),
                    stage: "preparing".into(),
                    phase: None,
                    write_version: None,
                },
                now,
            )
            .await
            .unwrap();
        let batch = ops.insert_batch(&mut conn, op.id, 1).await.unwrap();
        ops.update_batch(
            &mut conn,
            batch.id,
            &kernel::interfaces::repository::BatchUpdate {
                deadline: Some(now + deadline_offset),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let unit = ops
            .insert_unit(
                &mut conn,
                &NewUnit {
                    operation_id: op.id,
                    batch_id: batch.id,
                    owner: owner.clone(),
                    old_key: self.key.key.clone(),
                    old_key_revision: self.key.revision,
                    planned_opaque: "0123456789abcdef0123".into(),
                },
            )
            .await
            .unwrap();
        let gen = if lock {
            ops.lock_owner(&mut conn, &owner, op.id, now, now + deadline_offset)
                .await
                .unwrap()
        } else {
            ops.owner_state(&mut conn, &owner, LockMode::None)
                .await
                .unwrap()
                .unwrap()
                .gen
        };
        let job_id = kernel::generate_id();
        assert!(ops
            .create_update_job(
                &mut conn,
                &NewUpdateJob {
                    id: job_id,
                    sender: self.profile.clone(),
                    activity_id: format!("https://emumet.example/u/{job_id}"),
                    target_inbox: "https://peer.example/inbox".into(),
                    payload: "{}".into(),
                    operation_id: op.id,
                    unit_id: unit.id,
                    signing_key_id: self.key.key.text(),
                    signing_key_revision: self.key.revision,
                    owner_gen: gen,
                    not_before: now,
                },
            )
            .await
            .unwrap());
        (op.id, unit.id, job_id)
    }

    async fn job_state(&self, job: i64) -> (String, i32, Option<String>) {
        sqlx::query_as(
            "SELECT state, attempt_count, cancel_reason FROM profile_delivery_jobs WHERE id = $1",
        )
        .bind(job)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_current_key_and_a_held_lease_are_permitted_and_the_signing_key_is_recorded_g9() {
    let fx = fixture().await;
    let job = fx.plain_job().await;
    let claim = fx.claim().await.remove(0);
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::Permit);
    let (key, revision, permitted): (Option<String>, Option<i64>, Option<time::OffsetDateTime>) = sqlx::query_as(
        "SELECT signing_key_id, signing_key_revision, send_permitted_at FROM profile_delivery_jobs WHERE id = $1",
    )
    .bind(job)
    .fetch_one(&fx.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(key, Some(fx.key.key.text()));
    assert_eq!(revision, Some(fx.key.revision));
    assert!(permitted.is_some());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_lost_lease_writes_nothing_and_sends_nothing_g1() {
    let fx = fixture().await;
    let job = fx.plain_job().await;
    let claim = fx.claim().await.remove(0);
    sqlx::query("UPDATE profile_delivery_jobs SET lease_token = 'someone-else' WHERE id = $1")
        .bind(job)
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::LeaseLost);
    let (state, attempts, _) = fx.job_state(job).await;
    assert_eq!((state.as_str(), attempts), ("in_flight", 1));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_normal_job_signed_with_a_key_that_is_not_active_any_more_is_signed_again_g8() {
    let fx = fixture().await;
    fx.plain_job().await;
    let claim = fx.claim().await.remove(0);
    let stale = SigningInput::Signed {
        key: fx.key.key.clone(),
        revision: fx.key.revision + 1,
    };
    assert_eq!(fx.decide(&claim, &stale).await, Decision::Resign);
    let given_back = decide_send(&fx.p, &claim, &stale, LEASE, false)
        .await
        .unwrap();
    assert_eq!(
        given_back,
        Decision::Unclaimed,
        "after two signatures the job is given back"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn degraded_restricted_locked_and_unavailable_keys_give_the_job_back_without_counting_g3_to_g6(
) {
    let fx = fixture().await;
    let job = fx.plain_job().await;

    // G6: a locked, a degraded and a version-unavailable signing result.
    for reason in [
        SigningUnavailable::Locked,
        SigningUnavailable::Degraded,
        SigningUnavailable::VersionUnavailable,
    ] {
        let claim = fx.claim().await.remove(0);
        let input = SigningInput::Unavailable {
            reason,
            retry_after: None,
        };
        assert_eq!(
            fx.decide(&claim, &input).await,
            Decision::Unclaimed,
            "{reason:?}"
        );
        let (state, attempts, _) = fx.job_state(job).await;
        assert_eq!(
            (state.as_str(), attempts),
            ("pending", 0),
            "no attempt is counted ({reason:?})"
        );
        sqlx::query("UPDATE profile_delivery_jobs SET next_attempt_at = now() WHERE id = $1")
            .bind(job)
            .execute(&fx.env.iso.pool)
            .await
            .unwrap();
    }

    // G4: the owner Account is suspended after the claim.
    let claim = fx.claim().await.remove(0);
    sqlx::query("UPDATE accounts SET suspended_at = now(), suspend_reason = 'test', suspend_expires_at = now() + interval '1 day' WHERE id = (SELECT account_id FROM profiles WHERE id = $1)")
        .bind(*fx.profile.as_ref())
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::Unclaimed);
    sqlx::query(
        "UPDATE accounts SET suspended_at = NULL, suspend_expires_at = NULL, suspend_reason = NULL",
    )
    .execute(&fx.env.iso.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE profile_delivery_jobs SET next_attempt_at = now() WHERE id = $1")
        .bind(job)
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();

    // G5: locked by a rotation after the claim; the job is not that rotation's Update.
    let claim = fx.claim().await.remove(0);
    fx.update_job(OperationMode::Normal, true, Duration::minutes(30))
        .await;
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::Unclaimed);
    let (state, attempts, _) = fx.job_state(job).await;
    assert_eq!((state.as_str(), attempts), ("pending", 0));

    // CL1: while the owner is locked, the plain job is not claimed at all.
    assert!(fx
        .claim()
        .await
        .iter()
        .all(|c| c.key_update.is_some() || c.id.as_ref() != &job));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_signing_result_that_counts_is_left_to_the_attempt_record_g7() {
    let fx = fixture().await;
    let job = fx.plain_job().await;
    let claim = fx.claim().await.remove(0);
    for input in [
        SigningInput::Unavailable {
            reason: SigningUnavailable::NoActiveKey,
            retry_after: None,
        },
        SigningInput::Unavailable {
            reason: SigningUnavailable::Undecryptable,
            retry_after: None,
        },
        SigningInput::Internal,
    ] {
        assert_eq!(fx.decide(&claim, &input).await, Decision::SigningFailed);
    }
    let (state, attempts, _) = fx.job_state(job).await;
    assert_eq!(
        (state.as_str(), attempts),
        ("in_flight", 1),
        "this transaction wrote nothing"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_update_of_the_locking_rotation_is_sent_while_the_owner_is_locked_and_ends_at_its_deadline_g2(
) {
    let fx = fixture().await;
    let (_, unit, job) = fx
        .update_job(OperationMode::Normal, true, Duration::minutes(30))
        .await;
    let claim = fx.claim().await.remove(0);
    assert!(claim.key_update.is_some());
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::Permit);

    // After D the same job ends (cutoff). The decision writes the end, once, and keeps no lease.
    sqlx::query("UPDATE key_rotation_batches SET deadline = now() - interval '1 second'")
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    assert_eq!(
        fx.decide(&claim, &fx.signed()).await,
        Decision::Cancelled("key_rotation_cutoff")
    );
    let (state, _, reason) = fx.job_state(job).await;
    assert_eq!(
        (state.as_str(), reason.as_deref()),
        ("cancelled", Some("key_rotation_cutoff"))
    );
    let outcomes: Vec<(String, String)> =
        sqlx::query_as("SELECT outcome, reason FROM key_delivery_outcomes WHERE unit_id = $1")
            .bind(unit)
            .fetch_all(&fx.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        outcomes,
        vec![("cancelled".to_string(), "key_rotation_cutoff".to_string())]
    );
    assert_eq!(
        fx.decide(&claim, &fx.signed()).await,
        Decision::LeaseLost,
        "the job has ended"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_marked_old_key_a_moved_generation_and_a_newer_key_end_a_fixed_update_g2() {
    // Normal: the old key was marked after the lock (key_marked), the generation moved (operation_ended).
    let fx = fixture().await;
    let (_, _, marked_job) = fx
        .update_job(OperationMode::Normal, true, Duration::minutes(30))
        .await;
    let claim = fx.claim().await.remove(0);
    sqlx::query("UPDATE profile_signing_keys SET undecryptable_at = now(), undecryptable_reason = 'aead', revision = revision + 1 WHERE id = $1")
        .bind(fx.key.key.text().parse::<i64>().unwrap())
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    assert_eq!(
        fx.decide(&claim, &fx.signed()).await,
        Decision::Cancelled("key_marked")
    );
    assert_eq!(fx.job_state(marked_job).await.0, "cancelled");

    let fx = fixture().await;
    let (_, _, ended_job) = fx
        .update_job(OperationMode::Normal, true, Duration::minutes(30))
        .await;
    let claim = fx.claim().await.remove(0);
    sqlx::query("UPDATE key_owner_state SET gen = gen + 1, lock_op_id = NULL, locked_at = NULL, lock_deadline = NULL WHERE owner_kind = 'profile' AND owner_id = $1")
        .bind(*fx.profile.as_ref())
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    assert_eq!(
        fx.decide(&claim, &fx.signed()).await,
        Decision::Cancelled("operation_ended")
    );
    assert_eq!(
        fx.job_state(ended_job).await.2.as_deref(),
        Some("operation_ended")
    );

    // Immediate: a later change of the owner's keys supersedes it.
    let fx = fixture().await;
    let (_, _, immediate_job) = fx
        .update_job(OperationMode::Immediate, false, Duration::minutes(30))
        .await;
    let claim = fx.claim().await.remove(0);
    assert_eq!(fx.decide(&claim, &fx.signed()).await, Decision::Permit);
    sqlx::query(
        "UPDATE key_owner_state SET gen = gen + 1 WHERE owner_kind = 'profile' AND owner_id = $1",
    )
    .bind(*fx.profile.as_ref())
    .execute(&fx.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        fx.decide(&claim, &fx.signed()).await,
        Decision::Cancelled("superseded")
    );
    assert_eq!(
        fx.job_state(immediate_job).await.2.as_deref(),
        Some("superseded")
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_job_whose_sender_row_is_deleted_is_decided_as_deleted_once() {
    let fx = fixture().await;
    let (_, unit, job) = fx
        .update_job(OperationMode::Immediate, false, Duration::minutes(30))
        .await;
    sqlx::query("DELETE FROM profile_delivery_jobs WHERE id = $1")
        .bind(job)
        .execute(&fx.env.iso.pool)
        .await
        .unwrap();
    let outcomes: Vec<(String,)> =
        sqlx::query_as("SELECT outcome FROM key_delivery_outcomes WHERE unit_id = $1")
            .bind(unit)
            .fetch_all(&fx.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(outcomes, vec![("deleted".to_string(),)]);
    let _ = KeyRef::Profile(kernel::prelude::entity::SigningKeyId::new(0));
}
