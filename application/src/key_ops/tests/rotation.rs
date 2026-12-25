//! Single and emergency rotation of a Profile key and of the instance key (E1-R ST1 to ST3, EN1,
//! SW1 to SW3, UP1, FS1, MK1, CM1, NO1, NO2, TX5; E1-V Ra, P2R, X1, X3, X10, X11).
//!
//! The clock of the isolated database is moved by replacing `emumet_key_clock()`; nothing waits in
//! real time.

use super::degraded::{select, why};
use super::support::{Env, TestModule};
use crate::instance_identity::{EnsureInstanceIdentityUseCase, UnlockInstanceSigningKeyUseCase};
use crate::key_ops::rotation::runner::{prepare_step, switch_step, Lease, Step};
use crate::key_ops::rotation::switch::SwitchKind;
use crate::key_ops::rotation::{
    drive_operation, new_planned_opaque, preview_rotation, rotation_result, rotation_status,
    start_rotation, sweep_revocations, DriveOutcome, RotationConfig, RotationRequest,
    RotationTarget, StartOutcome, StartRequest,
};
use crate::key_ops::signing::{SigningOwner, SigningUnavailable};
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::read_model::{DependOnProfileQuery, ProfileQuery};
use kernel::interfaces::repository::{DependOnKeyOpsRepository, KeyOpsRepository};
use kernel::prelude::entity::{Initiator, OperationMode, ProfileId};

const A: &[u8] = b"password-a";

async fn shift_clock(env: &Env, seconds: i64) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION emumet_key_clock() RETURNS TIMESTAMPTZ LANGUAGE sql VOLATILE \
         AS $$ SELECT clock_timestamp() + interval '{seconds} seconds' $$"
    ))
    .execute(&env.iso.pool)
    .await
    .unwrap();
}

struct World {
    env: Env,
    p: TestModule,
    profile: ProfileId,
    nanoid: String,
    config: RotationConfig,
}

async fn world() -> World {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let (profile, nanoid) = env.seed_profile(&p).await;
    // A second Profile keeps the process out of the "no usable key at all" corner.
    env.seed_profile(&p).await;
    sqlx::query("UPDATE profiles SET username = 'alice' WHERE id = $1")
        .bind(*profile.as_ref())
        .execute(&env.iso.pool)
        .await
        .unwrap();
    p.ensure_instance_identity().await.unwrap();
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 2);
    World {
        env,
        p,
        profile,
        nanoid,
        config: RotationConfig::default(),
    }
}

impl World {
    fn request(&self, target: RotationTarget, mode: OperationMode) -> RotationRequest {
        RotationRequest {
            target,
            mode,
            initiator: Initiator::Test,
            reason: "test".to_string(),
        }
    }

    fn profile_target(&self) -> RotationTarget {
        RotationTarget::Profile(self.profile.clone())
    }

    /// preview then start, as a confirmation screen would.
    async fn start_with(
        &self,
        module: &TestModule,
        target: RotationTarget,
        mode: OperationMode,
    ) -> StartOutcome {
        let rotation = self.request(target, mode);
        let preview = preview_rotation(module, &rotation, &self.config)
            .await
            .unwrap();
        start_rotation(
            module,
            &StartRequest {
                rotation,
                planned_opaque: preview.planned_opaque,
                expected_digest: preview.digest,
            },
        )
        .await
        .unwrap()
    }

    async fn start(&self, target: RotationTarget, mode: OperationMode) -> i64 {
        match self.start_with(&self.p, target, mode).await {
            StartOutcome::Started { operation_id } => operation_id,
            other => panic!("the rotation did not start: {other:?}"),
        }
    }

    async fn drive(&self, op: i64) -> DriveOutcome {
        drive_operation(&self.p, op, "w1", &self.config)
            .await
            .unwrap()
    }

    async fn profile_keys(&self) -> Vec<(String, Option<String>, bool, bool, bool)> {
        // (key id uri tail, state-ish columns): published, active, retired, erased
        sqlx::query_as(
            "SELECT key_id_uri, scheme, published_at IS NOT NULL, activated_at IS NOT NULL, \
                    encrypted_private_key IS NULL \
             FROM profile_signing_keys WHERE profile_id = $1 ORDER BY id",
        )
        .bind(*self.profile.as_ref())
        .fetch_all(&self.env.iso.pool)
        .await
        .unwrap()
        .into_iter()
        .map(
            |(uri, scheme, published, active, erased): (String, String, bool, bool, bool)| {
                (uri, Some(scheme), published, active, erased)
            },
        )
        .collect()
    }

    async fn active_uri(&self) -> String {
        sqlx::query_scalar(
            "SELECT key_id_uri FROM profile_signing_keys \
             WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL \
               AND revoked_at IS NULL",
        )
        .bind(*self.profile.as_ref())
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    /// An accepted follow of a remote actor of this Profile with the inbox of its Follow job.
    async fn follow_remote(&self, remote: &str) {
        let follow_id = kernel::generate_id();
        sqlx::query(
            "INSERT INTO profile_follows (id, nanoid, follower_profile_id, followee_actor_url, \
               activity_id, state, accepted_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, 'accepted', now(), now(), now())",
        )
        .bind(follow_id)
        .bind(format!("f{follow_id}"))
        .bind(*self.profile.as_ref())
        .bind(format!("https://{remote}/users/bob"))
        .bind(format!("https://emumet.example/follow/{follow_id}"))
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
        let job_id = kernel::generate_id();
        sqlx::query(
            "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, \
               target_inbox, payload, follow_id, state, attempt_count, next_attempt_at, created_at, \
               updated_at, delivered_at) \
             VALUES ($1, $2, 'Follow', $3, $4, '{}', $5, 'delivered', 1, now(), now(), now(), now())",
        )
        .bind(job_id)
        .bind(*self.profile.as_ref())
        .bind(format!("https://emumet.example/a/{job_id}"))
        .bind(format!("https://{remote}/inbox"))
        .bind(follow_id)
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    async fn updates(&self) -> Vec<(String, String, Option<i64>, String)> {
        sqlx::query_as(
            "SELECT target_inbox, state, signing_key_revision, activity_id \
             FROM profile_delivery_jobs WHERE activity_type = 'Update' ORDER BY target_inbox",
        )
        .fetch_all(&self.env.iso.pool)
        .await
        .unwrap()
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_normal_rotation_locks_publishes_the_new_key_waits_and_switches() {
    let w = world().await;
    w.follow_remote("peer.example").await;
    let old_uri = w.active_uri().await;
    let owner = SigningOwner::Profile(w.profile.clone());
    let preview = preview_rotation(
        &w.p,
        &w.request(w.profile_target(), OperationMode::Normal),
        &w.config,
    )
    .await
    .unwrap();
    assert_eq!(preview.old_key_id_uri, old_uri);
    assert_eq!(preview.destinations, 1);
    assert!(preview.planned_key_id_uri.contains(&w.nanoid));

    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    // The target is reserved from the start (R3).
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operation_targets WHERE released_at IS NULL")
            .await,
        1
    );

    // Prepare, lock, then wait for the Update to be decided: the lock is in place.
    let outcome = w.drive(op).await;
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_owner_state WHERE lock_op_id IS NOT NULL")
            .await,
        1
    );
    // The Update goes to the inbox of the follow, signed with the old key (fixed).
    let updates = w.updates().await;
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].0, "https://peer.example/inbox");
    // While locked, nothing signs for the Profile (P2R: Locked) and the old key is still active.
    assert_eq!(why(&w.p, &owner).await, Some(SigningUnavailable::Locked));
    assert_eq!(w.active_uri().await, old_uri);
    // AD1: the document shows the new key as the public key while the lock lasts.
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.state, "running");
    let new_uri = result.units[0].new_key.clone().unwrap();
    assert_ne!(new_uri, old_uri);
    let actor = {
        let mut conn = w.p.database_connection().connection().await.unwrap();
        let projection =
            w.p.profile_query()
                .find_by_id(&mut conn, &w.profile)
                .await
                .unwrap()
                .unwrap();
        crate::service::activitypub::build_profile_actor(&w.p, &mut conn, &projection)
            .await
            .unwrap()
    };
    assert_eq!(actor.public_key.id, new_uri);
    assert_eq!(actor.assertion_method.len(), 1);

    // The Update is decided (delivered): after the margin the keys switch.
    sqlx::query(
        "UPDATE profile_delivery_jobs SET state = 'delivered', delivered_at = now() \
         WHERE activity_type = 'Update'",
    )
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let outcome = w.drive(op).await;
    let DriveOutcome::Waiting(Some(due)) = outcome else {
        panic!("the switch is gated by the margin: {outcome:?}")
    };
    assert!(due > time::OffsetDateTime::now_utc());
    shift_clock(&w.env, 3 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);

    assert_eq!(w.active_uri().await, new_uri);
    let keys = w.profile_keys().await;
    let old = keys.iter().find(|key| key.0 == old_uri).unwrap();
    assert!(
        old.4,
        "the old key's ciphertext is erased with its retirement"
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_owner_state WHERE lock_op_id IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operation_targets WHERE released_at IS NULL")
            .await,
        0
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.state, "completed");
    assert_eq!(result.completion, Some("done"));
    assert_eq!(result.units[0].outcome, Some("switched"));
    assert_eq!(result.units[0].counts["delivered"], 1);
    // The new key signs now.
    assert_eq!(select(&w.p, &owner).await.unwrap().key_id_uri, new_uri);
    // NO1: one finished notification; NO2: start and end are in the audit.
    assert_eq!(
        w.env.open_notifications("key_rotation_finished").await,
        vec![(op.to_string(), "done".to_string())]
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE operation_id IS NOT NULL")
            .await,
        2
    );
    assert!(rotation_status(&w.p).await.unwrap().is_empty());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_update_that_is_still_open_at_the_deadline_is_cut_off() {
    let w = world().await;
    w.follow_remote("peer.example").await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    // 31 minutes: the deadline passed with the Update undecided (CT1).
    shift_clock(&w.env, 31 * 60).await;
    let outcome = w.drive(op).await;
    assert!(
        matches!(outcome, DriveOutcome::Waiting(Some(_))),
        "{outcome:?}"
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.units[0].counts["cutoff"], 1);
    assert_eq!(
        w.env
            .count(
                "SELECT count(*) FROM profile_delivery_jobs \
                 WHERE activity_type = 'Update' AND state = 'cancelled' \
                   AND cancel_reason = 'key_rotation_cutoff'"
            )
            .await,
        1
    );
    shift_clock(&w.env, 34 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_immediate_rotation_switches_at_once_and_fixes_the_update_to_the_new_key() {
    let w = world().await;
    w.follow_remote("peer.example").await;
    let old_uri = w.active_uri().await;
    let op = w.start(w.profile_target(), OperationMode::Immediate).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let new_uri = w.active_uri().await;
    assert_ne!(new_uri, old_uri);
    // The old key is revoked (not retired) and erased.
    let (revoked, erased): (bool, bool) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, encrypted_private_key IS NULL \
         FROM profile_signing_keys WHERE key_id_uri = $1",
    )
    .bind(&old_uri)
    .fetch_one(&w.env.iso.pool)
    .await
    .unwrap();
    assert!(revoked && erased);
    let updates = w.updates().await;
    assert_eq!(updates.len(), 1);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.completion, Some("done"));
    assert_eq!(result.units[0].counts["total"], 1);
    assert_eq!(result.units[0].counts["in_progress"], 1);
    // An emergency never locks.
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_owner_state WHERE lock_op_id IS NOT NULL")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_instance_key_is_published_first_and_a_pre_publication_is_the_only_wait() {
    let w = world().await;
    let owner = SigningOwner::Instance;
    let old = select(&w.p, &owner).await.unwrap().key_id_uri;
    let op = w
        .start(RotationTarget::Instance, OperationMode::Normal)
        .await;
    let outcome = w.drive(op).await;
    let DriveOutcome::Waiting(Some(_)) = outcome else {
        panic!("the new key is published for 15 minutes first: {outcome:?}")
    };
    // Still signing with the old key; the new one is in the array already. The post-relay sender
    // unlocks the key for every send, so it follows the database in the same way (T28).
    assert_eq!(select(&w.p, &owner).await.unwrap().key_id_uri, old);
    assert_eq!(
        w.p.unlock_instance_signing_key()
            .await
            .unwrap()
            .key_id_uri(),
        old
    );
    shift_clock(&w.env, 16 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let new = select(&w.p, &owner).await.unwrap().key_id_uri;
    assert_ne!(new, old);
    assert_eq!(
        w.p.unlock_instance_signing_key()
            .await
            .unwrap()
            .key_id_uri(),
        new
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.completion, Some("done"));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_immediate_instance_rotation_has_no_wait() {
    let w = world().await;
    let owner = SigningOwner::Instance;
    let old = select(&w.p, &owner).await.unwrap().key_id_uri;
    let op = w
        .start(RotationTarget::Instance, OperationMode::Immediate)
        .await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_ne!(select(&w.p, &owner).await.unwrap().key_id_uri, old);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_start_whose_confirmation_is_stale_or_busy_is_refused() {
    let w = world().await;
    let rotation = w.request(w.profile_target(), OperationMode::Normal);
    let preview = preview_rotation(&w.p, &rotation, &w.config).await.unwrap();
    let start = StartRequest {
        rotation: rotation.clone(),
        planned_opaque: preview.planned_opaque.clone(),
        expected_digest: preview.digest.clone(),
    };
    // A different mode than the one confirmed (C-09).
    let other_mode = StartRequest {
        rotation: w.request(w.profile_target(), OperationMode::Immediate),
        ..start.clone()
    };
    assert_eq!(
        start_rotation(&w.p, &other_mode).await.unwrap(),
        StartOutcome::StateChanged
    );
    assert!(matches!(
        start_rotation(&w.p, &start).await.unwrap(),
        StartOutcome::Started { .. }
    ));
    // The same confirmation again: the state moved (the target is reserved now).
    assert!(matches!(
        start_rotation(&w.p, &start).await.unwrap(),
        StartOutcome::StateChanged | StartOutcome::Busy(_)
    ));
    // R3: a fresh confirmation for the same target is Busy and names the holder.
    let again = w
        .start_with(&w.p, w.profile_target(), OperationMode::Normal)
        .await;
    let StartOutcome::Busy(info) = again else {
        panic!("{again:?}")
    };
    assert_eq!(info.target, format!("profile:{}", w.profile.as_ref()));
    // R5: another primary operation for another target is Busy as well (one primary at a time).
    let busy = w
        .start_with(&w.p, RotationTarget::Instance, OperationMode::Normal)
        .await;
    assert!(matches!(busy, StartOutcome::Busy(_)), "{busy:?}");
    // R7: an emergency one for another target starts regardless of a primary operation.
    let emergency = w
        .start_with(&w.p, RotationTarget::Instance, OperationMode::Immediate)
        .await;
    assert!(
        matches!(emergency, StartOutcome::Started { .. }),
        "{emergency:?}"
    );
    assert_eq!(new_planned_opaque(&RotationTarget::Instance).len(), 32);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_emergency_rotation_needs_a_process_that_can_write() {
    let w = world().await;
    // A process that cannot see the version of the keys (another password) cannot start one (R6).
    let blind = w.env.started(Some(b"another"), None).await;
    let outcome = w
        .start_with(&blind, w.profile_target(), OperationMode::Immediate)
        .await;
    assert!(
        matches!(
            outcome,
            StartOutcome::VersionUnavailable | StartOutcome::PreconditionFailed(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(w.env.count("SELECT count(*) FROM key_operations").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_key_marked_before_the_lock_is_skipped_and_the_new_key_is_discarded() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    // The old key is marked after the start and before the lock (the point of no return).
    sqlx::query(
        "UPDATE profile_signing_keys SET undecryptable_at = now(), undecryptable_reason = 'aead', \
         revision = revision + 1 WHERE profile_id = $1",
    )
    .bind(*w.profile.as_ref())
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.units[0].outcome, Some("skipped_marked"));
    // No lock was taken and the new key never became active.
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_owner_state WHERE lock_op_id IS NOT NULL")
            .await,
        0
    );
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {} \
                 AND revoked_at IS NOT NULL AND encrypted_private_key IS NULL",
                w.profile.as_ref()
            ))
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_runner_that_lost_its_lease_is_shut_out_and_the_new_runner_continues() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    let epoch: i64 = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    // The first runner's lease runs out; a second process takes the operation over (X11).
    shift_clock(&w.env, 60).await;
    let q = w.env.started(Some(A), None).await;
    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    let taken: i64 = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    assert_eq!(taken, epoch + 1);
    // The old runner's token is dead: its next step cannot write (here: it starts over and finds a
    // lease that is not its own while the new one is valid).
    let outcome = drive_operation(&w.p, op, "w1", &w.config).await.unwrap();
    assert_eq!(outcome, DriveOutcome::Lost);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_process_that_cannot_see_the_version_does_not_run_the_operation() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    let blind = w.env.started(Some(b"another"), None).await;
    let outcome = drive_operation(&blind, op, "w3", &w.config).await.unwrap();
    assert!(
        matches!(
            outcome,
            DriveOutcome::NotEligible | DriveOutcome::Waiting(None)
        ),
        "{outcome:?}"
    );
    // No key was generated by the process that cannot write under the version.
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {}",
                w.profile.as_ref()
            ))
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_retired_key_is_revoked_once_its_publication_time_has_passed() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    shift_clock(&w.env, 3 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(sweep_revocations(&w.p, 10).await.unwrap(), 0);
    shift_clock(&w.env, 26 * 3600).await;
    assert_eq!(sweep_revocations(&w.p, 10).await.unwrap(), 1);
    assert_eq!(sweep_revocations(&w.p, 10).await.unwrap(), 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn ra_a_new_key_prepared_under_an_older_write_version_is_rejected_and_redone() {
    const B: &[u8] = b"password-b";
    let env = Env::new().await;
    let p = env.process_with(
        Some(A),
        Some(B),
        super::support::FixedRawGenerator::slow(std::time::Duration::from_millis(400)),
    );
    p.start().await.unwrap();
    assert_eq!(env.register_version(&p, B).await, 2);
    p.observe().await;
    let (profile, _) = env.seed_profile(&p).await;
    sqlx::query("UPDATE profiles SET username = 'ra' WHERE id = $1")
        .bind(*profile.as_ref())
        .execute(&env.iso.pool)
        .await
        .unwrap();
    assert_eq!(p.ensure_profile_signing_keys().await.unwrap().created, 1);
    let w = World {
        env,
        p,
        profile,
        nanoid: String::new(),
        config: RotationConfig::default(),
    };
    let op = w.start(w.profile_target(), OperationMode::Immediate).await;

    // While the new key is being generated (outside any transaction, under version 1) the write
    // version moves to 2: the store is refused by the gate and the whole save is redone under 2.
    let moving = async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        w.env.set_write_version(2).await;
    };
    let (mut outcome, ()) = tokio::join!(w.drive(op), moving);
    // A change of the write version moves the generation: the process takes part again only after
    // its next observation (O2), then the same operation goes on.
    for _ in 0..3 {
        if outcome == DriveOutcome::Finished {
            break;
        }
        assert!(
            matches!(
                outcome,
                DriveOutcome::NotEligible | DriveOutcome::Waiting(None)
            ),
            "{outcome:?}"
        );
        w.p.observe().await;
        outcome = w.drive(op).await;
    }
    assert_eq!(outcome, DriveOutcome::Finished);
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys \
                 WHERE profile_id = {} AND activated_at IS NOT NULL AND retired_at IS NULL \
                   AND revoked_at IS NULL AND pw_version = 2",
                w.profile.as_ref()
            ))
            .await,
        1,
        "the active key was saved under the new write version"
    );
}

/// X11: a runner that was replaced and goes on with the token and the epoch it took before the
/// takeover is refused by every step that writes, and nothing it tried is left in the database.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x11_the_token_and_epoch_taken_before_a_takeover_cannot_write_after_it() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(Some(_))));
    let (token, epoch): (String, i64) =
        sqlx::query_as("SELECT lease_token, lease_epoch FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    let old = Lease {
        operation_id: op,
        token,
        epoch,
    };
    let units = {
        let mut conn = w.p.database_connection().connection().await.unwrap();
        w.p.key_ops_repository().units(&mut conn, op).await.unwrap()
    };
    assert_eq!(units.len(), 1);
    let unit = units[0].clone();
    let keys_before = w.profile_keys().await;

    // The lease runs out and a second process takes the operation over.
    shift_clock(&w.env, 60).await;
    let q = w.env.started(Some(A), None).await;
    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    let taken: i64 = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    assert_eq!(taken, epoch + 1);

    // The old runner's steps: the switch, and the record of a prepared key. Both are refused.
    let switch = switch_step(
        &w.p,
        &old,
        &[unit.id],
        SwitchKind::SwitchLocked,
        None,
        &w.config,
    )
    .await
    .unwrap();
    assert!(matches!(switch, Step::Lost), "the old switch is refused");
    let prepare = prepare_step(&w.p, &old, &unit, &w.config).await.unwrap();
    assert!(matches!(prepare, Step::Lost), "the old record is refused");
    assert_eq!(w.profile_keys().await, keys_before, "no key row changed");
    let stage_now = {
        let mut conn = w.p.database_connection().connection().await.unwrap();
        w.p.key_ops_repository()
            .find_unit(&mut conn, unit.id)
            .await
            .unwrap()
            .unwrap()
            .stage
    };
    assert_eq!(stage_now, unit.stage, "the unit did not move");

    // The new runner ends the rotation; after that the old token is refused as well.
    shift_clock(&w.env, 3 * 60).await;
    assert_eq!(
        drive_operation(&q, op, "w2", &w.config).await.unwrap(),
        DriveOutcome::Finished
    );
    let late = switch_step(
        &w.p,
        &old,
        &[unit.id],
        SwitchKind::SwitchLocked,
        None,
        &w.config,
    )
    .await
    .unwrap();
    assert!(matches!(late, Step::Lost));
}

/// E1-0 1.3, 5.4: a process that sees no write version runs no stage that needs one. When no live
/// process sees it, the operation waits as `version_missing` and nothing is generated; when the
/// version is back, the same operation goes on by itself.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn version_missing_is_recorded_when_no_process_sees_the_write_version_and_the_operation_resumes_when_it_is_back(
) {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    let key_rows = || async {
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {}",
                w.profile.as_ref()
            ))
            .await
    };
    assert_eq!(key_rows().await, 1);

    // The only process loses the file of the write version.
    w.p.ring.set_current(None);
    w.p.observe().await;
    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    let row: (String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT state, interrupt_reason, lease_owner FROM key_operations WHERE id = $1",
    )
    .bind(op)
    .fetch_one(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "interrupted".to_string(),
            Some("version_missing".to_string()),
            None
        ),
        "no live process can run the stage: interrupted, and nobody holds the lease"
    );
    assert_eq!(key_rows().await, 1, "no key was generated");

    // The file is back: the process takes the operation again without anyone asking.
    w.p.ring.set_current(Some(A.to_vec()));
    w.p.observe().await;
    let outcome = w.drive(op).await;
    assert!(
        matches!(outcome, DriveOutcome::Waiting(Some(_))),
        "{outcome:?}"
    );
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT state, interrupt_reason FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(row, ("running".to_string(), None));
    assert_eq!(key_rows().await, 2, "the new key was prepared");
}

/// 5.4: a runner that can no longer run any stage gives its lease up, and a process that sees the
/// write version takes the operation at once, without waiting for the lease to run out. While such
/// a process is alive the operation is not interrupted.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_process_without_the_write_version_gives_up_its_lease_to_one_that_has_it() {
    let w = world().await;
    let op = w.start(w.profile_target(), OperationMode::Normal).await;
    // P holds the lease of the operation (the first runner, before it lost the file).
    sqlx::query(
        "UPDATE key_operations SET lease_owner = 'w1', lease_token = 'held', \
           lease_expires_at = now() + interval '30 seconds', lease_epoch = lease_epoch + 1 \
         WHERE id = $1",
    )
    .bind(op)
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let q = w.env.started(Some(A), None).await;
    w.p.ring.set_current(None);
    w.p.observe().await;

    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    let row: (String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT state, interrupt_reason, lease_owner FROM key_operations WHERE id = $1",
    )
    .bind(op)
    .fetch_one(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        ("running".to_string(), None, None),
        "the lease is given up and, with a live process that sees W, nothing is interrupted"
    );

    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(
        matches!(outcome, DriveOutcome::Waiting(Some(_))),
        "{outcome:?}"
    );
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {}",
                w.profile.as_ref()
            ))
            .await,
        2,
        "the process that has the version generated the key"
    );
}
