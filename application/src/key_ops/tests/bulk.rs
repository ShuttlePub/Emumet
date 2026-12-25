//! The bulk rotation (E1-R BK1, CM1, EN1, OUT; E1-V Ba, X4, X5): batches of Profile keys one after
//! the other, the instance next to them, the units that end before they are locked, the end of the
//! operation. The clock of the isolated database is moved by replacing `emumet_key_clock()`.

use super::degraded::select;
use super::support::{Env, FixedRawGenerator, TestModule};
use crate::instance_identity::EnsureInstanceIdentityUseCase;
use crate::key_ops::rotation::bulk::{preview_bulk, start_bulk, BulkRequest, BulkStartRequest};
use crate::key_ops::rotation::{
    drive_operation, preview_rotation, rotation_result, start_rotation, DriveOutcome,
    RotationConfig, RotationRequest, RotationTarget, StartOutcome, StartRequest,
};
use crate::key_ops::signing::SigningOwner;
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::read_model::{DependOnProfileQuery, ProfileQuery};
use kernel::prelude::entity::{Initiator, OperationMode, ProfileId};

pub(super) const A: &[u8] = b"password-a";

pub(super) async fn shift_clock(env: &Env, seconds: i64) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION emumet_key_clock() RETURNS TIMESTAMPTZ LANGUAGE sql VOLATILE \
         AS $$ SELECT clock_timestamp() + interval '{seconds} seconds' $$"
    ))
    .execute(&env.iso.pool)
    .await
    .unwrap();
}

pub(super) struct BulkWorld {
    pub env: Env,
    pub p: TestModule,
    pub profiles: Vec<i64>,
    pub config: RotationConfig,
}

/// `count` Profiles with a key each, the first `published` of them with a username (the others are
/// not published: SW3 row 4), and the instance identity.
pub(super) async fn bulk_world(count: usize, published: usize, batch_size: usize) -> BulkWorld {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    world_on(env, p, count, published, batch_size).await
}

pub(super) async fn world_on(
    env: Env,
    p: TestModule,
    count: usize,
    published: usize,
    batch_size: usize,
) -> BulkWorld {
    let mut profiles = Vec::new();
    for index in 0..count {
        let (profile, _) = env.seed_profile(&p).await;
        if index < published {
            sqlx::query("UPDATE profiles SET username = $2 WHERE id = $1")
                .bind(*profile.as_ref())
                .bind(format!("user{index}"))
                .execute(&env.iso.pool)
                .await
                .unwrap();
        }
        profiles.push(*profile.as_ref());
    }
    p.ensure_instance_identity().await.unwrap();
    if count > 0 {
        assert_eq!(
            p.ensure_profile_signing_keys().await.unwrap().created,
            count
        );
    }
    BulkWorld {
        env,
        p,
        profiles,
        config: RotationConfig {
            batch_size,
            ..RotationConfig::default()
        },
    }
}

pub(super) fn bulk_request(mode: OperationMode) -> BulkRequest {
    BulkRequest {
        mode,
        initiator: Initiator::Test,
        reason: "test".to_string(),
    }
}

impl BulkWorld {
    pub(super) async fn start_outcome(
        &self,
        module: &TestModule,
        mode: OperationMode,
    ) -> StartOutcome {
        let request = bulk_request(mode);
        let preview = preview_bulk(module, &request, &self.config).await.unwrap();
        start_bulk(
            module,
            &BulkStartRequest {
                request,
                expected_digest: preview.digest,
            },
            &self.config,
        )
        .await
        .unwrap()
    }

    pub(super) async fn start(&self, mode: OperationMode) -> i64 {
        match self.start_outcome(&self.p, mode).await {
            StartOutcome::Started { operation_id } => operation_id,
            other => panic!("the bulk rotation did not start: {other:?}"),
        }
    }

    pub(super) async fn drive(&self, op: i64) -> DriveOutcome {
        drive_operation(&self.p, op, "w1", &self.config)
            .await
            .unwrap()
    }

    pub(super) async fn single(
        &self,
        module: &TestModule,
        target: RotationTarget,
        mode: OperationMode,
    ) -> StartOutcome {
        let rotation = RotationRequest {
            target,
            mode,
            initiator: Initiator::Test,
            reason: "single".to_string(),
        };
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

    pub(super) async fn active_uri(&self, profile: i64) -> String {
        sqlx::query_scalar(
            "SELECT key_id_uri FROM profile_signing_keys \
             WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL \
               AND revoked_at IS NULL",
        )
        .bind(profile)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn instance_active_uri(&self) -> String {
        sqlx::query_scalar(
            "SELECT key_id_uri FROM instance_signing_keys \
             WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
        )
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    /// The Profiles of the batch with sequence number `seq` in the order of their units.
    pub(super) async fn members(&self, op: i64, seq: i32) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT u.owner_id FROM key_rotation_units u \
             JOIN key_rotation_batches b ON b.id = u.batch_id \
             WHERE b.operation_id = $1 AND b.seq = $2 ORDER BY u.id",
        )
        .bind(op)
        .bind(seq)
        .fetch_all(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn unit_outcome(
        &self,
        op: i64,
        owner_kind: &str,
        owner_id: i64,
    ) -> Option<String> {
        sqlx::query_scalar(
            "SELECT outcome FROM key_rotation_units \
             WHERE operation_id = $1 AND owner_kind = $2 AND owner_id = $3",
        )
        .bind(op)
        .bind(owner_kind)
        .bind(owner_id)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn unit_stage(&self, op: i64, owner_kind: &str, owner_id: i64) -> String {
        sqlx::query_scalar(
            "SELECT stage FROM key_rotation_units \
             WHERE operation_id = $1 AND owner_kind = $2 AND owner_id = $3",
        )
        .bind(op)
        .bind(owner_kind)
        .bind(owner_id)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn gen(&self, owner_kind: &str, owner_id: i64) -> i64 {
        sqlx::query_scalar(
            "SELECT gen FROM key_owner_state WHERE owner_kind = $1 AND owner_id = $2",
        )
        .bind(owner_kind)
        .bind(owner_id)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn locked(&self) -> i64 {
        self.env
            .count("SELECT count(*) FROM key_owner_state WHERE lock_op_id IS NOT NULL")
            .await
    }

    pub(super) async fn reservations(&self) -> i64 {
        self.env
            .count("SELECT count(*) FROM key_operation_targets WHERE released_at IS NULL")
            .await
    }

    pub(super) async fn key_rows(&self, profile: i64) -> i64 {
        self.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {profile}"
            ))
            .await
    }

    pub(super) async fn mark_profile_key(&self, profile: i64) {
        sqlx::query(
            "UPDATE profile_signing_keys SET undecryptable_at = now(), undecryptable_reason = 'aead', \
               revision = revision + 1 \
             WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL \
               AND revoked_at IS NULL",
        )
        .bind(profile)
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    pub(super) async fn mark_instance_key(&self) {
        sqlx::query(
            "UPDATE instance_signing_keys SET undecryptable_at = now(), undecryptable_reason = 'aead', \
               revision = revision + 1 \
             WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
        )
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    /// An accepted follow of a remote actor of this Profile with the inbox of its Follow job (the
    /// destination of its Update).
    pub(super) async fn follow_remote(&self, profile: i64, remote: &str) {
        let follow_id = kernel::generate_id();
        sqlx::query(
            "INSERT INTO profile_follows (id, nanoid, follower_profile_id, followee_actor_url, \
               activity_id, state, accepted_at, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, 'accepted', now(), now(), now())",
        )
        .bind(follow_id)
        .bind(format!("f{follow_id}"))
        .bind(profile)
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
        .bind(profile)
        .bind(format!("https://emumet.example/a/{job_id}"))
        .bind(format!("https://{remote}/inbox"))
        .bind(follow_id)
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    pub(super) async fn decide_updates(&self, profile: i64) {
        sqlx::query(
            "UPDATE profile_delivery_jobs SET state = 'delivered', delivered_at = now() \
             WHERE activity_type = 'Update' AND sender_profile_id = $1 \
               AND state IN ('pending', 'in_flight', 'retrying')",
        )
        .bind(profile)
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    /// (sender, inbox, state, key id the Update is fixed to) of every Update job.
    pub(super) async fn updates(&self) -> Vec<(i64, String, String, String)> {
        sqlx::query_as(
            "SELECT sender_profile_id, target_inbox, state, signing_key_id \
             FROM profile_delivery_jobs WHERE activity_type = 'Update' \
             ORDER BY sender_profile_id, target_inbox",
        )
        .fetch_all(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn suspend(&self, profile: i64) {
        sqlx::query(
            "UPDATE accounts SET suspended_at = now(), suspend_reason = 'test', \
               suspend_expires_at = now() + interval '1 day' \
             WHERE id = (SELECT account_id FROM profiles WHERE id = $1)",
        )
        .bind(profile)
        .execute(&self.env.iso.pool)
        .await
        .unwrap();
    }

    pub(super) async fn set_username(&self, profile: i64, username: &str) {
        sqlx::query("UPDATE profiles SET username = $2 WHERE id = $1")
            .bind(profile)
            .bind(username)
            .execute(&self.env.iso.pool)
            .await
            .unwrap();
    }
}

fn profile_target(id: i64) -> RotationTarget {
    RotationTarget::Profile(ProfileId::new(id))
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t5_fifty_profiles_are_one_batch_and_fifty_one_are_two() {
    for (count, expected) in [(50usize, 1i64), (51, 2)] {
        let w = bulk_world(count, count, 50).await;
        let request = bulk_request(OperationMode::Immediate);
        let preview = preview_bulk(&w.p, &request, &w.config).await.unwrap();
        assert_eq!((preview.profiles, preview.instance), (count as i64, 1));
        assert_eq!(preview.batches, expected);
        assert_eq!(
            preview.max_wait_minutes, 0,
            "an immediate rotation waits for nothing"
        );
        let op = w.start(OperationMode::Immediate).await;
        // The Profile batches and the instance's own batch.
        assert_eq!(
            w.env
                .count(&format!(
                    "SELECT count(*) FROM key_rotation_batches WHERE operation_id = {op}"
                ))
                .await,
            expected + 1
        );
        assert_eq!(w.members(op, 1).await.len(), count.min(50));
        // Only the instance is reserved at the start: a Profile is reserved when its batch starts.
        assert_eq!(w.reservations().await, 1);
        assert_eq!(w.drive(op).await, DriveOutcome::Finished);
        assert_eq!(w.reservations().await, 0);
        assert_eq!(
            w.env
                .count(&format!(
                    "SELECT count(*) FROM key_rotation_units WHERE operation_id = {op} AND outcome = 'switched'"
                ))
                .await,
            count as i64 + 1
        );
        if expected == 2 {
            // The second batch took its reservations after the first one had ended (E1-R BK1).
            let ordered: bool = sqlx::query_scalar(
                "SELECT (SELECT max(finished_at) FROM key_rotation_batches WHERE operation_id = $1 AND seq = 1) \
                      <= (SELECT min(t.acquired_at) FROM key_operation_targets t \
                          JOIN key_rotation_units u ON u.id = t.unit_id \
                          JOIN key_rotation_batches b ON b.id = u.batch_id \
                          WHERE b.operation_id = $1 AND b.seq = 2)",
            )
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
            assert!(ordered);
        }
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t5_the_instance_switches_while_the_first_profile_batch_still_waits() {
    let w = bulk_world(3, 3, 2).await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    let second = w.members(op, 2).await;
    assert_eq!((first.len(), second.len()), (2, 1));
    w.follow_remote(first[0], "peer.example").await;
    let old_instance = w.instance_active_uri().await;

    // Batch 1 is locked and waits for its Update, the instance is published and waits for its
    // 15 minutes; batch 2 has not started (nothing of it is reserved).
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.locked().await, 2);
    assert_eq!(w.unit_stage(op, "instance", 0).await, "published");
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM key_operation_targets WHERE target = 'profile:{}' AND released_at IS NULL",
                second[0]
            ))
            .await,
        0
    );
    assert_eq!(w.instance_active_uri().await, old_instance);

    // 16 minutes: the instance switches next to the batch that is still locked.
    shift_clock(&w.env, 16 * 60).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_ne!(w.instance_active_uri().await, old_instance);
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("switched")
    );
    assert_eq!(w.locked().await, 2, "batch 1 is still locked");
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");

    // After the deadline the open Update is cut off, batch 1 switches, and only then batch 2 starts.
    shift_clock(&w.env, 35 * 60).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "profile", first[0]).await.as_deref(),
        Some("switched")
    );
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "locked");
    shift_clock(&w.env, 40 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    let cut = result
        .units
        .iter()
        .filter(|unit| unit.target == format!("profile:{}", first[0]))
        .map(|unit| unit.counts["cutoff"].as_i64().unwrap())
        .sum::<i64>();
    assert_eq!(
        cut, 1,
        "the Update that was still open at the deadline is cut off"
    );
    assert_eq!(w.locked().await, 0);
    assert_eq!(w.reservations().await, 0);
    assert_eq!(
        w.env.open_notifications("key_rotation_finished").await,
        vec![(op.to_string(), "done".to_string())]
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t5_the_keys_of_a_batch_are_prepared_in_parallel_up_to_the_pool() {
    let env = Env::new().await;
    let p = env.process_with(
        Some(A),
        None,
        FixedRawGenerator::slow(std::time::Duration::from_millis(150)),
    );
    p.start().await.unwrap();
    let w = world_on(env, p, 6, 6, 50).await;
    let op = w.start(OperationMode::Immediate).await;
    w.p.key_runtime.pools().reset_peaks();
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let (key_peak, _) = w.p.key_runtime.pools().peaks();
    let capacity = w.p.key_runtime.pools().key_capacity();
    assert!(
        key_peak <= capacity,
        "peak {key_peak} over the pool {capacity}"
    );
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    if capacity >= 2 && cpus >= 2 {
        assert!(
            key_peak >= 2,
            "the keys of one batch are made in parallel (peak {key_peak})"
        );
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn lock_and_switch_agree_on_units_generations_and_updates() {
    // Four Profiles: three published, one without a username (SW3 row 4: switches at the lock).
    let w = bulk_world(4, 3, 50).await;
    let op = w.start(OperationMode::Normal).await;
    let members = w.members(op, 1).await;
    let restricted = *members
        .iter()
        .find(|id| **id == w.profiles[3])
        .expect("the unpublished Profile is in the batch");
    let published: Vec<i64> = members
        .iter()
        .copied()
        .filter(|id| *id != restricted)
        .collect();
    w.follow_remote(published[0], "a.example").await;
    w.follow_remote(published[0], "b.example").await;
    w.follow_remote(published[1], "a.example").await;
    let mut before = std::collections::HashMap::new();
    for id in &members {
        before.insert(*id, w.gen("profile", *id).await);
    }
    let old_restricted = w.active_uri(restricted).await;
    let old_first = w.active_uri(published[0]).await;

    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    // L: the published Profiles are locked (gen +1), the other one switched at the lock (gen +1).
    assert_eq!(w.locked().await, 3);
    assert_eq!(w.gen("profile", restricted).await, before[&restricted] + 1);
    assert_eq!(
        w.unit_outcome(op, "profile", restricted).await.as_deref(),
        Some("restricted")
    );
    assert_ne!(w.active_uri(restricted).await, old_restricted);
    for id in &published {
        assert_eq!(w.gen("profile", *id).await, before[id] + 1);
        assert_eq!(w.unit_stage(op, "profile", *id).await, "locked");
    }
    // Three Updates (two for the first Profile, one for the second), none for the others, all fixed
    // to the old key of their sender.
    let updates = w.updates().await;
    assert_eq!(updates.len(), 3);
    assert!(updates
        .iter()
        .filter(|update| update.0 == published[0])
        .all(|update| old_first.ends_with(&update.3) || update.3.parse::<i64>().is_ok()));
    assert!(updates.iter().all(|update| update.0 != restricted));

    for id in &published {
        w.decide_updates(*id).await;
    }
    let DriveOutcome::Waiting(Some(_)) = w.drive(op).await else {
        panic!("the switch is gated by the two minutes");
    };
    // The instance part waits for its 15 minutes of pre-publication, the Profile part for 2 minutes.
    shift_clock(&w.env, 16 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    for id in &published {
        assert_eq!(
            w.gen("profile", *id).await,
            before[id] + 2,
            "the unlock moves the generation"
        );
        assert_eq!(
            w.unit_outcome(op, "profile", *id).await.as_deref(),
            Some("switched")
        );
        assert_ne!(w.active_uri(*id).await, "");
    }
    assert_eq!(w.locked().await, 0);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    let bulk = result.bulk.expect("a bulk rotation reports its progress");
    assert_eq!(
        bulk.outcomes,
        vec![("restricted".to_string(), 1), ("switched".to_string(), 4)]
    );
    let delivered: i64 = result
        .units
        .iter()
        .map(|unit| unit.counts["delivered"].as_i64().unwrap_or(0))
        .sum();
    assert_eq!(delivered, 3);
    assert_eq!(bulk.units_total, 5);
    assert_eq!(bulk.units_ended, 5);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_immediate_bulk_rotation_switches_batch_by_batch_and_keeps_delivering() {
    let w = bulk_world(3, 3, 2).await;
    for id in &w.profiles {
        w.follow_remote(*id, "peer.example").await;
    }
    let old: Vec<String> = {
        let mut uris = Vec::new();
        for id in &w.profiles {
            uris.push(w.active_uri(*id).await);
        }
        uris
    };
    let op = w.start(OperationMode::Immediate).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    for (index, id) in w.profiles.iter().enumerate() {
        assert_ne!(w.active_uri(*id).await, old[index]);
    }
    assert_eq!(w.locked().await, 0);
    // The three Updates are fixed to the new keys and are still waiting to be sent.
    let updates = w.updates().await;
    assert_eq!(updates.len(), 3);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.state, "completed");
    let immediate = result.bulk.unwrap().immediate.unwrap();
    assert_eq!(
        (immediate.total, immediate.in_progress, immediate.delivered),
        (3, 3, 0)
    );
    // The operation has ended, delivery goes on: a decision lowers `in_progress`.
    w.decide_updates(w.profiles[0]).await;
    let immediate = rotation_result(&w.p, op)
        .await
        .unwrap()
        .unwrap()
        .bulk
        .unwrap()
        .immediate
        .unwrap();
    assert_eq!(
        (immediate.total, immediate.in_progress, immediate.delivered),
        (3, 2, 1)
    );
    assert_eq!(
        w.env.open_notifications("key_rotation_finished").await,
        vec![(op.to_string(), "done".to_string())]
    );
    // NO2: a start row and a finish row, the finish row with the outcomes of the units.
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM key_events WHERE operation_id = {op} AND kind IN ('rotation_started', 'rotation_finished')"
            ))
            .await,
        2
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x13a_an_emergency_rotation_of_the_instance_is_busy_while_the_bulk_holds_it() {
    let w = bulk_world(2, 2, 50).await;
    let op = w.start(OperationMode::Normal).await;
    // R3: the bulk rotation reserved the instance when it started.
    let outcome = w
        .single(&w.p, RotationTarget::Instance, OperationMode::Immediate)
        .await;
    let StartOutcome::Busy(info) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!(info.target, "instance");
    assert_eq!(info.holder, op);
    // A Profile whose batch has not started is free: an emergency rotation starts (R7).
    let free = w
        .single(
            &w.p,
            profile_target(w.profiles[0]),
            OperationMode::Immediate,
        )
        .await;
    assert!(matches!(free, StartOutcome::Started { .. }), "{free:?}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x13b_a_bulk_rotation_cannot_start_while_the_instance_is_reserved() {
    let w = bulk_world(2, 2, 50).await;
    let emergency = w
        .single(&w.p, RotationTarget::Instance, OperationMode::Immediate)
        .await;
    let StartOutcome::Started { operation_id: held } = emergency else {
        panic!("{emergency:?}")
    };
    let outcome = w.start_outcome(&w.p, OperationMode::Normal).await;
    let StartOutcome::Busy(info) = outcome else {
        panic!("{outcome:?}")
    };
    assert_eq!((info.target.as_str(), info.holder), ("bulk", held));
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operations WHERE kind = 'bulk'")
            .await,
        0,
        "nothing of the refused bulk rotation was written"
    );
    // Another primary operation makes it busy as well (R5).
    assert_eq!(w.drive(held).await, DriveOutcome::Finished);
    let first = w.start(OperationMode::Normal).await;
    let second = w.start_outcome(&w.p, OperationMode::Normal).await;
    let StartOutcome::Busy(info) = second else {
        panic!("{second:?}")
    };
    assert_eq!(info.holder, first);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x13c_an_emergency_rotation_that_comes_first_makes_the_bulk_unit_superseded() {
    let w = bulk_world(2, 2, 1).await;
    let op = w.start(OperationMode::Immediate).await;
    let second = w.members(op, 2).await[0];
    let before = w.gen("profile", second).await;
    // The Profile of the batch that has not started is not reserved: the emergency rotation starts
    // and finishes first.
    let emergency = w
        .single(&w.p, profile_target(second), OperationMode::Immediate)
        .await;
    let StartOutcome::Started {
        operation_id: emergency_op,
    } = emergency
    else {
        panic!("{emergency:?}")
    };
    assert_eq!(
        drive_operation(&w.p, emergency_op, "w2", &w.config)
            .await
            .unwrap(),
        DriveOutcome::Finished
    );
    let emergency_key = w.active_uri(second).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    // The bulk unit was judged at its batch start and not again by S': nothing happened to the new key.
    assert_eq!(
        w.unit_outcome(op, "profile", second).await.as_deref(),
        Some("superseded")
    );
    assert_eq!(w.active_uri(second).await, emergency_key);
    assert_eq!(
        w.key_rows(second).await,
        2,
        "the old key and the emergency rotation's key"
    );
    assert_eq!(
        w.gen("profile", second).await,
        before + 1,
        "one switch moved the generation"
    );
    let first = w.members(op, 1).await[0];
    assert_eq!(
        w.unit_outcome(op, "profile", first).await.as_deref(),
        Some("switched")
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x5_an_emergency_rotation_of_the_instance_starts_once_its_switch_is_done() {
    let w = bulk_world(2, 2, 1).await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await[0];
    w.follow_remote(first, "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    shift_clock(&w.env, 16 * 60).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("switched")
    );
    // The Profile batch is still going; the instance is free again (R7).
    let outcome = w
        .single(&w.p, RotationTarget::Instance, OperationMode::Immediate)
        .await;
    assert!(
        matches!(outcome, StartOutcome::Started { .. }),
        "{outcome:?}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x14_a_unit_released_by_the_bulk_rotation_is_asked_for_by_the_four_rows_of_en1() {
    // The first Profile is published and locked, the second is not published (it switches at the
    // lock and is released while the bulk rotation, a primary operation, goes on).
    let w = bulk_world(2, 1, 50).await;
    let op = w.start(OperationMode::Normal).await;
    let (locked, released) = (w.profiles[0], w.profiles[1]);
    w.follow_remote(locked, "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "profile", released).await.as_deref(),
        Some("restricted")
    );
    assert_eq!(w.unit_stage(op, "profile", locked).await, "locked");

    // Row 1: a normal single rotation is refused by R5.
    let normal = w
        .single(&w.p, profile_target(released), OperationMode::Normal)
        .await;
    assert!(matches!(normal, StartOutcome::Busy(_)), "{normal:?}");
    // Row 3: an emergency one from a process that cannot write is refused by R6 and nothing is written.
    let blind = w.env.started(Some(b"another"), None).await;
    let unable = w
        .single(&blind, profile_target(released), OperationMode::Immediate)
        .await;
    assert!(
        matches!(
            unable,
            StartOutcome::VersionUnavailable | StartOutcome::PreconditionFailed(_)
        ),
        "{unable:?}"
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operations WHERE kind = 'rotate_profile'")
            .await,
        0
    );
    // Row 4: once the key carries a mark, every single rotation fails its precondition (C-27).
    w.mark_profile_key(released).await;
    for mode in [OperationMode::Normal, OperationMode::Immediate] {
        let marked = w.single(&w.p, profile_target(released), mode).await;
        assert!(
            matches!(marked, StartOutcome::PreconditionFailed(_)),
            "{marked:?}"
        );
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x14_an_emergency_rotation_of_a_released_unit_starts_by_r7() {
    let w = bulk_world(2, 1, 50).await;
    let op = w.start(OperationMode::Normal).await;
    w.follow_remote(w.profiles[0], "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    // Row 2: the unit was released at the lock, a writable process starts an emergency rotation.
    let started = w
        .single(
            &w.p,
            profile_target(w.profiles[1]),
            OperationMode::Immediate,
        )
        .await;
    assert!(
        matches!(started, StartOutcome::Started { .. }),
        "{started:?}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x18_a_profile_that_was_released_at_the_lock_signs_with_the_new_key_when_it_is_enabled_again(
) {
    let w = bulk_world(2, 1, 50).await;
    let (locked, released) = (w.profiles[0], w.profiles[1]);
    let op = w.start(OperationMode::Normal).await;
    w.follow_remote(locked, "peer.example").await;
    let old = w.active_uri(released).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    // The lock of the unpublished Profile ended in the same transaction: the new key is active
    // although the batch still waits.
    let new = w.active_uri(released).await;
    assert_ne!(new, old);
    assert_eq!(w.unit_stage(op, "profile", locked).await, "locked");
    // Enabled again: its document and its signature carry the new key at once.
    w.set_username(released, "returned").await;
    assert_eq!(
        select(&w.p, &SigningOwner::Profile(ProfileId::new(released)))
            .await
            .unwrap()
            .key_id_uri,
        new
    );
    let document = {
        let mut conn = w.p.database_connection().connection().await.unwrap();
        let projection =
            w.p.profile_query()
                .find_by_id(&mut conn, &ProfileId::new(released))
                .await
                .unwrap()
                .unwrap();
        crate::service::activitypub::build_profile_actor(&w.p, &mut conn, &projection)
            .await
            .unwrap()
    };
    assert_eq!(document.public_key.id, new);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x18_a_profile_that_is_enabled_before_its_lock_is_locked_like_the_others() {
    let w = bulk_world(2, 1, 50).await;
    w.set_username(w.profiles[1], "early").await;
    let op = w.start(OperationMode::Normal).await;
    for id in &w.profiles {
        w.follow_remote(*id, "peer.example").await;
    }
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.locked().await, 2);
    assert_eq!(w.unit_stage(op, "profile", w.profiles[1]).await, "locked");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x19_a_profile_that_is_stopped_before_the_lock_switches_at_the_lock() {
    let w = bulk_world(2, 2, 50).await;
    w.suspend(w.profiles[1]).await;
    let op = w.start(OperationMode::Normal).await;
    w.follow_remote(w.profiles[0], "peer.example").await;
    let old = w.active_uri(w.profiles[1]).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "profile", w.profiles[1])
            .await
            .as_deref(),
        Some("restricted")
    );
    assert_ne!(w.active_uri(w.profiles[1]).await, old);
    assert_eq!(w.locked().await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x19_a_profile_that_is_stopped_after_the_lock_stays_locked_and_the_switch_follows_the_schedule(
) {
    let w = bulk_world(2, 2, 50).await;
    let op = w.start(OperationMode::Normal).await;
    let target = w.profiles[0];
    w.follow_remote(target, "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.locked().await, 2);
    w.suspend(target).await;
    // Nothing sends the Update of a stopped sender and it is not released before D, so the deadline
    // cuts it off and the switch follows two minutes later as scheduled.
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.locked().await, 2);
    shift_clock(&w.env, 31 * 60).await;
    let DriveOutcome::Waiting(Some(_)) = w.drive(op).await else {
        panic!("the switch waits for its two minutes")
    };
    shift_clock(&w.env, 34 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(
        w.unit_outcome(op, "profile", target).await.as_deref(),
        Some("switched")
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    let cut: i64 = result
        .units
        .iter()
        .filter(|unit| unit.target == format!("profile:{target}"))
        .map(|unit| unit.counts["cutoff"].as_i64().unwrap())
        .sum();
    assert_eq!(cut, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t27_marks_before_the_start_of_a_batch_skip_the_unit_and_create_nothing() {
    let w = bulk_world(2, 2, 1).await;
    w.mark_instance_key().await;
    let op = w.start(OperationMode::Normal).await;
    // The instance was skipped in the start transaction: nothing is reserved for it.
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("skipped_marked")
    );
    assert_eq!(w.reservations().await, 0);
    let (first, second) = (w.members(op, 1).await[0], w.members(op, 2).await[0]);
    // A Profile of a batch that has not started is marked afterwards: skipped when its batch starts.
    w.mark_profile_key(second).await;
    let gens = (
        w.gen("profile", first).await,
        w.gen("profile", second).await,
    );
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    shift_clock(&w.env, 3 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(
        w.unit_outcome(op, "profile", first).await.as_deref(),
        Some("switched")
    );
    assert_eq!(
        w.unit_outcome(op, "profile", second).await.as_deref(),
        Some("skipped_marked")
    );
    // The skipped keys have no new key, no reservation and an unchanged generation.
    assert_eq!(w.key_rows(second).await, 1);
    assert_eq!(w.gen("profile", second).await, gens.1);
    assert_eq!(w.gen("profile", first).await, gens.0 + 2);
    let instance_keys = w
        .env
        .count("SELECT count(*) FROM instance_signing_keys")
        .await;
    assert_eq!(instance_keys, 1);
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t27_a_mark_made_while_the_keys_of_a_batch_are_prepared_skips_the_unit_at_the_lock() {
    let env = Env::new().await;
    let p = env.process_with(
        Some(A),
        None,
        FixedRawGenerator::slow(std::time::Duration::from_millis(700)),
    );
    p.start().await.unwrap();
    let w = world_on(env, p, 2, 2, 50).await;
    let op = w.start(OperationMode::Normal).await;
    let victim = w.profiles[0];
    let gen = w.gen("profile", victim).await;
    let marking = async {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        w.mark_profile_key(victim).await;
    };
    let (outcome, ()) = tokio::join!(w.drive(op), marking);
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    // P made the new key of the marked unit anyway; the lock found the mark and threw it away.
    assert_eq!(
        w.unit_outcome(op, "profile", victim).await.as_deref(),
        Some("skipped_marked")
    );
    assert_eq!(
        w.gen("profile", victim).await,
        gen,
        "a skipped unit does not move the generation"
    );
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {victim} \
                 AND revoked_at IS NOT NULL AND encrypted_private_key IS NULL"
            ))
            .await,
        1
    );
    let other = w.profiles[1];
    assert_eq!(w.unit_stage(op, "profile", other).await, "locked");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t27_a_mark_after_the_lock_cuts_the_update_of_that_unit_and_the_switch_stays_on_schedule() {
    let w = bulk_world(2, 2, 50).await;
    let op = w.start(OperationMode::Normal).await;
    let (marked, other) = (w.profiles[0], w.profiles[1]);
    w.follow_remote(marked, "a.example").await;
    w.follow_remote(other, "b.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    w.mark_profile_key(marked).await;
    // The marked unit's Update is cut at the time of the mark (`key_marked`); the other one is still
    // open, so the batch waits.
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    w.decide_updates(other).await;
    let DriveOutcome::Waiting(Some(_)) = w.drive(op).await else {
        panic!("the batch is settled and waits for its two minutes")
    };
    shift_clock(&w.env, 16 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(
        w.unit_outcome(op, "profile", marked).await.as_deref(),
        Some("switched")
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    let cut: i64 = result
        .units
        .iter()
        .filter(|unit| unit.target == format!("profile:{marked}"))
        .map(|unit| unit.counts["cutoff"].as_i64().unwrap())
        .sum();
    assert_eq!(cut, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_bulk_rotation_without_any_work_ends_in_its_start_transaction() {
    // No Profile key and a marked instance key: nothing to do, the operation is done at once and
    // the primary slot is free again (T22, CM1).
    let w = bulk_world(0, 0, 50).await;
    w.mark_instance_key().await;
    let op = w.start(OperationMode::Normal).await;
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(
        (result.state, result.completion),
        ("completed", Some("done"))
    );
    assert_eq!(
        w.env.open_notifications("key_rotation_finished").await,
        vec![(op.to_string(), "done".to_string())]
    );
    assert_eq!(w.reservations().await, 0);
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    // The slot is free: another bulk rotation can be confirmed and started.
    let again = w.start_outcome(&w.p, OperationMode::Normal).await;
    assert!(matches!(again, StartOutcome::Started { .. }), "{again:?}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn only_the_instance_runs_when_there_is_no_profile_key_and_its_wait_is_the_estimate() {
    let w = bulk_world(0, 0, 50).await;
    let request = bulk_request(OperationMode::Normal);
    let preview = preview_bulk(&w.p, &request, &w.config).await.unwrap();
    assert_eq!(
        (
            preview.profiles,
            preview.instance,
            preview.batches,
            preview.max_wait_minutes
        ),
        (0, 1, 0, 15)
    );
    let op = w.start(OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(Some(_))));
    let bulk = rotation_result(&w.p, op)
        .await
        .unwrap()
        .unwrap()
        .bulk
        .unwrap();
    assert_eq!((bulk.batch_total, bulk.batch_current), (0, 0));
    assert_eq!(bulk.instance.as_ref().unwrap().stage, "published");
    assert!(
        (13..=15).contains(&bulk.remaining_minutes.unwrap()),
        "the instance side alone decides: {:?}",
        bulk.remaining_minutes
    );
    shift_clock(&w.env, 16 * 60).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn units_that_all_end_at_their_batch_start_finish_the_batches_and_the_operation_there() {
    let w = bulk_world(3, 3, 2).await;
    for id in &w.profiles {
        w.mark_profile_key(*id).await;
    }
    w.mark_instance_key().await;
    let op = w.start(OperationMode::Normal).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(
        result.bulk.unwrap().outcomes,
        vec![("skipped_marked".to_string(), 4)]
    );
    for id in &w.profiles {
        assert_eq!(
            w.key_rows(*id).await,
            1,
            "no new key was made for a skipped unit"
        );
        assert_eq!(w.gen("profile", *id).await, 0);
    }
    assert_eq!(w.locked().await, 0);
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn units_that_all_end_in_the_lock_finish_the_operation_in_that_transaction() {
    // Two Profiles without a username switch at the lock; the instance is skipped at the start.
    let w = bulk_world(2, 0, 50).await;
    w.mark_instance_key().await;
    let op = w.start(OperationMode::Normal).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!(result.completion, Some("done"));
    assert_eq!(
        result.bulk.unwrap().outcomes,
        vec![
            ("restricted".to_string(), 2),
            ("skipped_marked".to_string(), 1)
        ]
    );
    assert_eq!(w.locked().await, 0);
    assert_eq!(w.reservations().await, 0);
    assert_eq!(
        w.env
            .open_notifications("key_rotation_finished")
            .await
            .len(),
        1,
        "one notification for the operation"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_screen_values_of_a_bulk_rotation_come_from_preview_and_progress() {
    let w = bulk_world(3, 3, 2).await;
    w.mark_profile_key(w.profiles[2]).await;
    let normal = preview_bulk(&w.p, &bulk_request(OperationMode::Normal), &w.config)
        .await
        .unwrap();
    assert_eq!(
        (
            normal.profiles,
            normal.instance,
            normal.skipped_marked,
            normal.batches,
            normal.max_wait_minutes
        ),
        (3, 1, 1, 2, 64),
        "two batches of 32 minutes are more than the 15 minutes of the instance"
    );
    let immediate = preview_bulk(&w.p, &bulk_request(OperationMode::Immediate), &w.config)
        .await
        .unwrap();
    assert_eq!(immediate.max_wait_minutes, 0);
    // A stale digest is refused (a mark appeared since the confirmation).
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    w.follow_remote(first[0], "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    let bulk = rotation_result(&w.p, op)
        .await
        .unwrap()
        .unwrap()
        .bulk
        .unwrap();
    assert_eq!((bulk.batch_total, bulk.batch_current), (2, 1));
    assert_eq!(
        bulk.locked,
        first.len() as i64 - i64::from(first.contains(&w.profiles[2]))
    );
    assert_eq!(bulk.instance.unwrap().stage, "published");
    let delivery = bulk.current_delivery.unwrap();
    assert_eq!(
        (delivery.delivered, delivery.total, delivery.in_progress),
        (0, 1, 1)
    );
    assert!((30..=64).contains(&bulk.remaining_minutes.unwrap()));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_bulk_start_with_a_stale_confirmation_is_refused() {
    let w = bulk_world(2, 2, 50).await;
    let request = bulk_request(OperationMode::Normal);
    let preview = preview_bulk(&w.p, &request, &w.config).await.unwrap();
    w.mark_profile_key(w.profiles[0]).await;
    let outcome = start_bulk(
        &w.p,
        &BulkStartRequest {
            request: request.clone(),
            expected_digest: preview.digest.clone(),
        },
        &w.config,
    )
    .await
    .unwrap();
    assert_eq!(outcome, StartOutcome::StateChanged);
    // Another mode than the one confirmed is refused too.
    let fresh = preview_bulk(&w.p, &request, &w.config).await.unwrap();
    let other = start_bulk(
        &w.p,
        &BulkStartRequest {
            request: bulk_request(OperationMode::Immediate),
            expected_digest: fresh.digest,
        },
        &w.config,
    )
    .await
    .unwrap();
    assert_eq!(other, StartOutcome::StateChanged);
    assert_eq!(w.env.count("SELECT count(*) FROM key_operations").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ba_keys_prepared_under_an_older_write_version_are_redone_for_the_whole_batch() {
    const B: &[u8] = b"password-b";
    let env = Env::new().await;
    let p = env.process_with(
        Some(A),
        Some(B),
        FixedRawGenerator::slow(std::time::Duration::from_millis(400)),
    );
    p.start().await.unwrap();
    assert_eq!(env.register_version(&p, B).await, 2);
    p.observe().await;
    let w = world_on(env, p, 3, 3, 50).await;
    let op = w.start(OperationMode::Immediate).await;
    // While the keys of the batch and of the instance are made under version 1, the write version
    // moves to 2: the gate refuses the saves and they are redone under 2.
    let moving = async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        w.env.set_write_version(2).await;
    };
    let (mut outcome, ()) = tokio::join!(w.drive(op), moving);
    for _ in 0..4 {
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
            .count(
                "SELECT count(*) FROM profile_signing_keys \
                 WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL AND pw_version = 2"
            )
            .await,
        3,
        "every active Profile key was saved under the new write version"
    );
    assert_eq!(
        w.env
            .count(
                "SELECT count(*) FROM instance_signing_keys \
                 WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL AND pw_version = 2"
            )
            .await,
        1
    );
    // No key was left over: the prepared keys of the refused attempts never reached the table.
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM profile_signing_keys")
            .await,
        6
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_runner_that_took_over_a_bulk_rotation_goes_on_where_it_stopped() {
    let w = bulk_world(3, 3, 2).await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    w.follow_remote(first[0], "peer.example").await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    let epoch = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    // The first runner's lease runs out and another process takes the operation over.
    shift_clock(&w.env, 60).await;
    let q = w.env.started(Some(A), None).await;
    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT lease_epoch FROM key_operations WHERE id = {op}"
            ))
            .await,
        epoch + 1
    );
    assert_eq!(
        w.drive(op).await,
        DriveOutcome::Lost,
        "the old runner is shut out"
    );
    // No unit was done twice: still one lock per locked unit, one key more per Profile.
    assert_eq!(w.locked().await, 2);
    for id in &first {
        assert_eq!(w.key_rows(*id).await, 2);
    }
    shift_clock(&w.env, 35 * 60).await;
    assert!(matches!(
        drive_operation(&q, op, "w2", &w.config).await.unwrap(),
        DriveOutcome::Waiting(_)
    ));
    shift_clock(&w.env, 40 * 60).await;
    assert_eq!(
        drive_operation(&q, op, "w2", &w.config).await.unwrap(),
        DriveOutcome::Finished
    );
    assert_eq!(
        w.env
            .open_notifications("key_rotation_finished")
            .await
            .len(),
        1
    );
}

impl BulkWorld {
    /// `(state, interrupt_reason, lease_owner)` of the operation.
    async fn holding(&self, op: i64) -> (String, Option<String>, Option<String>) {
        sqlx::query_as(
            "SELECT state, interrupt_reason, lease_owner FROM key_operations WHERE id = $1",
        )
        .bind(op)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    /// `(lease_epoch, lease_token)` of the operation.
    async fn lease(&self, op: i64) -> (i64, Option<String>) {
        sqlx::query_as("SELECT lease_epoch, lease_token FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&self.env.iso.pool)
            .await
            .unwrap()
    }

    async fn execute(&self, sql: &str) {
        sqlx::query(sql).execute(&self.env.iso.pool).await.unwrap();
    }

    /// Every save of a new instance key is refused as one made under a version that is no longer
    /// W, so its preparation stays open while the Profile lane goes on.
    async fn refuse_instance_keys(&self) {
        self.execute(
            "CREATE FUNCTION test_refuse_instance_key() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'refused by the test' USING ERRCODE = 'EKW01'; END $$",
        )
        .await;
        self.execute(
            "CREATE TRIGGER test_refuse_instance_key BEFORE INSERT ON instance_signing_keys \
             FOR EACH ROW EXECUTE FUNCTION test_refuse_instance_key()",
        )
        .await;
    }

    async fn accept_instance_keys(&self) {
        self.execute("DROP TRIGGER test_refuse_instance_key ON instance_signing_keys")
            .await;
    }
}

fn held(
    state: &str,
    reason: Option<&str>,
    owner: Option<&str>,
) -> (String, Option<String>, Option<String>) {
    (
        state.to_string(),
        reason.map(str::to_string),
        owner.map(str::to_string),
    )
}

/// 5.4: the first batch and the instance of a bulk rotation wait for their times when the runner
/// loses the file of the write version. Once it is left with the preparation of the second batch
/// and the instance's time, a process that sees W takes the operation at once. The lease is an hour
/// long, so no takeover here is by expiry.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_bulk_runner_without_the_write_version_waiting_for_the_instance_hands_the_next_batch_over(
) {
    let mut w = bulk_world(51, 51, 50).await;
    w.config.lease = time::Duration::hours(1);
    let q = w.env.started(Some(A), None).await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    let second = w.members(op, 2).await;
    assert_eq!((first.len(), second.len()), (50, 1));
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(Some(_))));
    assert_eq!(w.unit_stage(op, "instance", 0).await, "published");
    assert_eq!(w.unit_stage(op, "profile", first[0]).await, "locked");
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");
    let old_instance = w.instance_active_uri().await;

    w.p.ring.set_current(None);
    w.p.observe().await;
    // Only times are waited for and nothing is to be prepared: P goes on holding the operation.
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(Some(_))));
    assert_eq!(w.holding(op).await, held("running", None, Some("w1")));

    // The first batch is due, the instance is not.
    shift_clock(&w.env, 3 * 60).await;
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM key_operations WHERE id = {op} AND lease_owner = 'w1' \
                   AND lease_expires_at > emumet_key_clock()"
            ))
            .await,
        1,
        "the lease of P is still valid"
    );
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "profile", first[0]).await.as_deref(),
        Some("switched")
    );
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");
    assert_eq!(w.reservations().await, 2, "batch 2 and the instance");
    assert_eq!(w.holding(op).await, held("running", None, None));
    let (epoch, _) = w.lease(op).await;

    // The instance's switch that is still ahead is not a stage P can run.
    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    assert_eq!(w.holding(op).await, held("running", None, None));
    assert_eq!(w.lease(op).await, (epoch, None));

    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(
        matches!(outcome, DriveOutcome::Waiting(Some(_))),
        "{outcome:?}"
    );
    assert_eq!(w.holding(op).await, held("running", None, Some("w2")));
    let taken = w.lease(op).await;
    assert_eq!(taken.0, epoch + 1);
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "locked");
    assert_eq!(w.key_rows(second[0]).await, 2, "Q made the new key");
    assert_eq!(w.unit_stage(op, "instance", 0).await, "published");
    assert_eq!(w.instance_active_uri().await, old_instance);

    assert_eq!(w.drive(op).await, DriveOutcome::Lost);
    assert_eq!(w.lease(op).await, taken, "the lease of Q is untouched");
}

/// 5.4: a preparation is left next to a Profile switch. The switch that is still ahead does not let
/// a process without W hold the operation; the one that is due runs without key material. The lease
/// of another process is neither given up nor overwritten.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_preparation_next_to_a_profile_switch_releases_the_lease_until_the_switch_is_due() {
    let mut w = bulk_world(4, 4, 2).await;
    w.config.lease = time::Duration::hours(1);
    w.refuse_instance_keys().await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    let second = w.members(op, 2).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.unit_stage(op, "profile", first[0]).await, "locked");
    assert_eq!(w.unit_stage(op, "instance", 0).await, "pending");
    assert_eq!(w.holding(op).await, held("running", None, Some("w1")));

    // The only process loses the file of W while the switch of batch 1 is ahead.
    w.p.ring.set_current(None);
    w.p.observe().await;
    let missing = held("interrupted", Some("version_missing"), None);
    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    assert_eq!(w.holding(op).await, missing);
    let (epoch, _) = w.lease(op).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    assert_eq!(w.lease(op).await, (epoch, None), "not taken again");

    // The switch is due: it needs no key material, the preparations after it do.
    shift_clock(&w.env, 3 * 60).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(
        w.unit_outcome(op, "profile", first[0]).await.as_deref(),
        Some("switched")
    );
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");
    assert_eq!(w.holding(op).await, missing);

    // A process with W takes over and waits for the switch of batch 2.
    let q = w.env.started(Some(A), None).await;
    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "locked");
    assert_eq!(w.holding(op).await, held("running", None, Some("w2")));
    let taken = w.lease(op).await;
    assert_eq!(w.drive(op).await, DriveOutcome::Waiting(None));
    assert_eq!(w.holding(op).await, held("running", None, Some("w2")));
    assert_eq!(w.lease(op).await, taken, "the lease of Q is untouched");
}

/// 5.4: a preparation is left next to a delivery that is still open. A process without W tries the
/// settlement but does not keep the lease, and the interruption does not come and go on every drive.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_preparation_next_to_an_open_delivery_does_not_keep_the_lease() {
    let mut w = bulk_world(1, 1, 1).await;
    w.config.lease = time::Duration::hours(1);
    let profile = w.profiles[0];
    w.follow_remote(profile, "peer.example").await;
    w.refuse_instance_keys().await;
    let op = w.start(OperationMode::Normal).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.unit_stage(op, "profile", profile).await, "locked");
    assert_eq!(w.unit_stage(op, "instance", 0).await, "pending");
    assert_eq!(w.holding(op).await, held("running", None, Some("w1")));

    w.p.ring.set_current(None);
    w.p.observe().await;
    let missing = held("interrupted", Some("version_missing"), None);
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.holding(op).await, missing);
    w.execute("CREATE TABLE test_state_changes (state TEXT NOT NULL)")
        .await;
    w.execute(
        "CREATE FUNCTION test_log_state() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN INSERT INTO test_state_changes VALUES (NEW.state); RETURN NEW; END $$",
    )
    .await;
    w.execute(
        "CREATE TRIGGER test_log_state AFTER UPDATE ON key_operations FOR EACH ROW \
         WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION test_log_state()",
    )
    .await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.holding(op).await, missing);
    assert_eq!(
        w.env.count("SELECT count(*) FROM test_state_changes").await,
        0
    );

    // A process with W appears: the interruption ends and P still does not keep the lease.
    let q = w.env.started(Some(A), None).await;
    assert!(matches!(w.drive(op).await, DriveOutcome::Waiting(_)));
    assert_eq!(w.holding(op).await, held("running", None, None));
    w.accept_instance_keys().await;
    let outcome = drive_operation(&q, op, "w2", &w.config).await.unwrap();
    assert!(matches!(outcome, DriveOutcome::Waiting(_)), "{outcome:?}");
    assert_eq!(w.unit_stage(op, "instance", 0).await, "published");
    assert_eq!(w.unit_stage(op, "profile", profile).await, "locked");
    assert_eq!(w.holding(op).await, held("running", None, Some("w2")));
}
