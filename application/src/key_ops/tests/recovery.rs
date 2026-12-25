//! The declaration of a lost master key password version and what it ends (E1-0 2.4, 5.3; E1-P
//! DC1 to DC3, NT5; E1-R DE1 to DE3, CT4, NO1, NO2; E1-V Eb; T24, X26, X31).
//!
//! Version 1 is the password A the keys are written under. The process that read A is gone after
//! the loss (its slot is empty and its observation removed); the declaring process reads B.

use super::bulk::{bulk_world, shift_clock, world_on, BulkWorld, A};
use super::reencrypt::B;
use super::support::{Env, TestModule};
use crate::key_ops::recovery::{
    declare_lost, preview_declaration, DeclareConfig, DeclareOutcome, DeclareRequest,
};
use crate::key_ops::reencrypt::{
    preview_resume, resume_with_password, ResumeOutcome, ResumeRequest,
};
use crate::key_ops::rotation::{
    drive_operation, DriveOutcome, RotationConfig, RotationTarget, StartOutcome,
};
use kernel::prelude::entity::{Initiator, MasterKeyVersionId, OperationMode, ProfileId};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn config() -> DeclareConfig {
    DeclareConfig {
        observation_wait: Duration::ZERO,
    }
}

fn lost_v1() -> Vec<MasterKeyVersionId> {
    vec![MasterKeyVersionId::new(1)]
}

impl BulkWorld {
    /// The process that read the lost password is gone: nothing sees it and nothing it recorded
    /// counts any more.
    pub(super) async fn forget(&self, module: &TestModule) {
        module.ring.set_current(None);
        module.ring.set_next(None);
        sqlx::query("DELETE FROM master_key_observations WHERE boot_id = $1")
            .bind(module.key_runtime.boot_id())
            .execute(&self.env.iso.pool)
            .await
            .unwrap();
    }

    pub(super) async fn declare(&self, module: &TestModule) -> DeclareOutcome {
        let preview = preview_declaration(module, &lost_v1())
            .await
            .unwrap()
            .expect("the declaration can be previewed");
        declare_lost(
            module,
            &DeclareRequest {
                lost: lost_v1(),
                new_salt: preview.new_salt.clone(),
                expected_digest: preview.digest,
                initiator: Initiator::Test,
                reason: "lost".to_string(),
            },
            &config(),
        )
        .await
        .unwrap()
    }

    pub(super) async fn operation_row(&self, op: i64) -> (String, Option<String>, Option<i64>) {
        sqlx::query_as(
            "SELECT state, completion, ended_by_operation_id FROM key_operations WHERE id = $1",
        )
        .bind(op)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap()
    }

    pub(super) async fn erased_revoked(&self, profile: i64) -> i64 {
        self.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {profile} \
                 AND activated_at IS NULL AND revoked_at IS NOT NULL \
                 AND encrypted_private_key IS NULL"
            ))
            .await
    }

    pub(super) async fn unactivated(&self, profile: i64) -> i64 {
        self.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {profile} \
                 AND activated_at IS NULL AND revoked_at IS NULL"
            ))
            .await
    }

    pub(super) async fn marked_keys(&self, reason: &str) -> i64 {
        self.env
            .count(&format!(
                "SELECT (SELECT count(*) FROM profile_signing_keys WHERE undecryptable_reason = '{reason}') \
                      + (SELECT count(*) FROM instance_signing_keys WHERE undecryptable_reason = '{reason}')"
            ))
            .await
    }
}

fn recovery_id(outcome: DeclareOutcome) -> i64 {
    match outcome {
        DeclareOutcome::Declared {
            recovery_operation_id,
        } => recovery_operation_id,
        other => panic!("the declaration was refused: {other:?}"),
    }
}

/// Keys under version 1 and a process `q` that reads only B.
async fn lost_world(count: usize) -> (BulkWorld, TestModule, TestModule) {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let w = world_on(env, p.clone(), count, count, 2).await;
    let q = w.env.started(Some(B), None).await;
    (w, p, q)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_declaration_is_refused_while_a_live_process_still_sees_the_lost_version() {
    let (w, p, q) = lost_world(2).await;
    p.observe().await;
    let preview = preview_declaration(&q, &lost_v1()).await.unwrap().unwrap();
    let outcome = declare_lost(
        &q,
        &DeclareRequest {
            lost: lost_v1(),
            new_salt: preview.new_salt,
            expected_digest: preview.digest,
            initiator: Initiator::Test,
            reason: "lost".to_string(),
        },
        &config(),
    )
    .await
    .unwrap();
    // The process p has not observed since the request: its result is old, which refuses first.
    assert!(
        matches!(&outcome, DeclareOutcome::PreconditionFailed(reason)
            if reason == "observation_pending" || reason == "lost_version_visible"),
        "{outcome:?}"
    );
    assert_eq!(w.marked_keys("version_lost").await, 0);
    assert_eq!(w.env.write_version().await, Some(1));
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions WHERE state = 'lost'")
            .await,
        0
    );
    // The version that does not exist is refused at the preview.
    assert!(preview_declaration(&q, &[MasterKeyVersionId::new(9)])
        .await
        .unwrap()
        .is_err());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_stale_digest_changes_nothing() {
    let (w, p, q) = lost_world(2).await;
    w.forget(&p).await;
    let preview = preview_declaration(&q, &lost_v1()).await.unwrap().unwrap();
    // A new key appears after the confirmation.
    let (_extra, _) = w.env.seed_profile(&q).await;
    sqlx::query("UPDATE master_key_state SET gen = gen + 1")
        .execute(&w.env.iso.pool)
        .await
        .unwrap();
    let outcome = declare_lost(
        &q,
        &DeclareRequest {
            lost: lost_v1(),
            new_salt: preview.new_salt,
            expected_digest: preview.digest,
            initiator: Initiator::Test,
            reason: "lost".to_string(),
        },
        &config(),
    )
    .await
    .unwrap();
    assert_eq!(outcome, DeclareOutcome::StateChanged);
    assert_eq!(w.marked_keys("version_lost").await, 0);
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions")
            .await,
        1
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE kind = 'loss_declared'")
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn without_a_re_encryption_a_declaration_makes_one_that_rebuilds_every_key_and_ends() {
    let (w, p, q) = lost_world(2).await;
    w.forget(&p).await;
    let before: Vec<String> = vec![
        w.active_uri(w.profiles[0]).await,
        w.active_uri(w.profiles[1]).await,
        w.instance_active_uri().await,
    ];
    let preview = preview_declaration(&q, &lost_v1()).await.unwrap().unwrap();
    assert_eq!(preview.marked_keys, 3);
    assert_eq!(preview.takes_over, None);
    let op = recovery_id(w.declare(&q).await);

    // E1-0 2.4: L is lost, N is the write version, every active key under L carries the mark.
    let versions: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, state FROM master_key_versions ORDER BY id")
            .fetch_all(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        versions,
        vec![(1, "lost".to_string()), (2, "live".to_string())]
    );
    assert_eq!(w.env.write_version().await, Some(2));
    assert_eq!(w.marked_keys("version_lost").await, 3);
    let (state, phase, lease): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT state, phase, lease_token FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), phase.as_deref(), lease),
        ("running", Some("recovery"), None)
    );
    assert_eq!(w.env.open_notifications("key_lost_declared").await.len(), 1);
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE kind = 'loss_declared'")
            .await,
        1
    );

    // The recovery operation is `broken` until the marked keys are rebuilt (R4); it takes them as
    // requests and ends when every key is replaced.
    q.observe().await;
    for _ in 0..3 {
        drive_operation(&q, op, "w2", &w.config).await.unwrap();
        q.observe().await;
    }
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("broken".to_string()))
    );
    let mut keys = Vec::new();
    for profile in &w.profiles {
        keys.push(w.profile_key(*profile).await);
    }
    keys.push(w.instance_key().await);
    assert!(matches!(
        w.request_rebuild(&q, &keys).await,
        StartOutcome::Requested { .. }
    ));
    w.drive_to_end(&[&q], op).await;
    assert_eq!(
        w.env
            .count(
                "SELECT (SELECT count(*) FROM profile_signing_keys WHERE undecryptable_reason IS NOT NULL AND revoked_at IS NULL) \
                      + (SELECT count(*) FROM instance_signing_keys WHERE undecryptable_reason IS NOT NULL AND revoked_at IS NULL)"
            )
            .await,
        0,
        "no key that is still in use carries a mark"
    );
    assert_ne!(w.active_uri(w.profiles[0]).await, before[0]);
    assert_ne!(w.active_uri(w.profiles[1]).await, before[1]);
    assert_eq!(
        w.env
            .count(
                "SELECT count(*) FROM profile_signing_keys WHERE pw_version = 1 AND encrypted_private_key IS NOT NULL"
            )
            .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_running_re_encryption_carries_on_as_the_recovery_operation_under_its_own_id() {
    let env = Env::new().await;
    let p = env.started(Some(A), Some(B)).await;
    let w = world_on(env, p.clone(), 2, 2, 2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    // A runner holds the lease when the version is lost.
    sqlx::query(
        "UPDATE key_operations SET lease_owner = 'old', lease_token = 'old', \
           lease_expires_at = now() + interval '30 seconds', lease_epoch = lease_epoch + 1 \
         WHERE id = $1",
    )
    .bind(op)
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let epoch = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    w.forget(&p).await;
    let q = w.env.started(Some(B), None).await;
    let preview = preview_declaration(&q, &lost_v1()).await.unwrap().unwrap();
    assert_eq!(preview.takes_over, Some(op));
    assert_eq!(
        preview.new_version,
        Some(2),
        "B is the version that is written"
    );
    assert_eq!(recovery_id(w.declare(&q).await), op);

    let (phase, lease): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT phase, lease_token FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!((phase.as_deref(), lease), (Some("recovery"), None));
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT lease_epoch FROM key_operations WHERE id = {op}"
            ))
            .await,
        epoch + 1,
        "the runner of the old lease is shut out"
    );
    assert_eq!(w.marked_keys("version_lost").await, 3);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_rotation_that_waits_for_its_updates_is_ended_with_the_counts_of_that_moment() {
    let (w, p, q) = lost_world(2).await;
    // Profile 0 has ten followers; three of the Updates arrive before the declaration.
    for index in 0..10 {
        w.follow_remote(w.profiles[0], &format!("peer{index}.example"))
            .await;
    }
    let outcome = w
        .single(
            &p,
            RotationTarget::Profile(ProfileId::new(w.profiles[0])),
            OperationMode::Normal,
        )
        .await;
    let StartOutcome::Started { operation_id: op } = outcome else {
        panic!("not started: {outcome:?}");
    };
    assert!(matches!(
        drive_operation(&p, op, "w1", &w.config).await.unwrap(),
        DriveOutcome::Waiting(_)
    ));
    assert_eq!(w.locked().await, 1);
    assert_eq!(w.updates().await.len(), 10);
    sqlx::query(
        "UPDATE profile_delivery_jobs SET state = 'delivered', delivered_at = now() \
         WHERE id IN (SELECT id FROM profile_delivery_jobs WHERE activity_type = 'Update' \
                      ORDER BY id LIMIT 3)",
    )
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let gen = w.gen("profile", w.profiles[0]).await;
    w.forget(&p).await;
    let recovery = recovery_id(w.declare(&q).await);

    // The rotation ended with the recovery operation (it did not finish by itself).
    assert_eq!(
        w.operation_row(op).await,
        (
            "completed".to_string(),
            Some("ended_by_recovery".to_string()),
            Some(recovery)
        )
    );
    assert_eq!(w.locked().await, 0, "the lock is released");
    assert_eq!(w.reservations().await, 0);
    assert_eq!(
        w.gen("profile", w.profiles[0]).await,
        gen + 1,
        "the release is a change of the generation"
    );
    assert_eq!(
        w.unit_outcome(op, "profile", w.profiles[0])
            .await
            .as_deref(),
        Some("operation_ended")
    );
    // The new key was never activated: it is revoked and erased.
    assert_eq!(w.erased_revoked(w.profiles[0]).await, 1);
    // The Updates: 3 delivered, 7 cut off as `operation_ended`.
    let cancelled: Vec<(String,)> = sqlx::query_as(
        "SELECT reason FROM key_delivery_outcomes WHERE outcome = 'cancelled' ORDER BY id",
    )
    .fetch_all(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(cancelled.len(), 7);
    assert!(cancelled
        .iter()
        .all(|(reason,)| reason == "operation_ended"));
    // NO1 and NO2: one notification, and the end row carries the counts that were fixed.
    let notes = w.env.open_notifications("key_rotation_finished").await;
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].1, "ended_by_recovery");
    let (reason, detail): (String, serde_json::Value) = sqlx::query_as(
        "SELECT reason, detail FROM key_events WHERE kind = 'rotation_finished' AND operation_id = $1",
    )
    .bind(op)
    .fetch_one(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(reason, "ended_by_recovery");
    let text = detail.to_string();
    assert!(text.contains("\"delivered\":3"), "{text}");
    assert!(text.contains("\"operation_ended\":7"), "{text}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_bulk_rotation_keeps_the_units_that_ended_and_ends_the_rest() {
    let env = Env::new().await;
    let p = env.started(Some(A), None).await;
    let w = world_on(env, p.clone(), 3, 3, 2).await;
    let q = w.env.started(Some(B), None).await;
    let op = w.start(OperationMode::Normal).await;
    let first = w.members(op, 1).await;
    w.follow_remote(first[0], "peer.example").await;
    assert!(matches!(
        drive_operation(&p, op, "w1", &w.config).await.unwrap(),
        DriveOutcome::Waiting(_)
    ));
    // The instance has switched after its pre-publication, batch 1 is locked, batch 2 waits.
    shift_clock(&w.env, 16 * 60).await;
    assert!(matches!(
        drive_operation(&p, op, "w1", &w.config).await.unwrap(),
        DriveOutcome::Waiting(_)
    ));
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("switched")
    );
    let instance_switched = w.instance_active_uri().await;
    let second = w.members(op, 2).await;
    assert_eq!(w.unit_stage(op, "profile", second[0]).await, "pending");
    w.forget(&p).await;
    let recovery = recovery_id(w.declare(&q).await);

    // DE2: an ended unit is not touched, locked and not yet started ones end with the operation.
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("switched")
    );
    assert_eq!(w.instance_active_uri().await, instance_switched);
    for profile in first.iter().chain(second.iter()) {
        assert_eq!(
            w.unit_outcome(op, "profile", *profile).await.as_deref(),
            Some("operation_ended"),
            "profile {profile}"
        );
    }
    assert_eq!(
        w.operation_row(op).await,
        (
            "completed".to_string(),
            Some("ended_by_recovery".to_string()),
            Some(recovery)
        )
    );
    assert_eq!(w.locked().await, 0);
    assert_eq!(w.reservations().await, 0);
    // What was prepared and never activated does not stay as a usable key.
    for profile in &w.profiles {
        assert_eq!(w.unactivated(*profile).await, 0, "profile {profile}");
    }
    assert_eq!(
        w.env
            .open_notifications("key_rotation_finished")
            .await
            .len(),
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_mark_before_the_declaration_decides_the_count_of_its_unit_but_not_of_the_others() {
    let (w, p, q) = lost_world(2).await;
    for profile in &w.profiles {
        w.follow_remote(*profile, "peer.example").await;
    }
    let op = w.start(OperationMode::Normal).await;
    assert!(matches!(
        drive_operation(&p, op, "w1", &w.config).await.unwrap(),
        DriveOutcome::Waiting(_)
    ));
    assert_eq!(w.locked().await, 2);
    // The old key of one Profile is found broken while the other one is untouched.
    w.mark_profile_key(w.profiles[0]).await;
    shift_clock(&w.env, 10 * 60).await;
    w.forget(&p).await;
    let _ = recovery_id(w.declare(&q).await);
    let reasons: Vec<(i64, String)> = sqlx::query_as(
        "SELECT u.owner_id, o.reason FROM key_delivery_outcomes o \
         JOIN key_rotation_units u ON u.id = o.unit_id \
         WHERE o.outcome = 'cancelled' AND u.operation_id = $1 ORDER BY u.owner_id",
    )
    .bind(op)
    .fetch_all(&w.env.iso.pool)
    .await
    .unwrap();
    let reason_of = |profile: i64| {
        reasons
            .iter()
            .find(|(owner, _)| *owner == profile)
            .map(|(_, reason)| reason.clone())
    };
    assert_eq!(reason_of(w.profiles[0]).as_deref(), Some("key_marked"));
    assert_eq!(reason_of(w.profiles[1]).as_deref(), Some("operation_ended"));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_declaration_does_not_end_an_operation_that_has_nothing_to_do_with_rotation() {
    let w = bulk_world(1, 1, 50).await;
    let outcome = w
        .single(&w.p, RotationTarget::Instance, OperationMode::Immediate)
        .await;
    assert!(matches!(outcome, StartOutcome::Started { .. }));
    let q = w.env.started(Some(B), None).await;
    w.forget(&w.p).await;
    let recovery = recovery_id(w.declare(&q).await);
    assert!(recovery > 0);
    assert_eq!(
        w.env
            .count(
                "SELECT count(*) FROM key_operations WHERE state <> 'completed' AND kind <> 'reencrypt'"
            )
            .await,
        0,
        "only the recovery operation is left"
    );
}

/// A re-encryption that waits for version 1 (`from_missing`) with nobody left who reads it, and the
/// process `only_b` that reads the write version B alone: both C-25 and the declaration of loss
/// can be asked of it.
async fn from_missing_world() -> (BulkWorld, TestModule, i64) {
    let env = Env::new().await;
    let p = env.started(Some(A), Some(B)).await;
    let w = world_on(env, p.clone(), 2, 2, 2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let only_b = w.env.started(Some(B), None).await;
    p.ring.set_current(None);
    p.ring.set_next(None);
    p.observe().await;
    only_b.observe().await;
    let worker = only_b.key_runtime.worker_id().to_string();
    assert_eq!(
        w.drive_on(&only_b, op, &worker).await,
        DriveOutcome::Waiting(None)
    );
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("from_missing".to_string()))
    );
    w.forget(&p).await;
    (w, only_b, op)
}

async fn resume_request(module: &TestModule, op: i64, digest: String) -> ResumeOutcome {
    resume_with_password(
        module,
        &ResumeRequest {
            operation_id: op,
            password: Zeroizing::new(A.to_vec()),
            expected_digest: digest,
            initiator: Initiator::Test,
        },
        &RotationConfig::default(),
    )
    .await
    .unwrap()
}

/// X12 (C-25 first): the resume that was accepted holds version 1 for its lease, so the
/// declaration that comes after it is refused and nothing of the loss is written.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x12_a_c25_resume_that_comes_first_wins_and_the_declaration_is_refused() {
    let (w, only_b, op) = from_missing_world().await;
    let preview = preview_resume(&only_b, op).await.unwrap().unwrap();
    let outcome = resume_request(&only_b, op, preview.digest).await;
    assert!(
        matches!(outcome, ResumeOutcome::Accepted { version: 1, .. }),
        "{outcome:?}"
    );

    let declared = w.declare(&only_b).await;
    assert_eq!(
        declared,
        DeclareOutcome::PreconditionFailed("held_by_lease".to_string())
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions WHERE state = 'lost'")
            .await,
        0
    );
    assert_eq!(w.marked_keys("version_lost").await, 0);
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE kind = 'loss_declared'")
            .await,
        0
    );
    let (state, phase): (String, Option<String>) =
        sqlx::query_as("SELECT state, phase FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), phase.as_deref()),
        ("running", Some("reencrypting"))
    );
    let held: serde_json::Value =
        sqlx::query_scalar("SELECT held_versions FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(held.as_array().map(Vec::len), Some(1));
}

/// X12 (declaration first): the declaration ends the wait for version 1 by taking the operation over
/// as the recovery operation, so a C-25 resume that was asked for before is refused and holds
/// nothing.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x12_a_declaration_that_comes_first_wins_and_the_c25_resume_is_refused() {
    let (w, only_b, op) = from_missing_world().await;
    let preview = preview_resume(&only_b, op).await.unwrap().unwrap();
    assert_eq!(recovery_id(w.declare(&only_b).await), op);

    let outcome = resume_request(&only_b, op, preview.digest).await;
    assert!(
        matches!(
            outcome,
            ResumeOutcome::StateChanged | ResumeOutcome::PreconditionFailed(_)
        ),
        "{outcome:?}"
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions WHERE state = 'lost'")
            .await,
        1
    );
    let held: serde_json::Value =
        sqlx::query_scalar("SELECT held_versions FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(held.as_array().map(Vec::len), Some(0));
    assert!(only_b
        .key_runtime
        .held_password(op, w_epoch(&w, op).await, 1)
        .is_none());
    let phase: Option<String> =
        sqlx::query_scalar("SELECT phase FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(phase.as_deref(), Some("recovery"));
}

async fn w_epoch(w: &BulkWorld, op: i64) -> i64 {
    w.env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await
}

/// The backend that waits for the lock of backend `blocker`.
async fn waiting_for(pool: &sqlx::PgPool, blocker: i32) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let waiting: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity \
             WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1",
        )
        .bind(blocker)
        .fetch_optional(pool)
        .await
        .unwrap();
        if let Some(pid) = waiting {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "nothing waits for backend {blocker}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// X16: once the declaration holds the state row (5) it takes no owner row (3) and no key row (4)
/// that it did not take before. A concurrent transaction that holds the owner row and the key row
/// of a Profile outside the declaration (its active key is under the version that is not lost) and
/// then asks for the state row waits for the declaration, and both end: there is no lock cycle.
///
/// The order is fixed with real transactions: the declaration is stopped on the notification it
/// writes last (another transaction holds the same row), after (5); only then the other transaction
/// asks for (5).
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x16_a_declaration_takes_no_owner_or_key_lock_after_it_holds_the_state_row() {
    let env = Env::new().await;
    let p = env.started(Some(A), Some(B)).await;
    let w = world_on(env, p.clone(), 2, 2, 2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let q = w.env.started(Some(B), None).await;
    p.ring.set_current(None);
    p.ring.set_next(None);
    p.observe().await;
    q.observe().await;
    // Profile 1 gets a key under B (an emergency rotation by the process that reads B).
    let StartOutcome::Started {
        operation_id: emergency,
    } = w
        .single(
            &q,
            RotationTarget::Profile(ProfileId::new(w.profiles[1])),
            OperationMode::Immediate,
        )
        .await
    else {
        panic!("the emergency rotation did not start");
    };
    assert_eq!(
        drive_operation(&q, emergency, q.key_runtime.worker_id(), &w.config)
            .await
            .unwrap(),
        DriveOutcome::Finished
    );
    w.forget(&p).await;
    q.observe().await;
    let profile = w.profiles[1];
    let key_id: i64 = sqlx::query_scalar(
        "SELECT id FROM profile_signing_keys WHERE profile_id = $1 AND pw_version = 2 \
           AND activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
    )
    .bind(profile)
    .fetch_one(&w.env.iso.pool)
    .await
    .unwrap();

    let pool = &w.env.iso.pool;
    let preview = preview_declaration(&q, &lost_v1()).await.unwrap().unwrap();
    let gen = w.env.count("SELECT gen FROM master_key_state").await;
    // The row the declaration writes last: another transaction has it, so the declaration stops
    // there, after it took (1) to (5).
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO key_notifications (kind, target, reason) VALUES ('key_lost_declared', $1, 'gate')")
        .bind(format!("{op}:{}", gen + 1))
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    // The other transaction holds (3) and (4) of Profile 1 and has not asked for (5).
    let mut holder = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM key_owner_state WHERE owner_kind = 'profile' AND owner_id = $1 FOR UPDATE",
    )
    .bind(profile)
    .execute(&mut *holder)
    .await
    .unwrap();
    sqlx::query("SELECT 1 FROM profile_signing_keys WHERE id = $1 FOR UPDATE")
        .bind(key_id)
        .execute(&mut *holder)
        .await
        .unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();

    let declaring = {
        let q = q.clone();
        let request = DeclareRequest {
            lost: lost_v1(),
            new_salt: preview.new_salt.clone(),
            expected_digest: preview.digest.clone(),
            initiator: Initiator::Test,
            reason: "x16".to_string(),
        };
        tokio::spawn(async move { declare_lost(&q, &request, &config()).await })
    };
    let declaring_pid = waiting_for(pool, gate_pid).await;
    // The declaration holds (5) now. The other transaction asks for it and waits for the
    // declaration, not the other way round.
    let holding = tokio::spawn(async move {
        sqlx::query("SELECT 1 FROM master_key_state FOR SHARE")
            .execute(&mut *holder)
            .await?;
        holder.commit().await
    });
    assert_eq!(waiting_for(pool, declaring_pid).await, holder_pid);

    gate.rollback().await.unwrap();
    let outcome = declaring.await.unwrap().unwrap();
    assert_eq!(recovery_id(outcome), op);
    holding
        .await
        .unwrap()
        .expect("the other transaction was not a deadlock victim");
    // Profile 0 and the instance carry the mark; the key of Profile 1 is under B and is not touched.
    assert_eq!(w.marked_keys("version_lost").await, 2);
}
