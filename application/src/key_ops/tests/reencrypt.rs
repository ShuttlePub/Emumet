//! The re-encryption of C-21, the resume of C-25 and the rebuild requests of R4 (E1-P F3, RE1 to
//! RE5, RB1; E1-0 1.3, 2.2, 5.2, 5.4, 6; E1-V Eb, Ec, T11, T12, T13, T17).
//!
//! Every process is a [`TestModule`] with its own password slots on the shared database. A process
//! only sees a version after it observed once more (O1): the tests call `observe` where the engine
//! would on a change of the generation.

use super::bulk::{world_on, BulkWorld, A};
use super::support::{Env, TestModule};
use crate::key_ops::reencrypt::health::key_health;
use crate::key_ops::reencrypt::runner::{acquire, convert_round};
use crate::key_ops::reencrypt::{
    preview_reencrypt, preview_resume, resume_with_password, start_reencrypt, ReencryptStart,
    ResumeOutcome, ResumeRequest, StartReencrypt,
};
use crate::key_ops::rotation::rebuild::{
    preview_rebuild, start_rebuild, RebuildItem, StartRebuildRequest,
};
use crate::key_ops::rotation::runner::Step;
use crate::key_ops::rotation::worker::spawn_rotation_worker;
use crate::key_ops::rotation::{drive_operation, DriveOutcome, RotationTarget, StartOutcome};
use crate::profile_signing_key::EnsureProfileSigningKeysUseCase;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{DependOnKeyOpsRepository, KeyOpsRepository, LockMode};
use kernel::prelude::entity::{Initiator, KeyOwner, KeyRef, Operation, OperationMode, ProfileId};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(super) const B: &[u8] = b"password-b";
pub(super) const C: &[u8] = b"password-c";

fn pw(password: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(password.to_vec())
}

impl BulkWorld {
    pub(super) async fn start_reencrypt_with(
        &self,
        module: &TestModule,
        password: &[u8],
    ) -> ReencryptStart {
        let password = pw(password);
        let preview = match preview_reencrypt(module, &password).await.unwrap() {
            Ok(preview) => preview,
            Err(refusal) => return refusal.into(),
        };
        start_reencrypt(
            module,
            &StartReencrypt {
                password,
                expected_digest: preview.digest,
                initiator: Initiator::Test,
                reason: "reencrypt".to_string(),
            },
        )
        .await
        .unwrap()
    }

    pub(super) async fn start_reencrypt_op(&self, module: &TestModule, password: &[u8]) -> i64 {
        match self.start_reencrypt_with(module, password).await {
            ReencryptStart::Started { operation_id, .. } => operation_id,
            other => panic!("the re-encryption did not start: {other:?}"),
        }
    }

    pub(super) async fn drive_on(
        &self,
        module: &TestModule,
        op: i64,
        worker: &str,
    ) -> DriveOutcome {
        drive_operation(module, op, worker, &self.config)
            .await
            .unwrap()
    }

    /// Drives until the operation ends. The observation of the process after each pass stands for
    /// the periodic observation of the engine. Every process runs under its own worker name, the
    /// one its rotation loop and its C-25 lease use.
    pub(super) async fn drive_to_end(&self, modules: &[&TestModule], op: i64) {
        for _ in 0..12 {
            for module in modules {
                module.observe().await;
            }
            for module in modules {
                let worker = module.key_runtime.worker_id().to_string();
                if self.drive_on(module, op, &worker).await == DriveOutcome::Finished {
                    return;
                }
            }
        }
        let health = key_health(modules[0]).await.unwrap();
        panic!(
            "the operation {op} did not finish: {:?} {}",
            self.operation_state(op).await,
            serde_json::to_string(&health).unwrap()
        );
    }

    pub(super) async fn operation_state(&self, op: i64) -> (String, Option<String>) {
        sqlx::query_as("SELECT state, interrupt_reason FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&self.env.iso.pool)
            .await
            .unwrap()
    }

    pub(super) async fn rows_under(&self, version: i64) -> i64 {
        self.env
            .count(&format!(
                "SELECT (SELECT count(*) FROM profile_signing_keys WHERE pw_version = {version} \
                          AND encrypted_private_key IS NOT NULL) \
                      + (SELECT count(*) FROM instance_signing_keys WHERE pw_version = {version} \
                          AND encrypted_private_key IS NOT NULL)"
            ))
            .await
    }

    pub(super) async fn profile_key(&self, profile: i64) -> KeyRef {
        let id: i64 = sqlx::query_scalar(
            "SELECT id FROM profile_signing_keys \
             WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL \
               AND revoked_at IS NULL",
        )
        .bind(profile)
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap();
        KeyRef::from_text(&KeyOwner::Profile(ProfileId::new(profile)), &id.to_string()).unwrap()
    }

    pub(super) async fn instance_key(&self) -> KeyRef {
        let id: String = sqlx::query_scalar(
            "SELECT id FROM instance_signing_keys \
             WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
        )
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap();
        KeyRef::from_text(&KeyOwner::Instance, &id).unwrap()
    }

    pub(super) async fn request_rebuild(
        &self,
        module: &TestModule,
        keys: &[KeyRef],
    ) -> StartOutcome {
        let preview = preview_rebuild(module, keys, &self.config).await.unwrap();
        start_rebuild(
            module,
            &StartRebuildRequest {
                items: keys
                    .iter()
                    .zip(&preview.items)
                    .map(|(key, item)| RebuildItem {
                        key: key.clone(),
                        planned_opaque: item.planned_opaque.clone(),
                    })
                    .collect(),
                initiator: Initiator::Test,
                reason: "rebuild".to_string(),
                expected_digest: preview.digest,
            },
            &self.config,
        )
        .await
        .unwrap()
    }
}

/// A world with `count` Profiles (and the instance) whose keys are under version 1 (A), and one
/// process that reads A and B.
async fn world(count: usize) -> (BulkWorld, TestModule) {
    let env = Env::new().await;
    let p = env.started(Some(A), Some(B)).await;
    let w = world_on(env, p.clone(), count, count, 50).await;
    (w, p)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_password_of_the_next_slot_is_checked_before_anything_is_written() {
    let (w, p) = world(2).await;
    // Not the password of the slot.
    let refused = w.start_reencrypt_with(&p, C).await;
    assert_eq!(refused, ReencryptStart::PasswordMismatch);
    // The password of an existing version.
    let q = w.env.started(Some(A), Some(A)).await;
    assert_eq!(
        w.start_reencrypt_with(&q, A).await,
        ReencryptStart::PreconditionFailed("version_reused".to_string())
    );
    // A process without a next slot.
    let r = w.env.started(Some(A), None).await;
    assert_eq!(
        w.start_reencrypt_with(&r, B).await,
        ReencryptStart::PreconditionFailed("next_absent".to_string())
    );
    assert_eq!(w.env.write_version().await, Some(1));
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operations WHERE kind = 'reencrypt'")
            .await,
        0
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_save_after_the_preview_makes_the_start_a_state_changed_and_changes_nothing() {
    let (w, p) = world(2).await;
    let password = pw(B);
    let preview = preview_reencrypt(&p, &password).await.unwrap().unwrap();
    assert_eq!(preview.rows, 3, "two Profile keys and the instance key");
    assert_eq!(preview.versions.len(), 1);
    assert_eq!(preview.versions[0].version, 1);
    assert_eq!(preview.versions[0].unmarked, 3);
    // A new Profile and its key appear after the confirmation.
    let (extra, _) = w.env.seed_profile(&p).await;
    let _ = extra;
    p.ensure_profile_signing_keys().await.unwrap();
    let outcome = start_reencrypt(
        &p,
        &StartReencrypt {
            password,
            expected_digest: preview.digest,
            initiator: Initiator::Test,
            reason: "late".to_string(),
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome, ReencryptStart::StateChanged);
    assert_eq!(w.env.write_version().await, Some(1));
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM master_key_versions")
            .await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn every_key_is_converted_and_the_operation_is_done_only_after_every_process_saw_the_new_version(
) {
    let (w, p) = world(3).await;
    let before: Vec<(i64, i64)> =
        sqlx::query_as("SELECT id, revision FROM profile_signing_keys ORDER BY id")
            .fetch_all(&w.env.iso.pool)
            .await
            .unwrap();
    let op = w.start_reencrypt_op(&p, B).await;
    assert_eq!(w.env.write_version().await, Some(2));
    assert_eq!(w.rows_under(1).await, 4);
    // A second process that reads both passwords takes part in the confirmation.
    let q = w.env.started(Some(A), Some(B)).await;
    w.drive_to_end(&[&p, &q], op).await;

    assert_eq!(w.rows_under(1).await, 0);
    assert_eq!(w.rows_under(2).await, 4);
    let after: Vec<(i64, i64)> =
        sqlx::query_as("SELECT id, revision FROM profile_signing_keys ORDER BY id")
            .fetch_all(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        before, after,
        "a re-encryption does not change the revision"
    );
    let (state, _) = w.operation_state(op).await;
    assert_eq!(state, "completed");
    // C0-P2 / Q2 of S5: only the end row of the audit, no notification of a rotation.
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE kind = 'reencrypt_finished'")
            .await,
        1
    );
    assert!(w
        .env
        .open_notifications("key_rotation_finished")
        .await
        .is_empty());
    assert_eq!(w.reservations().await, 0, "nothing stays reserved");
    // A process that only has the new password signs with every key.
    let only_b = w.env.started(Some(B), None).await;
    for profile in &w.profiles {
        assert!(super::degraded::why(
            &only_b,
            &crate::key_ops::signing::SigningOwner::Profile(ProfileId::new(*profile))
        )
        .await
        .is_none());
    }
    assert!(
        super::degraded::why(&only_b, &crate::key_ops::signing::SigningOwner::Instance)
            .await
            .is_none()
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_second_primary_operation_is_busy_and_does_not_move_the_write_version() {
    let (w, p) = world(1).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let gen = w.env.count("SELECT gen FROM master_key_state").await;
    // Type c: a re-encryption is running, so C-21 again is R5 `Busy` and nothing moves.
    let q = w.env.started(Some(A), Some(C)).await;
    let outcome = w.start_reencrypt_with(&q, C).await;
    assert!(matches!(outcome, ReencryptStart::Busy(ref info) if info.holder == op));
    assert_eq!(w.env.write_version().await, Some(2));
    assert_eq!(w.env.count("SELECT gen FROM master_key_state").await, gen);
    // A rotation is busy the same way.
    let outcome = w
        .single(
            &p,
            crate::key_ops::rotation::RotationTarget::Instance,
            kernel::prelude::entity::OperationMode::Normal,
        )
        .await;
    assert!(matches!(outcome, StartOutcome::Busy(_)), "{outcome:?}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn nobody_who_sees_the_write_version_interrupts_it_as_next_missing_and_it_goes_on_by_itself()
{
    let (w, p) = world(2).await;
    // The process that starts it cannot see B afterwards (its slot is gone).
    let op = w.start_reencrypt_op(&p, B).await;
    p.ring.set_next(None);
    p.observe().await;
    assert_eq!(
        w.drive_on(&p, op, "w1").await,
        DriveOutcome::Waiting(None),
        "no process that sees the write version"
    );
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("next_missing".to_string()))
    );
    assert_eq!(
        w.reservations().await,
        0,
        "an interrupted operation holds no item"
    );
    // The slot is back: the operation runs again without a request.
    p.ring.set_next(Some(B.to_vec()));
    w.drive_to_end(&[&p], op).await;
    assert_eq!(w.rows_under(2).await, 3);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn rows_that_only_a_process_without_the_write_version_can_read_are_from_missing_until_c25() {
    let (w, p) = world(2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    // Only a process with B alone is left: it reads the write version but not version 1.
    let only_b = w.env.started(Some(B), None).await;
    p.ring.set_current(None);
    p.ring.set_next(None);
    p.observe().await;
    only_b.observe().await;
    assert_eq!(
        w.drive_on(&only_b, op, "w2").await,
        DriveOutcome::Waiting(None)
    );
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("from_missing".to_string()))
    );
    let health = key_health(&only_b).await.unwrap();
    assert_eq!(
        health.operations[0].interrupt_reason.as_deref(),
        Some("from_missing")
    );

    // P is gone for good. C-25: the old password is given to the process that sees B; a wrong one
    // is refused.
    w.forget(&p).await;
    let preview = preview_resume(&only_b, op).await.unwrap().unwrap();
    assert_eq!(preview.needed_versions, vec![1]);
    let refused = resume_with_password(
        &only_b,
        &ResumeRequest {
            operation_id: op,
            password: pw(C),
            expected_digest: preview.digest.clone(),
            initiator: Initiator::Test,
        },
        &w.config,
    )
    .await
    .unwrap();
    assert_eq!(refused, ResumeOutcome::PasswordMismatch);
    let accepted = resume_with_password(
        &only_b,
        &ResumeRequest {
            operation_id: op,
            password: pw(A),
            expected_digest: preview.digest,
            initiator: Initiator::Test,
        },
        &w.config,
    )
    .await
    .unwrap();
    let ResumeOutcome::Accepted {
        version: 1,
        lease_epoch,
    } = accepted
    else {
        panic!("not accepted: {accepted:?}");
    };
    assert!(only_b
        .key_runtime
        .held_password(op, lease_epoch, 1)
        .is_some());
    w.drive_to_end(&[&only_b], op).await;
    assert!(
        only_b
            .key_runtime
            .held_password(op, lease_epoch, 1)
            .is_none(),
        "the value lives only as long as the lease"
    );
    assert_eq!(w.rows_under(2).await, 3);
    assert_eq!(w.rows_under(1).await, 0);
    // The password was held in memory only, for the lease: nothing of it is stored.
    let held: serde_json::Value =
        sqlx::query_scalar("SELECT held_versions FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert!(!held.to_string().contains("password"));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn c25_is_not_accepted_unless_the_operation_waits_for_an_old_version() {
    let (w, p) = world(1).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let preview = preview_resume(&p, op).await.unwrap().unwrap();
    let outcome = resume_with_password(
        &p,
        &ResumeRequest {
            operation_id: op,
            password: pw(A),
            expected_digest: preview.digest,
            initiator: Initiator::Test,
        },
        &w.config,
    )
    .await
    .unwrap();
    assert_eq!(
        outcome,
        ResumeOutcome::PreconditionFailed("not_from_missing".to_string())
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn marked_rows_are_broken_until_a_rebuild_is_accepted_as_a_request_and_done() {
    let (w, p) = world(2).await;
    w.mark_profile_key(w.profiles[0]).await;
    let old = w.active_uri(w.profiles[0]).await;
    let op = w.start_reencrypt_op(&p, B).await;
    // The unmarked rows are converted, the marked one cannot be: `broken`.
    for _ in 0..4 {
        p.observe().await;
        w.drive_on(&p, op, "w1").await;
    }
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("broken".to_string()))
    );
    assert_eq!(w.rows_under(1).await, 1);

    // R4: the rebuild is accepted as a request of the re-encryption, in spite of its interruption.
    let key = w.profile_key(w.profiles[0]).await;
    let outcome = w.request_rebuild(&p, std::slice::from_ref(&key)).await;
    let StartOutcome::Requested {
        operation_id,
        request_ids,
    } = outcome
    else {
        panic!("not a request: {outcome:?}");
    };
    assert_eq!((operation_id, request_ids.len()), (op, 1));
    // R3: the same key again is busy (its request id is the holder), and nothing else is added.
    let again = w.request_rebuild(&p, &[key]).await;
    assert!(matches!(again, StartOutcome::Busy(_)), "{again:?}");
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operation_requests")
            .await,
        1
    );
    // The accepted request makes the operation run again; it ends when the row is replaced.
    w.drive_to_end(&[&p], op).await;
    assert_ne!(w.active_uri(w.profiles[0]).await, old);
    let (result, new_uri): (String, Option<String>) =
        sqlx::query_as("SELECT state, new_key_id_uri FROM key_operation_requests WHERE id = $1")
            .bind(request_ids[0])
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(result, "done");
    assert_eq!(new_uri.unwrap(), w.active_uri(w.profiles[0]).await);
    assert_eq!(w.rows_under(1).await, 0);
    // No Update and no rotation notification for a rebuild.
    assert_eq!(w.updates().await.len(), 0);
    assert!(w
        .env
        .open_notifications("key_rotation_finished")
        .await
        .is_empty());
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_rebuild_request_that_overlaps_a_reserved_key_is_busy_as_a_whole() {
    let (w, p) = world(2).await;
    w.mark_profile_key(w.profiles[0]).await;
    w.mark_profile_key(w.profiles[1]).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let first = w.profile_key(w.profiles[0]).await;
    let second = w.profile_key(w.profiles[1]).await;
    assert!(matches!(
        w.request_rebuild(&p, std::slice::from_ref(&first)).await,
        StartOutcome::Requested { .. }
    ));
    // One of two targets is already reserved: the whole request is refused, the other one gets
    // no request either.
    let outcome = w.request_rebuild(&p, &[second.clone(), first]).await;
    assert!(matches!(outcome, StartOutcome::Busy(_)), "{outcome:?}");
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operation_requests")
            .await,
        1
    );
    // The reservations of requests belong to the re-encryption and are released with the request.
    let reserved: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM key_operation_targets WHERE operation_id = $1 AND released_at IS NULL",
    )
    .bind(op)
    .fetch_all(&w.env.iso.pool)
    .await
    .unwrap();
    assert_eq!(reserved, vec!["request".to_string()]);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_runner_that_stopped_in_the_middle_is_taken_over_without_a_second_conversion() {
    let (w, p) = world(3).await;
    let op = w.start_reencrypt_op(&p, B).await;
    p.observe().await;
    // A runner took the lease and stopped: the lease is valid for a while and nobody else may work.
    sqlx::query(
        "UPDATE key_operations SET lease_owner = 'dead', lease_token = 'dead', \
           lease_expires_at = now() + interval '30 seconds', lease_epoch = lease_epoch + 1 \
         WHERE id = $1",
    )
    .bind(op)
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let q = w.env.started(Some(A), Some(B)).await;
    q.observe().await;
    assert_eq!(w.drive_on(&q, op, "w2").await, DriveOutcome::Lost);
    assert_eq!(w.rows_under(1).await, 4);
    // After the lease ran out another process takes the operation over and ends it.
    super::bulk::shift_clock(&w.env, 120).await;
    let epoch = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;
    w.drive_to_end(&[&q, &p], op).await;
    assert!(
        w.env
            .count(&format!(
                "SELECT lease_epoch FROM key_operations WHERE id = {op}"
            ))
            .await
            > epoch
    );
    assert_eq!(w.rows_under(2).await, 4);
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_events WHERE kind = 'reencrypt_started'")
            .await,
        1
    );
}

/// X6: an emergency rotation that comes before the conversion of a Profile takes that Profile out of
/// the conversion. Its new key is saved under the write version at once and its old key is erased, so
/// nothing is converted twice and the operation still ends on its own (R7: nothing is reserved yet).
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x6_an_emergency_rotation_that_comes_first_takes_the_profile_out_of_the_conversion() {
    let (w, p) = world(3).await;
    let op = w.start_reencrypt_op(&p, B).await;
    p.observe().await;
    let profile = w.profiles[0];
    let before = w.active_uri(profile).await;
    let emergency = w
        .single(
            &p,
            RotationTarget::Profile(ProfileId::new(profile)),
            OperationMode::Immediate,
        )
        .await;
    let StartOutcome::Started {
        operation_id: emergency_op,
    } = emergency
    else {
        panic!("an emergency rotation is not refused by a re-encryption: {emergency:?}")
    };
    assert_eq!(
        drive_operation(&p, emergency_op, "w2", &w.config)
            .await
            .unwrap(),
        DriveOutcome::Finished
    );
    let emergency_key = w.active_uri(profile).await;
    assert_ne!(emergency_key, before);
    // The key of the emergency rotation was saved under the write version, never under the old one.
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {profile} \
                   AND encrypted_private_key IS NOT NULL AND pw_version = 1"
            ))
            .await,
        0,
        "only the old key could still be under version 1, and it was erased by the switch"
    );
    w.drive_to_end(&[&p], op).await;
    assert_eq!(w.rows_under(1).await, 0);
    assert_eq!(
        w.active_uri(profile).await,
        emergency_key,
        "the conversion did not touch the key of the emergency rotation"
    );
    assert_eq!(w.reservations().await, 0);
    assert_eq!(w.operation_state(op).await, ("completed".to_string(), None));
}

async fn operation_of(module: &TestModule, op: i64) -> Operation {
    let mut conn = module.database_connection().connection().await.unwrap();
    module
        .key_ops_repository()
        .find_operation(&mut conn, op, LockMode::None)
        .await
        .unwrap()
        .expect("the operation exists")
}

/// A process that sees only the new password, with the old one hidden from `p` for good: the rows
/// under version 1 wait as `from_missing`. Returns that process and its worker name.
async fn only_the_write_version_is_left(
    w: &BulkWorld,
    p: &TestModule,
    op: i64,
) -> (TestModule, String) {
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
    (only_b, worker)
}

/// The password a C-25 resume accepted is used by the rotation loop of the process that accepted
/// it, under the worker name both share (E1-P RE5): the lease C-25 takes is the lease the loop runs
/// on, so the operation goes on to its end without anything else being done.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn c25_accepted_by_a_process_is_carried_to_the_end_by_its_own_rotation_loop() {
    let (w, p) = world(2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let (only_b, worker) = only_the_write_version_is_left(&w, &p, op).await;
    w.forget(&p).await;
    let preview = preview_resume(&only_b, op).await.unwrap().unwrap();
    let accepted = resume_with_password(
        &only_b,
        &ResumeRequest {
            operation_id: op,
            password: pw(A),
            expected_digest: preview.digest,
            initiator: Initiator::Test,
        },
        &w.config,
    )
    .await
    .unwrap();
    let ResumeOutcome::Accepted { lease_epoch, .. } = accepted else {
        panic!("not accepted: {accepted:?}");
    };
    let owner: Option<String> =
        sqlx::query_scalar("SELECT lease_owner FROM key_operations WHERE id = $1")
            .bind(op)
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(
        owner.as_deref(),
        Some(worker.as_str()),
        "C-25 takes the lease for the name of the rotation loop of this process"
    );

    // Only the loop of the process runs from here on; the test only plays the periodic
    // observation of the engine.
    let (shutdown, handle) = spawn_rotation_worker(only_b.clone(), worker.clone(), w.config);
    let finished = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            only_b.observe().await;
            if w.operation_state(op).await.0 == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;
    shutdown.trigger();
    handle.await.unwrap();
    assert!(
        finished.is_ok(),
        "the loop did not finish the operation: {:?}",
        w.operation_state(op).await
    );
    assert_eq!(w.rows_under(1).await, 0);
    assert_eq!(w.rows_under(2).await, 3);
    assert!(
        only_b
            .key_runtime
            .held_password(op, lease_epoch, 1)
            .is_none(),
        "the value does not outlive the operation"
    );
}

/// A rebuild request that was accepted while rows wait for an old version (`from_missing`) is
/// carried out by the process that sees W alone; the rows that nobody can convert are looked at
/// again when the request is done (E1-0 1.3, 2.2 R4, 5.4).
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_rebuild_request_is_carried_out_while_rows_that_nobody_can_convert_wait() {
    let (w, p) = world(3).await;
    w.mark_profile_key(w.profiles[0]).await;
    let old = w.active_uri(w.profiles[0]).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let (only_b, worker) = only_the_write_version_is_left(&w, &p, op).await;
    assert_eq!(
        w.rows_under(1).await,
        4,
        "three unmarked rows wait for version 1, and the marked one still has its ciphertext"
    );

    let key = w.profile_key(w.profiles[0]).await;
    let StartOutcome::Requested {
        operation_id,
        request_ids,
    } = w.request_rebuild(&only_b, std::slice::from_ref(&key)).await
    else {
        panic!("the request was not accepted");
    };
    assert_eq!(operation_id, op);

    // The process that sees W does not stop at the rows it cannot convert: the request runs.
    assert_eq!(
        w.drive_on(&only_b, op, &worker).await,
        DriveOutcome::Waiting(None)
    );
    assert_ne!(w.active_uri(w.profiles[0]).await, old);
    let (state, new_uri): (String, Option<String>) =
        sqlx::query_as("SELECT state, new_key_id_uri FROM key_operation_requests WHERE id = $1")
            .bind(request_ids[0])
            .fetch_one(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(state, "done");
    assert_eq!(new_uri.unwrap(), w.active_uri(w.profiles[0]).await);
    // With the request done the remaining rows are judged again: nobody can convert them.
    assert_eq!(
        w.operation_state(op).await,
        ("interrupted".to_string(), Some("from_missing".to_string()))
    );
    assert_eq!(w.rows_under(1).await, 3);

    // The old password comes back: the rest converts and the operation ends.
    p.ring.set_current(Some(A.to_vec()));
    p.ring.set_next(Some(B.to_vec()));
    w.drive_to_end(&[&p, &only_b], op).await;
    assert_eq!(w.rows_under(1).await, 0);
    assert_eq!(w.reservations().await, 0);
}

/// Occupies every slot of the key pool of a process until it is released, so that a runner of that
/// process stands between the two control transactions of a round (after it read its items, before
/// it writes them back).
struct PoolHold {
    gate: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl PoolHold {
    async fn new(module: &TestModule) -> Self {
        let gate = Arc::new(AtomicBool::new(false));
        let started = Arc::new(AtomicUsize::new(0));
        let capacity = module.key_runtime.pools().key_capacity();
        let mut tasks = Vec::new();
        for _ in 0..capacity {
            let (pools, gate, started) = (
                module.key_runtime.pools().clone(),
                gate.clone(),
                started.clone(),
            );
            tasks.push(tokio::spawn(async move {
                let _ = pools
                    .run_key(move || {
                        started.fetch_add(1, Ordering::SeqCst);
                        while !gate.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    })
                    .await;
            }));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while started.load(Ordering::SeqCst) < capacity {
            assert!(Instant::now() < deadline, "the pool slots were not taken");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self { gate, tasks }
    }

    async fn release(self) {
        self.gate.store(true, Ordering::SeqCst);
        for task in self.tasks {
            task.await.unwrap();
        }
    }
}

/// T6 and X15: a runner stops between its two control transactions, its items stay reserved, a
/// second process takes the operation over, and
/// * while it does, an emergency rotation of a reserved owner is `Busy` (the reservation is not
///   given up on a takeover),
/// * the first runner, which goes on after the takeover with the token and epoch it took before,
///   is refused when it writes back, and wrote nothing,
/// * the new runner converts every item exactly once and the operation ends.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t6_x15_a_runner_that_stopped_with_reserved_items_is_replaced_without_a_gap_and_is_shut_out(
) {
    let (w, p) = world(3).await;
    let op = w.start_reencrypt_op(&p, B).await;
    let q = w.env.started(Some(A), Some(B)).await;
    p.observe().await;
    q.observe().await;
    let (p_worker, q_worker) = (
        p.key_runtime.worker_id().to_string(),
        q.key_runtime.worker_id().to_string(),
    );

    // P takes the lease and starts a round; it stands still while it converts (pool slots held).
    let lease = acquire(&p, op, &p_worker, &w.config)
        .await
        .unwrap()
        .unwrap_or_else(|outcome| panic!("P did not get the lease: {outcome:?}"));
    let operation = operation_of(&p, op).await;
    let hold = PoolHold::new(&p).await;
    let round = {
        let (p, lease, config) = (p.clone(), lease.clone(), w.config);
        tokio::spawn(async move { convert_round(&p, &lease, &operation, &config).await })
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    let reserved: Vec<String> = loop {
        let reserved: Vec<String> = sqlx::query_scalar(
            "SELECT target FROM key_operation_targets \
             WHERE operation_id = $1 AND kind = 'item' AND released_at IS NULL ORDER BY target",
        )
        .bind(op)
        .fetch_all(&w.env.iso.pool)
        .await
        .unwrap();
        if !reserved.is_empty() {
            break reserved;
        }
        assert!(Instant::now() < deadline, "the runner reserved nothing");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(w.rows_under(1).await, 4, "nothing is written back yet");

    // The lease of P runs out and Q takes the operation over: a new epoch, a new token.
    super::bulk::shift_clock(&w.env, 120).await;
    let taken = acquire(&q, op, &q_worker, &w.config)
        .await
        .unwrap()
        .unwrap_or_else(|outcome| panic!("Q did not get the lease: {outcome:?}"));
    assert_eq!(taken.epoch, lease.epoch + 1);
    assert_ne!(taken.token, lease.token);

    // X15: the reserved owner is still reserved, so an emergency rotation of it is refused.
    let target = match reserved[0].strip_prefix("profile:") {
        Some(id) => RotationTarget::Profile(ProfileId::new(id.parse::<i64>().unwrap())),
        None => RotationTarget::Instance,
    };
    let emergency = w.single(&q, target, OperationMode::Immediate).await;
    let StartOutcome::Busy(info) = emergency else {
        panic!("an emergency rotation of a reserved item is Busy: {emergency:?}");
    };
    assert_eq!(
        (info.holder, info.target.as_str()),
        (op, reserved[0].as_str())
    );
    assert_eq!(
        w.env
            .count("SELECT count(*) FROM key_operations WHERE kind <> 'reencrypt'")
            .await,
        0
    );

    // T6: P goes on and writes back with the token and the epoch of before the takeover.
    hold.release().await;
    let step = round.await.unwrap().unwrap();
    assert!(
        matches!(step, Step::Lost),
        "the write of the old runner is refused"
    );
    assert_eq!(w.rows_under(1).await, 4, "the old runner wrote nothing");
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT count(*) FROM key_operation_targets \
                 WHERE operation_id = {op} AND kind = 'item' AND released_at IS NULL"
            ))
            .await,
        reserved.len() as i64,
        "the items stayed reserved through the takeover"
    );

    // Q converts the items it took over, once each, and ends the operation.
    let before: Vec<(i64, i64)> =
        sqlx::query_as("SELECT id, revision FROM profile_signing_keys ORDER BY id")
            .fetch_all(&w.env.iso.pool)
            .await
            .unwrap();
    // P is alive again and answers the confirmation like every other live process.
    w.drive_to_end(&[&q, &p], op).await;
    assert_eq!(w.rows_under(1).await, 0);
    assert_eq!(w.rows_under(2).await, 4);
    let after: Vec<(i64, i64)> =
        sqlx::query_as("SELECT id, revision FROM profile_signing_keys ORDER BY id")
            .fetch_all(&w.env.iso.pool)
            .await
            .unwrap();
    assert_eq!(before, after);
    assert_eq!(w.reservations().await, 0);
    assert_eq!(w.operation_state(op).await, ("completed".to_string(), None));
}

/// A confirmation that waits for the answer of another process keeps its epoch from one cycle of
/// the runner to the next: the 60 seconds after which a silent process interrupts the operation
/// (OB8) run from the start of that epoch. Only a runner that is replaced raises it (RE3).
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_confirmation_that_waits_for_an_answer_keeps_its_epoch_until_the_runner_is_replaced() {
    let (w, p) = world(2).await;
    let op = w.start_reencrypt_op(&p, B).await;
    // Q is alive and reads both passwords, but it has not answered for the confirmation epoch.
    let q = w.env.started(Some(A), Some(B)).await;
    let worker = p.key_runtime.worker_id().to_string();
    let stage_and_epoch = || async {
        sqlx::query_as::<_, (String, i64)>(
            "SELECT stage, confirm_epoch FROM key_operations WHERE id = $1",
        )
        .bind(op)
        .fetch_one(&w.env.iso.pool)
        .await
        .unwrap()
    };
    for _ in 0..8 {
        p.observe().await;
        w.drive_on(&p, op, &worker).await;
        if stage_and_epoch().await.0 == "confirming" {
            break;
        }
    }
    let (stage, epoch) = stage_and_epoch().await;
    assert_eq!(stage, "confirming");
    assert_eq!(w.rows_under(1).await, 0);
    let lease_epoch = w
        .env
        .count(&format!(
            "SELECT lease_epoch FROM key_operations WHERE id = {op}"
        ))
        .await;

    for _ in 0..4 {
        p.observe().await;
        w.drive_on(&p, op, &worker).await;
    }
    assert_eq!(
        stage_and_epoch().await,
        ("confirming".to_string(), epoch),
        "waiting for an answer is not a takeover"
    );
    assert_eq!(
        w.env
            .count(&format!(
                "SELECT lease_epoch FROM key_operations WHERE id = {op}"
            ))
            .await,
        lease_epoch
    );
    assert_eq!(w.operation_state(op).await, ("running".to_string(), None));

    // Q answers for that epoch and the operation is complete.
    w.drive_to_end(&[&p, &q], op).await;
    assert_eq!(w.operation_state(op).await, ("completed".to_string(), None));
}
