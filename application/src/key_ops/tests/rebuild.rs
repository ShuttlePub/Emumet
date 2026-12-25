//! The rebuild of marked keys (E1-P RB1 to RB4, E1-R EP7, T9, T31): the correspondence of old and
//! planned keyIds, the digest, the reservation of every target, the replacement in a control
//! transaction of its own, and what a rebuild does not do (no Update, no notification).

use super::bulk::{bulk_world, shift_clock, BulkWorld};
use crate::key_ops::rotation::rebuild::{
    list_key_states, preview_rebuild, start_rebuild, RebuildItem, RebuildPreview,
    StartRebuildRequest,
};
use crate::key_ops::rotation::{drive_operation, rotation_result, DriveOutcome, StartOutcome};
use kernel::prelude::entity::{
    Initiator, KeyOwner, KeyRef, KeyStateClass, OperationMode, ProfileId,
};

impl BulkWorld {
    async fn profile_key_ref(&self, profile: i64) -> KeyRef {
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

    async fn instance_key_ref(&self) -> KeyRef {
        let id: String = sqlx::query_scalar(
            "SELECT id FROM instance_signing_keys \
             WHERE activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
        )
        .fetch_one(&self.env.iso.pool)
        .await
        .unwrap();
        KeyRef::from_text(&KeyOwner::Instance, &id).unwrap()
    }

    async fn preview_of(&self, keys: &[KeyRef]) -> RebuildPreview {
        preview_rebuild(&self.p, keys, &self.config).await.unwrap()
    }

    fn rebuild_request(&self, keys: &[KeyRef], preview: &RebuildPreview) -> StartRebuildRequest {
        StartRebuildRequest {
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
            expected_digest: preview.digest.clone(),
        }
    }

    async fn start_rebuild_of(&self, keys: &[KeyRef]) -> (RebuildPreview, StartOutcome) {
        let preview = self.preview_of(keys).await;
        let outcome = start_rebuild(&self.p, &self.rebuild_request(keys, &preview), &self.config)
            .await
            .unwrap();
        (preview, outcome)
    }

    async fn erased_revoked_rows(&self, profile: i64) -> i64 {
        self.env
            .count(&format!(
                "SELECT count(*) FROM profile_signing_keys WHERE profile_id = {profile} \
                 AND revoked_at IS NOT NULL AND encrypted_private_key IS NULL"
            ))
            .await
    }

    async fn events(&self, kind: &str) -> i64 {
        self.env
            .count(&format!(
                "SELECT count(*) FROM key_events WHERE kind = '{kind}'"
            ))
            .await
    }
}

fn started(outcome: StartOutcome) -> i64 {
    match outcome {
        StartOutcome::Started { operation_id } => operation_id,
        other => panic!("the rebuild did not start: {other:?}"),
    }
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn marked_keys_are_replaced_in_one_go_without_an_update_or_a_notification() {
    let w = bulk_world(3, 3, 50).await;
    for id in &w.profiles {
        w.follow_remote(*id, "peer.example").await;
    }
    w.mark_profile_key(w.profiles[0]).await;
    w.mark_profile_key(w.profiles[1]).await;
    w.mark_instance_key().await;
    let keys = vec![
        w.profile_key_ref(w.profiles[0]).await,
        w.profile_key_ref(w.profiles[1]).await,
        w.instance_key_ref().await,
    ];
    let before: Vec<String> = vec![
        w.active_uri(w.profiles[0]).await,
        w.active_uri(w.profiles[1]).await,
        w.instance_active_uri().await,
    ];
    let untouched = w.active_uri(w.profiles[2]).await;
    let gens = (
        w.gen("profile", w.profiles[0]).await,
        w.gen("profile", w.profiles[1]).await,
        w.gen("instance", 0).await,
    );

    let (preview, outcome) = w.start_rebuild_of(&keys).await;
    assert_eq!(preview.items.len(), 3);
    assert_eq!(preview.items[0].old_key_id_uri, before[0]);
    assert_eq!(preview.items[0].class, "aead");
    let op = started(outcome);
    assert_eq!(
        w.reservations().await,
        3,
        "every target is reserved when the operation starts"
    );
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);

    assert_eq!(
        w.active_uri(w.profiles[0]).await,
        preview.items[0].planned_key_id_uri
    );
    assert_eq!(
        w.active_uri(w.profiles[1]).await,
        preview.items[1].planned_key_id_uri
    );
    assert_eq!(
        w.instance_active_uri().await,
        preview.items[2].planned_key_id_uri
    );
    assert_ne!(w.active_uri(w.profiles[0]).await, before[0]);
    assert_eq!(w.active_uri(w.profiles[2]).await, untouched);
    for id in [w.profiles[0], w.profiles[1]] {
        assert_eq!(
            w.erased_revoked_rows(id).await,
            1,
            "the old key is revoked and erased at once"
        );
    }
    assert_eq!(w.gen("profile", w.profiles[0]).await, gens.0 + 1);
    assert_eq!(w.gen("profile", w.profiles[1]).await, gens.1 + 1);
    assert_eq!(w.gen("instance", 0).await, gens.2 + 1);
    assert!(
        w.updates().await.is_empty(),
        "a rebuild sends no Update (K2-11 (i))"
    );
    assert_eq!(w.locked().await, 0);
    assert_eq!(w.reservations().await, 0);
    assert!(w
        .env
        .open_notifications("key_rotation_finished")
        .await
        .is_empty());
    assert_eq!(
        (
            w.events("rebuild_started").await,
            w.events("rebuild_finished").await
        ),
        (1, 1)
    );
    let result = rotation_result(&w.p, op).await.unwrap().unwrap();
    assert_eq!((result.kind, result.completion), ("rebuild", Some("done")));
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn only_a_marked_active_key_that_is_listed_once_can_be_chosen() {
    let w = bulk_world(2, 2, 50).await;
    w.mark_profile_key(w.profiles[0]).await;
    let marked = w.profile_key_ref(w.profiles[0]).await;
    let plain = w.profile_key_ref(w.profiles[1]).await;
    assert!(
        preview_rebuild(&w.p, std::slice::from_ref(&plain), &w.config)
            .await
            .is_err()
    );
    assert!(
        preview_rebuild(&w.p, &[marked.clone(), marked.clone()], &w.config)
            .await
            .is_err()
    );
    // A start with a key that lost its mark in between is refused as well.
    let preview = w.preview_of(std::slice::from_ref(&marked)).await;
    sqlx::query(
        "UPDATE profile_signing_keys SET undecryptable_at = NULL, undecryptable_reason = NULL, \
           revision = revision + 1 WHERE profile_id = $1 AND activated_at IS NOT NULL \
           AND retired_at IS NULL AND revoked_at IS NULL",
    )
    .bind(w.profiles[0])
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let outcome = start_rebuild(&w.p, &w.rebuild_request(&[marked], &preview), &w.config)
        .await
        .unwrap();
    assert_eq!(outcome, StartOutcome::StateChanged);
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_stale_digest_or_a_changed_plan_is_refused_without_a_trace() {
    let w = bulk_world(2, 2, 50).await;
    w.mark_profile_key(w.profiles[0]).await;
    let key = w.profile_key_ref(w.profiles[0]).await;
    let preview = w.preview_of(std::slice::from_ref(&key)).await;
    let mut request = w.rebuild_request(std::slice::from_ref(&key), &preview);
    request.expected_digest = "0".repeat(64);
    assert_eq!(
        start_rebuild(&w.p, &request, &w.config).await.unwrap(),
        StartOutcome::StateChanged
    );
    // The planned opaque is part of the confirmation: another opaque is another request.
    let mut request = w.rebuild_request(std::slice::from_ref(&key), &preview);
    request.items[0].planned_opaque = "1".to_string();
    assert_eq!(
        start_rebuild(&w.p, &request, &w.config).await.unwrap(),
        StartOutcome::StateChanged
    );
    assert_eq!(w.reservations().await, 0);
    assert_eq!(w.env.count("SELECT count(*) FROM key_operations").await, 0);
    // An empty choice is not a request.
    let empty = StartRebuildRequest {
        items: vec![],
        initiator: Initiator::Test,
        reason: "none".to_string(),
        expected_digest: String::new(),
    };
    assert!(matches!(
        start_rebuild(&w.p, &empty, &w.config).await.unwrap(),
        StartOutcome::PreconditionFailed(_)
    ));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_request_that_overlaps_a_reserved_key_is_busy_as_a_whole() {
    let w = bulk_world(3, 3, 50).await;
    for id in &w.profiles {
        w.mark_profile_key(*id).await;
    }
    let first = w.profile_key_ref(w.profiles[0]).await;
    let second = w.profile_key_ref(w.profiles[1]).await;
    let third = w.profile_key_ref(w.profiles[2]).await;
    let op = started(w.start_rebuild_of(std::slice::from_ref(&first)).await.1);
    assert_eq!(w.reservations().await, 1);
    // Partly the same key: nothing of it is reserved.
    let (_, outcome) = w.start_rebuild_of(&[first.clone(), second.clone()]).await;
    let StartOutcome::Busy(busy) = outcome else {
        panic!("a partial overlap is busy: {outcome:?}")
    };
    assert_eq!(
        (busy.holder, busy.target.clone()),
        (op, format!("profile:{}", w.profiles[0]))
    );
    assert_eq!(w.reservations().await, 1);
    // A request for other keys is held back by the one primary operation (R5).
    let (_, outcome) = w.start_rebuild_of(std::slice::from_ref(&third)).await;
    assert!(matches!(outcome, StartOutcome::Busy(_)), "{outcome:?}");
    // A bulk rotation does not start either while the rebuild holds a Profile it would take.
    assert!(matches!(
        w.start_outcome(&w.p, OperationMode::Normal).await,
        StartOutcome::Busy(_)
    ));
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(w.reservations().await, 0);
    // Free again: the second key can be rebuilt now.
    assert!(matches!(
        w.start_rebuild_of(&[second]).await.1,
        StartOutcome::Started { .. }
    ));
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_profile_without_its_row_and_the_instance_are_rebuilt_and_the_row_less_one_is_counted_as_no_actor(
) {
    let w = bulk_world(2, 2, 50).await;
    for id in &w.profiles {
        w.mark_profile_key(*id).await;
    }
    w.mark_instance_key().await;
    let gone = w.profiles[1];
    sqlx::query("DELETE FROM profiles WHERE id = $1")
        .bind(gone)
        .execute(&w.env.iso.pool)
        .await
        .unwrap();
    let keys = vec![
        w.profile_key_ref(w.profiles[0]).await,
        w.profile_key_ref(gone).await,
        w.instance_key_ref().await,
    ];
    let (preview, outcome) = w.start_rebuild_of(&keys).await;
    let op = started(outcome);
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(
        w.unit_outcome(op, "profile", gone).await.as_deref(),
        Some("no_actor")
    );
    assert_eq!(
        w.unit_outcome(op, "profile", w.profiles[0])
            .await
            .as_deref(),
        Some("switched")
    );
    assert_eq!(
        w.unit_outcome(op, "instance", 0).await.as_deref(),
        Some("switched")
    );
    assert_eq!(
        w.active_uri(gone).await,
        preview.items[1].planned_key_id_uri
    );
    assert_eq!(w.erased_revoked_rows(gone).await, 1);
    assert_eq!(
        w.instance_active_uri().await,
        preview.items[2].planned_key_id_uri
    );
    assert!(w.updates().await.is_empty());
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn fifty_one_keys_make_two_batches_and_a_taken_over_runner_does_not_make_a_second_key() {
    let w = bulk_world(3, 3, 2).await;
    for id in &w.profiles {
        w.mark_profile_key(*id).await;
    }
    let mut keys = Vec::new();
    for id in &w.profiles {
        keys.push(w.profile_key_ref(*id).await);
    }
    let (preview, outcome) = w.start_rebuild_of(&keys).await;
    assert_eq!(preview.batches, 2);
    let op = started(outcome);
    // The new keys are saved, but the switch of the first profile cannot start: another
    // transaction holds the row of its owner (③). The runner stops there and is dropped.
    let mut holder = w.env.iso.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT 1 FROM key_owner_state WHERE owner_kind = 'profile' AND owner_id = $1 FOR UPDATE",
    )
    .bind(w.profiles[0])
    .fetch_one(&mut *holder)
    .await
    .unwrap();
    let stopped = tokio::time::timeout(std::time::Duration::from_millis(2500), w.drive(op)).await;
    assert!(stopped.is_err(), "the switch waits for the owner's row");
    holder.rollback().await.unwrap();
    // A prepared key exists for each unit of the batch, the old keys are still the active ones.
    for id in &w.profiles[..2] {
        assert_eq!(
            w.key_rows(*id).await,
            2,
            "the new key was saved before the switch"
        );
    }
    shift_clock(&w.env, 60).await;
    let q = w.env.started(Some(super::bulk::A), None).await;
    assert_eq!(
        drive_operation(&q, op, "w2", &w.config).await.unwrap(),
        DriveOutcome::Finished
    );
    for (index, id) in w.profiles.iter().enumerate() {
        assert_eq!(w.key_rows(*id).await, 2, "one new key per Profile, not two");
        assert_eq!(
            w.active_uri(*id).await,
            preview.items[index].planned_key_id_uri
        );
    }
    assert_eq!(w.drive(op).await, DriveOutcome::Finished);
    assert_eq!(w.reservations().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_list_shows_what_waits_for_a_rebuild_and_who_holds_it() {
    let w = bulk_world(3, 3, 50).await;
    w.mark_profile_key(w.profiles[0]).await;
    w.mark_profile_key(w.profiles[1]).await;
    w.mark_instance_key().await;
    sqlx::query(
        "UPDATE profile_signing_keys SET undecryptable_reason = 'version_lost' \
         WHERE profile_id = $1 AND undecryptable_at IS NOT NULL",
    )
    .bind(w.profiles[1])
    .execute(&w.env.iso.pool)
    .await
    .unwrap();
    let listed = list_key_states(&w.p, None, 50, 0).await.unwrap();
    assert_eq!(listed.items.len(), 3);
    assert_eq!(
        (
            listed.counts.aead,
            listed.counts.version_lost,
            listed.counts.pending
        ),
        (2, 1, 0)
    );
    assert!(listed
        .items
        .iter()
        .all(|item| item.selectable && item.active));
    let only_lost = list_key_states(&w.p, Some(KeyStateClass::VersionLost), 50, 0)
        .await
        .unwrap();
    assert_eq!(only_lost.items.len(), 1);
    assert_eq!(
        only_lost.items[0].owner,
        format!("profile:{}", w.profiles[1])
    );
    assert_eq!(only_lost.items[0].actor_present, Some(true));
    let first_page = list_key_states(&w.p, None, 2, 0).await.unwrap();
    let second_page = list_key_states(&w.p, None, 2, 2).await.unwrap();
    assert_eq!((first_page.items.len(), second_page.items.len()), (2, 1));

    let key = w.profile_key_ref(w.profiles[0]).await;
    let (preview, outcome) = w.start_rebuild_of(&[key]).await;
    let op = started(outcome);
    let listed = list_key_states(&w.p, None, 50, 0).await.unwrap();
    let held = listed
        .items
        .iter()
        .find(|item| item.owner == format!("profile:{}", w.profiles[0]))
        .unwrap();
    assert!(!held.selectable);
    assert_eq!(held.held_by, Some(op));
    let accepted = held
        .accepted
        .as_ref()
        .expect("an accepted rebuild is shown");
    assert_eq!(accepted.operation_id, op);
    assert_eq!(
        accepted.planned_key_id_uri,
        preview.items[0].planned_key_id_uri
    );
    let free = listed
        .items
        .iter()
        .find(|item| item.owner == format!("profile:{}", w.profiles[1]))
        .unwrap();
    assert!(free.selectable && free.accepted.is_none() && free.held_by.is_none());
}
