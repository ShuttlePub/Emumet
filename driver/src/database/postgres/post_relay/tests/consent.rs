//! U1 `link-consent-server`: the consent commit (E1-E10 of the host contract), the shared
//! private-setting port, the organization role lock, and the migration of old links (A1).
use super::*;
use crate::database::postgres::link_consent::{
    PostgresLinkConsentStore, PostgresLinkPrivateSetting, PostgresOrganizationRoleLock,
};
use kernel::interfaces::link_consent::*;
use kernel::prelude::entity::OrgRole;

pub(super) const BASE: &str = "https://emumet.example";
pub(super) const HOST_A: &str = "https://shuttle-a.example";
pub(super) const HOST_X: &str = "https://shuttle-x.example";
pub(super) const HOST_Y: &str = "https://shuttle-y.example";

pub(super) fn digest(label: &str) -> String {
    format!("{label:0<64}")
}

pub(super) fn client(id: &str, origin: &str, requests_private: bool) -> ClientSnapshot {
    ClientSnapshot {
        client_id: id.into(),
        name: Some(format!("name of {id}")),
        logo_uri: None,
        origin: origin.into(),
        official: false,
        connect_url: Some(format!("{origin}/connect")),
        requests_private,
    }
}

pub(super) async fn seed_subject(d: &IsolatedDatabase, account: &Account, subject: &str) {
    let host = kernel::generate_id();
    let auth = kernel::generate_id();
    sqlx::query("INSERT INTO auth_hosts (id, url) VALUES ($1, $2)")
        .bind(host)
        .bind(format!("https://auth.example/{host}"))
        .execute(&d.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_accounts (id, host_id, client_id) VALUES ($1, $2, $3)")
        .bind(auth)
        .bind(host)
        .bind(subject)
        .execute(&d.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_emumet_accounts (emumet_id, auth_id) VALUES ($1, $2)")
        .bind(account.id().as_ref())
        .bind(auth)
        .execute(&d.pool)
        .await
        .unwrap();
}

pub(super) async fn member(d: &IsolatedDatabase, org: &Account, member: &Account, role: &str) {
    sqlx::query(
        "INSERT INTO organization_members (org_account_id, member_account_id, role, status, invited_by) \
         VALUES ($1, $2, $3, 'active', $2)",
    )
    .bind(org.id().as_ref())
    .bind(member.id().as_ref())
    .bind(role)
    .execute(&d.pool)
    .await
    .unwrap();
}

pub(super) async fn person(d: &IsolatedDatabase, subject: &str) -> (Account, Profile) {
    let (account, profiles) = fixture(&d.database, 1, false).await;
    seed_subject(d, &account, subject).await;
    (account, profiles.into_iter().next().unwrap())
}

fn nanoid(p: &Profile) -> String {
    p.nanoid().as_ref().to_owned()
}

pub(super) async fn choice(
    d: &IsolatedDatabase,
    subject: &str,
    c: &ClientSnapshot,
    profile: &Profile,
) -> Option<(ProfileChoice, Option<OrgRole>)> {
    let mut t = d.database.get_transaction().await.unwrap();
    let groups = PostgresLinkConsentStore
        .list_choices(t.connection(), subject, c)
        .await
        .unwrap();
    t.commit().await.unwrap();
    let want = nanoid(profile);
    for group in groups {
        let (role, profiles) = match group {
            ChoiceGroup::Personal { profiles } => (None, profiles),
            ChoiceGroup::Organization { role, profiles, .. } => (Some(role), profiles),
        };
        if let Some(found) = profiles.into_iter().find(|p| p.profile_nanoid == want) {
            return Some((found, role));
        }
    }
    None
}

pub(super) fn request(
    subject: &str,
    c: &ClientSnapshot,
    profile: &Profile,
    displayed: &SelectionState,
    include_private: bool,
    challenge: &str,
    submission: &str,
) -> CommitRequest {
    CommitRequest {
        challenge_digest: digest(challenge),
        subject: subject.into(),
        client: c.clone(),
        grant_scope: vec![
            SCOPE_SIGN.into(),
            SCOPE_RECEIVE.into(),
            SCOPE_COLLECTION.into(),
        ],
        grant_access_token_audience: vec![format!("{BASE}/internal/emumet/sign")],
        submission_id: submission.into(),
        body_digest: format!("body-{submission}-{include_private}"),
        profile_nanoid: nanoid(profile),
        displayed: displayed.clone(),
        include_private,
        public_base_url: BASE.into(),
    }
}

pub(super) async fn run_commit(d: &IsolatedDatabase, r: &CommitRequest) -> CommitOutcome {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .commit(t.connection(), r)
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

/// What the screen showed, then the submission built from it.
pub(super) async fn consent(
    d: &IsolatedDatabase,
    subject: &str,
    c: &ClientSnapshot,
    profile: &Profile,
    include_private: bool,
    challenge: &str,
) -> CommitOutcome {
    let (shown, _) = choice(d, subject, c, profile).await.unwrap();
    run_commit(
        d,
        &request(
            subject,
            c,
            profile,
            &shown.state,
            include_private,
            challenge,
            &format!("sub-{challenge}"),
        ),
    )
    .await
}

pub(super) fn committed(out: CommitOutcome) -> AttemptRecord {
    match out {
        CommitOutcome::Committed(a) => a,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn rejected(out: CommitOutcome) -> RecordedResult {
    match out {
        CommitOutcome::Rejected(r) => r,
        other => panic!("expected a recorded rejection, got {other:?}"),
    }
}

pub(super) type LinkSummary = (
    String,
    Option<String>,
    String,
    bool,
    bool,
    bool,
    bool,
    bool,
    i64,
);
pub(super) async fn links(d: &IsolatedDatabase, p: &Profile) -> Vec<LinkSummary> {
    sqlx::query_as(
        "SELECT id, client_id, state, perm_sign, perm_receive, perm_receive_private, perm_collection, \
                private_requested, grant_seq FROM profile_links WHERE profile_id = $1 ORDER BY created_at, id",
    )
    .bind(p.id().as_ref())
    .fetch_all(&d.pool)
    .await
    .unwrap()
}

pub(super) async fn link_of(d: &IsolatedDatabase, p: &Profile, client_id: &str) -> LinkSummary {
    links(d, p)
        .await
        .into_iter()
        .find(|l| l.1.as_deref() == Some(client_id))
        .expect("link of the client")
}

pub(super) async fn grant_id(d: &IsolatedDatabase, link: &str) -> String {
    sqlx::query_scalar("SELECT grant_id FROM profile_links WHERE id = $1")
        .bind(link)
        .fetch_one(&d.pool)
        .await
        .unwrap()
}

pub(super) async fn active_collections(d: &IsolatedDatabase, p: &Profile) -> i64 {
    number(
        d,
        &format!(
            "SELECT count(*) FROM profile_links WHERE profile_id = {} AND state = 'active' AND perm_collection",
            p.id().as_ref()
        ),
    )
    .await
}

pub(super) async fn audits(d: &IsolatedDatabase) -> i64 {
    number(
        d,
        "SELECT count(*) FROM link_audits WHERE kind = 'link_consented'",
    )
    .await
}

async fn attempts_of(d: &IsolatedDatabase, challenges: &[&str]) -> i64 {
    let list: Vec<String> = challenges
        .iter()
        .map(|c| format!("'{}'", digest(c)))
        .collect();
    number(
        d,
        &format!(
            "SELECT count(*) FROM link_consent_attempts WHERE challenge_digest IN ({})",
            list.join(",")
        ),
    )
    .await
}

async fn prior_of(
    d: &IsolatedDatabase,
    challenge: &str,
    subject: &str,
    submission: &str,
    body: &str,
) -> Prior {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .prior(
            t.connection(),
            &digest(challenge),
            subject,
            submission,
            body,
        )
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e1_new_link_without_a_holder_creates_a_link_with_the_chosen_private_setting() {
    for (requests, include, expected_private) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
        (false, false, false),
    ] {
        let d = IsolatedDatabase::create().await;
        let (_, p) = person(&d, "subject-1").await;
        let a = client("client-a", HOST_A, requests);
        let (shown, role) = choice(&d, "subject-1", &a, &p).await.unwrap();
        assert!(role.is_none());
        assert!(shown.unselectable.is_none());
        assert_eq!(shown.state.mode(), LinkMode::New);
        assert_eq!(shown.collection, CollectionHolder::None);
        assert!(shown.same_client_link_id.is_none());

        let attempt = committed(consent(&d, "subject-1", &a, &p, include, "ch-1").await);
        assert_eq!(attempt.mode, LinkMode::New);
        assert_eq!(attempt.state, AttemptState::Committed);
        assert_eq!(attempt.include_private, expected_private);
        assert!(attempt.redirect_to.is_none());
        assert_eq!(
            attempt.accept.profile_actor,
            format!("{BASE}/ap/profiles/{}", nanoid(&p))
        );

        let link = link_of(&d, &p, "client-a").await;
        assert_eq!(link.0, attempt.link_id);
        assert_eq!(link.2, "active");
        assert_eq!((link.3, link.4, link.6), (true, true, true));
        assert_eq!(link.5, expected_private);
        assert_eq!(link.7, requests);
        assert_eq!(link.8, 1);
        assert_eq!(grant_id(&d, &link.0).await, attempt.accept.grant_id);
        let snapshot: (Option<String>, Option<String>, bool, String) = sqlx::query_as(
            "SELECT connect_url, client_name, client_official, grant_subject FROM profile_links WHERE id = $1",
        )
        .bind(&link.0)
        .fetch_one(&d.pool)
        .await
        .unwrap();
        assert_eq!(
            snapshot.0.as_deref(),
            Some("https://shuttle-a.example/connect")
        );
        assert_eq!(snapshot.1.as_deref(), Some("name of client-a"));
        assert!(!snapshot.2);
        assert_eq!(snapshot.3, "subject-1");
        assert_eq!(audits(&d).await, 1);
        assert_eq!(
            number(
                &d,
                "SELECT count(*) FROM link_consent_attempts WHERE state = 'committed'"
            )
            .await,
            1
        );
    }
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e2_a_new_link_takes_the_collection_from_another_client() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let x = client("client-x", HOST_X, true);
    let a = client("client-a", HOST_A, true);
    committed(consent(&d, "subject-1", &x, &p, true, "ch-x").await);

    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    assert_eq!(shown.state.mode(), LinkMode::New);
    assert_eq!(
        shown.collection,
        CollectionHolder::Other {
            host: HOST_X.into()
        }
    );
    committed(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, true, "ch-a", "sub-a"),
        )
        .await,
    );

    assert!(!link_of(&d, &p, "client-x").await.6);
    assert!(link_of(&d, &p, "client-a").await.6);
    assert_eq!(active_collections(&d, &p).await, 1);
    assert_eq!(audits(&d).await, 2);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e3_e6_skip_reuses_the_link_keeps_the_stored_private_setting_and_replaces_the_grant() {
    for stored in [true, false] {
        let d = IsolatedDatabase::create().await;
        let (_, p) = person(&d, "subject-1").await;
        let a = client("client-a", HOST_A, true);
        let first = committed(consent(&d, "subject-1", &a, &p, stored, "ch-1").await);
        let before = grant_id(&d, &first.link_id).await;

        let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
        assert_eq!(shown.state.mode(), LinkMode::Skip);
        assert_eq!(shown.collection, CollectionHolder::SameClient);
        assert_eq!(shown.stored_private, stored);
        // The front end sends include_private=true; a skip never turns the setting on.
        let second = committed(
            run_commit(
                &d,
                &request("subject-1", &a, &p, &shown.state, true, "ch-2", "sub-2"),
            )
            .await,
        );
        assert_eq!(second.mode, LinkMode::Skip);
        assert_eq!(second.link_id, first.link_id);
        assert_ne!(grant_id(&d, &first.link_id).await, before);
        let link = link_of(&d, &p, "client-a").await;
        assert_eq!(link.5, stored);
        assert_eq!(link.8, 2);
        assert_eq!(links(&d, &p).await.len(), 1);
        assert_eq!(audits(&d).await, 2);
    }
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e3_a_skip_without_the_private_request_turns_the_stored_setting_off() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let asks = client("client-a", HOST_A, true);
    committed(consent(&d, "subject-1", &asks, &p, true, "ch-1").await);
    assert!(link_of(&d, &p, "client-a").await.5);
    let stopped = client("client-a", HOST_A, false);
    committed(consent(&d, "subject-1", &stopped, &p, true, "ch-2").await);
    let link = link_of(&d, &p, "client-a").await;
    assert!(
        !link.5,
        "a client that stopped asking for c2 is stored as off"
    );
    assert!(!link.7);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e4_e5_required_when_a_permission_is_missing_moves_the_collection_back() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, true);
    let x = client("client-x", HOST_X, false);
    let first = committed(consent(&d, "subject-1", &a, &p, true, "ch-a1").await);
    committed(consent(&d, "subject-1", &x, &p, false, "ch-x").await);
    assert!(!link_of(&d, &p, "client-a").await.6);

    // E4: the link exists, X holds the collection.
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    assert_eq!(shown.state.mode(), LinkMode::Required);
    assert_eq!(
        shown.collection,
        CollectionHolder::Other {
            host: HOST_X.into()
        }
    );
    assert!(shown.stored_private);
    let again = committed(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, true, "ch-a2", "sub-a2"),
        )
        .await,
    );
    assert_eq!(again.mode, LinkMode::Required);
    assert_eq!(again.link_id, first.link_id);
    assert!(link_of(&d, &p, "client-a").await.6);
    assert!(!link_of(&d, &p, "client-x").await.6);
    assert_eq!(active_collections(&d, &p).await, 1);

    // E5: nobody holds the collection (the holder was unlinked elsewhere), stored private off.
    sqlx::query("UPDATE profile_links SET perm_collection = false, perm_receive_private = false WHERE client_id = 'client-a'")
        .execute(&d.pool)
        .await
        .unwrap();
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    assert_eq!(shown.state.mode(), LinkMode::Required);
    assert_eq!(shown.collection, CollectionHolder::None);
    assert!(!shown.stored_private);
    committed(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, true, "ch-a3", "sub-a3"),
        )
        .await,
    );
    let link = link_of(&d, &p, "client-a").await;
    assert!(link.6 && link.5);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e7_an_organization_is_managed_by_owners_and_admins_only() {
    let d = IsolatedDatabase::create().await;
    let (org, profiles) = fixture(&d.database, 2, false).await;
    let org_profile = &profiles[0];
    let (owner, _) = person(&d, "owner").await;
    let (admin, _) = person(&d, "admin").await;
    let (plain, _) = person(&d, "plain").await;
    let (_outsider, _) = person(&d, "outsider").await;
    member(&d, &org, &owner, "owner").await;
    member(&d, &org, &admin, "admin").await;
    member(&d, &org, &plain, "member").await;
    let a = client("client-a", HOST_A, false);

    let (member_view, role) = choice(&d, "plain", &a, org_profile).await.unwrap();
    assert_eq!(role, Some(OrgRole::Member));
    assert_eq!(member_view.unselectable, Some(UnselectableReason::OrgRole));
    let denied = rejected(
        run_commit(
            &d,
            &request(
                "plain",
                &a,
                org_profile,
                &member_view.state,
                false,
                "ch-m",
                "sub-m",
            ),
        )
        .await,
    );
    assert_eq!(denied.kind, RecordedKind::NotPermitted);
    assert!(links(&d, org_profile).await.is_empty());
    assert_eq!(audits(&d).await, 0);

    assert!(choice(&d, "outsider", &a, org_profile).await.is_none());
    let denied = rejected(
        run_commit(
            &d,
            &request(
                "outsider",
                &a,
                org_profile,
                &member_view.state,
                false,
                "ch-o",
                "sub-o",
            ),
        )
        .await,
    );
    assert_eq!(denied.kind, RecordedKind::NotPermitted);

    let attempt = committed(consent(&d, "admin", &a, org_profile, false, "ch-admin").await);
    assert_eq!(attempt.subject, "admin");
    let audit_role: String =
        sqlx::query_scalar("SELECT actor_role FROM link_audits WHERE kind = 'link_consented'")
            .fetch_one(&d.pool)
            .await
            .unwrap();
    assert_eq!(audit_role, "admin");

    let x = client("client-x", HOST_X, false);
    let (owner_view, role) = choice(&d, "owner", &x, org_profile).await.unwrap();
    assert_eq!(role, Some(OrgRole::Owner));
    assert!(owner_view.unselectable.is_none());
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e7_a_demotion_between_the_list_and_the_commit_is_refused() {
    let d = IsolatedDatabase::create().await;
    let (org, profiles) = fixture(&d.database, 2, false).await;
    let (admin, _) = person(&d, "admin").await;
    member(&d, &org, &admin, "admin").await;
    let a = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "admin", &a, &profiles[0]).await.unwrap();
    sqlx::query("UPDATE organization_members SET role = 'member' WHERE member_account_id = $1")
        .bind(admin.id().as_ref())
        .execute(&d.pool)
        .await
        .unwrap();
    let denied = rejected(
        run_commit(
            &d,
            &request(
                "admin",
                &a,
                &profiles[0],
                &shown.state,
                false,
                "ch-1",
                "sub-1",
            ),
        )
        .await,
    );
    assert_eq!(denied.kind, RecordedKind::NotPermitted);
    assert!(links(&d, &profiles[0]).await.is_empty());
    assert_eq!(audits(&d).await, 0);
    assert_eq!(
        number(&d, "SELECT count(*) FROM link_consent_attempts").await,
        0
    );
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn e8_a_link_without_a_client_holds_the_collection_and_is_not_reused() {
    let d = IsolatedDatabase::create().await;
    let (account, profiles) = fixture(&d.database, 1, true).await;
    seed_subject(&d, &account, "subject-1").await;
    let p = &profiles[0];
    let a = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-1", &a, p).await.unwrap();
    assert_eq!(shown.state.mode(), LinkMode::New);
    assert_eq!(
        shown.collection,
        CollectionHolder::Other {
            host: "https://home.example".into()
        }
    );
    committed(
        run_commit(
            &d,
            &request("subject-1", &a, p, &shown.state, false, "ch-1", "sub-1"),
        )
        .await,
    );
    let all = links(&d, p).await;
    assert_eq!(all.len(), 2);
    let legacy = all.iter().find(|l| l.1.is_none()).unwrap();
    assert_eq!(legacy.2, "active");
    assert!(!legacy.6, "the old link no longer holds the collection");
    assert!(link_of(&d, p, "client-a").await.6);
    assert_eq!(active_collections(&d, p).await, 1);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn only_a_move_to_another_clients_link_is_collection_moved() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let x = client("client-x", HOST_X, false);
    let y = client("client-y", HOST_Y, false);

    // none -> Y (E10 f)
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    committed(consent(&d, "subject-1", &y, &p, false, "ch-y").await);
    let moved = rejected(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, false, "ch-1", "sub-1"),
        )
        .await,
    );
    assert_eq!(moved.kind, RecordedKind::CollectionMoved);
    assert!(moved.profile_name.is_some());
    assert!(link_of(&d, &p, "client-y").await.6);
    assert_eq!(attempts_of(&d, &["ch-1"]).await, 0);

    // X -> Y (E10 a)
    committed(consent(&d, "subject-1", &x, &p, false, "ch-x").await);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    assert_eq!(
        shown.collection,
        CollectionHolder::Other {
            host: HOST_X.into()
        }
    );
    committed(consent(&d, "subject-1", &y, &p, false, "ch-y2").await);
    let moved = rejected(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, false, "ch-2", "sub-2"),
        )
        .await,
    );
    assert_eq!(moved.kind, RecordedKind::CollectionMoved);

    // other(X) -> none (E10 e): no banner, only a stale selection.
    committed(consent(&d, "subject-1", &x, &p, false, "ch-x2").await);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    sqlx::query("UPDATE profile_links SET perm_collection = false WHERE client_id = 'client-x'")
        .execute(&d.pool)
        .await
        .unwrap();
    let stale = rejected(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, false, "ch-3", "sub-3"),
        )
        .await,
    );
    assert_eq!(stale.kind, RecordedKind::SelectionStale);
    assert_eq!(stale.profile_name, None);
    assert_eq!(attempts_of(&d, &["ch-2", "ch-3"]).await, 0);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn a_changed_same_client_link_is_stale_not_moved() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, true);
    committed(consent(&d, "subject-1", &a, &p, true, "ch-1").await);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    committed(consent(&d, "subject-1", &a, &p, true, "ch-2").await);
    let stale = rejected(
        run_commit(
            &d,
            &request("subject-1", &a, &p, &shown.state, true, "ch-3", "sub-3"),
        )
        .await,
    );
    assert_eq!(stale.kind, RecordedKind::SelectionStale);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn submissions_are_answered_in_the_r1_order() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let y = client("client-y", HOST_Y, false);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();

    // Submission A is rejected (a holder moved), and recorded.
    committed(consent(&d, "subject-1", &y, &p, false, "ch-y").await);
    let first = request("subject-1", &a, &p, &shown.state, false, "ch-1", "sub-a");
    assert_eq!(
        rejected(run_commit(&d, &first).await).kind,
        RecordedKind::CollectionMoved
    );
    // 3: the recorded result is returned.
    assert!(matches!(
        prior_of(&d, "ch-1", "subject-1", "sub-a", &first.body_digest).await,
        Prior::Recorded(RecordedResult {
            kind: RecordedKind::CollectionMoved,
            ..
        })
    ));
    // 2: another body for the same submission id.
    assert!(matches!(
        prior_of(&d, "ch-1", "subject-1", "sub-a", "other").await,
        Prior::BodyMismatch
    ));
    // 1: another subject.
    assert!(matches!(
        prior_of(&d, "ch-1", "intruder", "sub-a", &first.body_digest).await,
        Prior::SubjectMismatch
    ));
    // The recorded submission is also answered by the commit itself, without any write.
    assert!(matches!(
        run_commit(&d, &first).await,
        CommitOutcome::Prior(Prior::Recorded(_))
    ));

    // Submission B (a re-chosen screen) commits; the old A is still answered with its record.
    let (reshown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    let second = request("subject-1", &a, &p, &reshown.state, false, "ch-1", "sub-b");
    let attempt = committed(run_commit(&d, &second).await);
    assert!(matches!(
        prior_of(&d, "ch-1", "subject-1", "sub-a", &first.body_digest).await,
        Prior::Recorded(RecordedResult {
            kind: RecordedKind::CollectionMoved,
            ..
        })
    ));
    // 4: the committing submission is a resend; 5: an unrecorded one is committed-by-other.
    assert!(matches!(
        prior_of(&d, "ch-1", "subject-1", "sub-b", &second.body_digest).await,
        Prior::Resend(r) if r.id == attempt.id
    ));
    assert!(matches!(
        prior_of(&d, "ch-1", "subject-1", "sub-c", "body-c").await,
        Prior::CommittedByOther(r) if r.id == attempt.id
    ));
    assert_eq!(audits(&d).await, 2);
    assert_eq!(attempts_of(&d, &["ch-1"]).await, 1);
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_same_challenge_commits_once_even_when_two_submissions_race() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    let r1 = request("subject-1", &a, &p, &shown.state, false, "ch-race", "sub-1");
    let r2 = request("subject-1", &a, &p, &shown.state, false, "ch-race", "sub-2");
    let (o1, o2) = tokio::join!(run_commit(&d, &r1), run_commit(&d, &r2));
    let commits = [&o1, &o2]
        .iter()
        .filter(|o| matches!(o, CommitOutcome::Committed(_)))
        .count();
    assert_eq!(commits, 1, "{o1:?} / {o2:?}");
    assert!(matches!(
        [&o1, &o2]
            .iter()
            .find(|o| !matches!(o, CommitOutcome::Committed(_)))
            .unwrap(),
        CommitOutcome::Busy | CommitOutcome::Prior(Prior::CommittedByOther(_))
    ));
    assert_eq!(audits(&d).await, 1);
    assert_eq!(links(&d, &p).await.len(), 1);
    assert_eq!(
        number(&d, "SELECT count(*) FROM link_consent_attempts").await,
        1
    );
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_accept_lease_allows_one_accept_and_the_redirect_is_stored_once() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let attempt = committed(consent(&d, "subject-1", &a, &p, false, "ch-1").await);
    let store = PostgresLinkConsentStore;
    let lease = std::time::Duration::from_secs(60);
    let mut t = d.database.get_transaction().await.unwrap();
    let (_, first_owner) = store
        .acquire_accept(t.connection(), &attempt.id, lease)
        .await
        .unwrap()
        .expect("the first holder gets the lease");
    assert!(store
        .acquire_accept(t.connection(), &attempt.id, lease)
        .await
        .unwrap()
        .is_none());
    store
        .release_accept(t.connection(), &attempt.id, &first_owner)
        .await
        .unwrap();

    // A holder whose lease expired and was taken over can neither store a verifier nor release
    // the new holder's lease.
    let (_, stale_owner) = store
        .acquire_accept(
            t.connection(),
            &attempt.id,
            std::time::Duration::from_millis(1),
        )
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let (_, owner) = store
        .acquire_accept(t.connection(), &attempt.id, lease)
        .await
        .unwrap()
        .expect("an expired lease is taken over");
    let lost = store
        .finish_accept(
            t.connection(),
            &attempt.id,
            &stale_owner,
            "https://hydra/stale",
        )
        .await
        .unwrap();
    assert_eq!(
        (lost.state, lost.redirect_to),
        (AttemptState::Committed, None)
    );
    store
        .release_accept(t.connection(), &attempt.id, &stale_owner)
        .await
        .unwrap();
    assert!(
        store
            .acquire_accept(t.connection(), &attempt.id, lease)
            .await
            .unwrap()
            .is_none(),
        "the stale release did not free the new holder's lease"
    );
    let done = store
        .finish_accept(t.connection(), &attempt.id, &owner, "https://hydra/first")
        .await
        .unwrap();
    assert_eq!(done.state, AttemptState::Verified);
    let later = store
        .finish_accept(t.connection(), &attempt.id, &owner, "https://hydra/second")
        .await
        .unwrap();
    assert_eq!(later.redirect_to.as_deref(), Some("https://hydra/first"));
    assert!(store
        .acquire_accept(t.connection(), &attempt.id, lease)
        .await
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .challenge_origin(t.connection(), &digest("ch-1"))
            .await
            .unwrap()
            .as_deref(),
        Some(HOST_A)
    );
    assert_eq!(
        store
            .challenge_origin(t.connection(), &digest("unknown"))
            .await
            .unwrap(),
        None
    );
    t.commit().await.unwrap();
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_return_origin_comes_from_the_challenge_record_only() {
    let d = IsolatedDatabase::create().await;
    let store = PostgresLinkConsentStore;
    let a = client("client-a", HOST_A, false);
    let mut t = d.database.get_transaction().await.unwrap();
    assert_eq!(
        store
            .challenge_origin(t.connection(), &digest("ch"))
            .await
            .unwrap(),
        None
    );
    store
        .record_challenge(
            t.connection(),
            &digest("ch"),
            &a,
            OffsetDateTime::now_utc() + time::Duration::minutes(30),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .challenge_origin(t.connection(), &digest("ch"))
            .await
            .unwrap()
            .as_deref(),
        Some(HOST_A)
    );
    t.commit().await.unwrap();
}

pub(super) async fn admit_with(
    db: &PostgresDatabase,
    p: &Profile,
    receipt: &str,
    audience_private: Option<bool>,
    now: OffsetDateTime,
) -> Admission {
    let s = at(now);
    let mut t = db.get_transaction().await.unwrap();
    let recipient = s.prepare_admission(t.connection(), p.id()).await.unwrap();
    let result = s
        .enqueue(
            t.connection(),
            &RelayAdmission {
                profile_id: p.id().clone(),
                receipt: receipt.into(),
                received_at: now,
                recipient,
                envelope: vec![b'x'; 8],
                audience_private,
            },
        )
        .await
        .unwrap();
    t.commit().await.unwrap();
    result
}

async fn set_private(d: &IsolatedDatabase, link: &str, on: bool) -> PrivateSettingOutcome {
    let mut t = d.database.get_transaction().await.unwrap();
    // The caller takes the gates first, in the delivery's lock order.
    let home = PostgresHomeLinkStore;
    if let Some((profile, owner)) = sqlx::query_as::<_, (i64, i64)>(
        "SELECT profile_id, owner_account_id FROM profile_links WHERE id = $1",
    )
    .bind(link)
    .fetch_optional(&mut **t.connection())
    .await
    .unwrap()
    {
        home.lock_accounts(t.connection(), &[AccountId::new(owner)])
            .await
            .unwrap();
        home.lock_profiles(t.connection(), &[ProfileId::new(profile)])
            .await
            .unwrap();
    }
    let outcome = PostgresLinkPrivateSetting
        .set_receive_private(t.connection(), link, on)
        .await
        .unwrap();
    t.commit().await.unwrap();
    outcome
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn private_bodies_are_not_admitted_for_a_link_whose_private_setting_is_off_even_with_the_collection(
) {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let now = clock();
    physical(&d.database, now).await;
    let a = client("client-a", HOST_A, true);
    let attempt = committed(consent(&d, "subject-1", &a, &p, false, "ch-1").await);
    assert!(
        link_of(&d, &p, "client-a").await.6,
        "the link holds the collection"
    );

    assert_eq!(
        admit_with(&d.database, &p, "public", Some(false), now).await,
        Admission::Queued
    );
    assert_eq!(
        admit_with(&d.database, &p, "private", Some(true), now).await,
        Admission::Unlinked
    );
    assert_eq!(
        admit_with(&d.database, &p, "unclassified", None, now).await,
        Admission::Unlinked
    );
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_bodies").await,
        1
    );

    // Turned on by the port: private bodies are admitted, and turning it off cancels the unsent ones.
    assert!(matches!(
        set_private(&d, &attempt.link_id, true).await,
        PrivateSettingOutcome::Changed { .. }
    ));
    assert_eq!(
        admit_with(&d.database, &p, "private-on", Some(true), now).await,
        Admission::Queued
    );
    assert_eq!(
        admit_with(&d.database, &p, "unclassified-on", None, now).await,
        Admission::Queued
    );
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_bodies").await,
        3
    );
    consistent(&d.database, now).await;
    assert_eq!(
        set_private(&d, &attempt.link_id, false).await,
        PrivateSettingOutcome::Changed {
            cancelled_bodies: 2
        }
    );
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_bodies").await,
        1
    );
    assert_eq!(
        number(
            &d,
            "SELECT count(*) FROM post_relay_bodies WHERE receipt = 'public'"
        )
        .await,
        1
    );
    consistent(&d.database, now).await;
    // Turning it on again never restores them.
    assert!(matches!(
        set_private(&d, &attempt.link_id, true).await,
        PrivateSettingOutcome::Changed { .. }
    ));
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_bodies").await,
        1
    );
    assert_eq!(
        set_private(&d, &attempt.link_id, true).await,
        PrivateSettingOutcome::Unchanged
    );
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_port_refuses_to_turn_private_on_when_the_client_never_requested_it() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let attempt = committed(consent(&d, "subject-1", &a, &p, true, "ch-1").await);
    assert_eq!(
        set_private(&d, &attempt.link_id, true).await,
        PrivateSettingOutcome::Refused
    );
    assert!(!link_of(&d, &p, "client-a").await.5);
    assert_eq!(
        set_private(&d, "no-such-link", true).await,
        PrivateSettingOutcome::NotActive
    );
    sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner' WHERE id = $1")
        .bind(&attempt.link_id)
        .execute(&d.pool)
        .await
        .unwrap();
    assert_eq!(
        set_private(&d, &attempt.link_id, false).await,
        PrivateSettingOutcome::NotActive
    );
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn delivery_never_sends_a_private_or_unclassified_body_when_the_setting_is_off() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let now = clock();
    physical(&d.database, now).await;
    let a = client("client-a", HOST_A, true);
    let attempt = committed(consent(&d, "subject-1", &a, &p, true, "ch-1").await);
    assert!(link_of(&d, &p, "client-a").await.5);
    for (receipt, audience) in [("pub", Some(false)), ("priv", Some(true)), ("unk", None)] {
        assert_eq!(
            admit_with(&d.database, &p, receipt, audience, now).await,
            Admission::Queued
        );
    }
    // Setting changed without the port: the delivery decides at send time from the link row.
    sqlx::query("UPDATE profile_links SET perm_receive_private = false WHERE id = $1")
        .bind(&attempt.link_id)
        .execute(&d.pool)
        .await
        .unwrap();
    let leases = claim(&d.database, now, 10).await;
    assert_eq!(leases.len(), 1, "only the public body is claimable");
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_membership_lock_serializes_with_a_demotion_until_the_commit() {
    let d = IsolatedDatabase::create().await;
    let (org, _) = fixture(&d.database, 2, false).await;
    let (admin, _) = person(&d, "admin").await;
    member(&d, &org, &admin, "admin").await;
    let mut holder = d.database.get_transaction().await.unwrap();
    let found = PostgresOrganizationRoleLock
        .lock_active_role(
            holder.connection(),
            org.id(),
            std::slice::from_ref(admin.id()),
        )
        .await
        .unwrap();
    assert!(matches!(found, Some((_, OrgRole::Admin))));
    let pool = d.pool.clone();
    let org_id = *org.id().as_ref();
    let demotion = tokio::spawn(async move {
        sqlx::query("UPDATE organization_members SET role = 'member' WHERE org_account_id = $1")
            .bind(org_id)
            .execute(&pool)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !demotion.is_finished(),
        "the demotion waits for the commit of the holder"
    );
    holder.commit().await.unwrap();
    demotion.await.unwrap();
    let mut after = d.database.get_transaction().await.unwrap();
    let found = PostgresOrganizationRoleLock
        .lock_active_role(
            after.connection(),
            org.id(),
            std::slice::from_ref(admin.id()),
        )
        .await
        .unwrap();
    assert!(matches!(found, Some((_, OrgRole::Member))));
    after.commit().await.unwrap();
}

const MIGRATION: i64 = 20261215000001;

fn envelope_with(body: &str) -> Vec<u8> {
    use base64::Engine;
    serde_json::to_vec(&serde_json::json!({
        "version": 1,
        "activity": { "raw_body": base64::engine::general_purpose::STANDARD.encode(body) },
    }))
    .unwrap()
}

/// A stored body the way the previous schema kept it (without `audience_private`).
async fn seed_old_body(
    d: &IsolatedDatabase,
    p: &Profile,
    receipt: &str,
    raw: &str,
    now: OffsetDateTime,
) {
    seed_old(d, p, receipt, raw, now, false).await;
}

/// A body kept for manual redelivery: dead-lettered (quarantined), no job, no delivery reservation.
async fn seed_old_quarantined(
    d: &IsolatedDatabase,
    p: &Profile,
    receipt: &str,
    raw: &str,
    now: OffsetDateTime,
) {
    seed_old(d, p, receipt, raw, now, true).await;
}

async fn seed_old(
    d: &IsolatedDatabase,
    p: &Profile,
    receipt: &str,
    raw: &str,
    now: OffsetDateTime,
    quarantined: bool,
) {
    let s = at(now);
    let mut t = d.database.get_transaction().await.unwrap();
    let owner_id: i64 = sqlx::query_scalar(
        "SELECT owner_account_id FROM profile_links WHERE profile_id = $1 LIMIT 1",
    )
    .bind(p.id().as_ref())
    .fetch_one(&mut **t.connection())
    .await
    .unwrap();
    let home = PostgresHomeLinkStore;
    home.lock_accounts(t.connection(), &[AccountId::new(owner_id)])
        .await
        .unwrap();
    home.lock_profiles(t.connection(), std::slice::from_ref(p.id()))
        .await
        .unwrap();
    let (link_id, generation, origin, owner): (String, i64, String, i64) = sqlx::query_as(
        "SELECT id, generation, origin, owner_account_id FROM profile_links WHERE profile_id = $1 AND state = 'active'",
    )
    .bind(p.id().as_ref())
    .fetch_one(&mut **t.connection())
    .await
    .unwrap();
    let link = HomeLink {
        id: link_id,
        profile_id: p.id().clone(),
        actor: String::new(),
        origin,
        generation,
        state: "active".into(),
        created_at: now,
        unlinked_at: None,
        unlink_reason: None,
        client_id: None,
        connect_url: None,
        client_name: None,
        client_official: false,
        private_requested: false,
        perm_sign: true,
        perm_receive: true,
        perm_receive_private: false,
        perm_collection: true,
        grant_id: None,
        grant_seq: 0,
        grant_subject: None,
        grant_consent_id: None,
    };
    let g = Gate {
        profile: *p.id().as_ref(),
        owner,
        active: true,
        actor: true,
        links: vec![link.clone()],
    };
    s.admission_quota(t.connection(), &g).await.unwrap();
    let envelope = if raw == "<unparseable>" {
        b"not json".to_vec()
    } else if raw == "<no raw_body>" {
        serde_json::to_vec(&serde_json::json!({"version": 1, "activity": {}})).unwrap()
    } else {
        envelope_with(raw)
    };
    let bytes = envelope.len() as i64 + BODY_METADATA_BYTES;
    sqlx::query("INSERT INTO post_relay_link_usage(link_id,profile_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
        .bind(&link.id)
        .bind(g.profile)
        .execute(&mut **t.connection())
        .await
        .unwrap();
    s.usage(t.connection(), &link.id, 1, bytes, i64::from(!quarantined))
        .await
        .unwrap();
    let (rows, reserved) = if quarantined {
        (0, 0)
    } else {
        (RESERVATION_ROWS, RESERVATION_BYTES)
    };
    s.delta(t.connection(), g.profile, 1, bytes, rows, reserved)
        .await
        .unwrap();
    sqlx::query("INSERT INTO post_relay_bodies(receipt,profile_id,link_id,generation,origin,received_at,automatic_expires_at,envelope,logical_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(receipt)
        .bind(g.profile)
        .bind(&link.id)
        .bind(link.generation)
        .bind(&link.origin)
        .bind(now)
        .bind(now + AUTOMATIC_TTL)
        .bind(&envelope)
        .bind(bytes)
        .execute(&mut **t.connection())
        .await
        .unwrap();
    if quarantined {
        sqlx::query("INSERT INTO post_relay_dead_letters(receipt,terminal_at,expires_at,reason) VALUES($1,$2,$2 + interval '720 hours','permanent')")
            .bind(receipt)
            .bind(now)
            .execute(&mut **t.connection())
            .await
            .unwrap();
    } else {
        sqlx::query("INSERT INTO post_relay_jobs(receipt,due_at) VALUES($1,$2)")
            .bind(receipt)
            .bind(now)
            .execute(&mut **t.connection())
            .await
            .unwrap();
    }
    t.commit().await.unwrap();
}

type CheckRow = (String, String, String, i64);

/// Runs a documented check file (one connection: it may create a pg_temp function).
async fn run_check(d: &IsolatedDatabase, sql: &str) -> Vec<CheckRow> {
    use sqlx::{Executor, Row};
    let mut c = d.pool.acquire().await.unwrap();
    let rows = (&mut *c).fetch_all(sql).await.unwrap();
    rows.iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect()
}

fn value(rows: &[CheckRow], section: &str, k1: &str, k2: &str) -> i64 {
    rows.iter()
        .find(|r| r.0 == section && r.1 == k1 && r.2 == k2)
        .unwrap_or_else(|| panic!("no row {section}/{k1}/{k2}"))
        .3
}

fn render(rows: &[CheckRow]) -> String {
    rows.iter()
        .map(|r| format!("  {:<7} {:<56} {:<13} {}", r.0, r.1, r.2, r.3))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn a1_old_links_migrate_with_private_off_and_unsent_private_bodies_are_cancelled() {
    let d = IsolatedDatabase::create_before_migration(MIGRATION).await;
    let db = &d.database;
    let (_, ps) = fixture(db, 3, true).await;
    let (kept, unlinked, retired) = (&ps[0], &ps[1], &ps[2]);
    let now = clock();
    // The second Profile's link is already unlinked (a migrated, unlinked row keeps its history).
    sqlx::query("UPDATE profile_links SET state='unlinked', unlinked_at=now(), unlink_reason='owner', generation=generation+1 WHERE profile_id=$1")
        .bind(unlinked.id().as_ref())
        .execute(&d.pool)
        .await
        .unwrap();
    assert_eq!(number(&d, "SELECT count(*) FROM profile_links").await, 3);
    let trust_before: Vec<i16> = sqlx::query_scalar("SELECT trust_mode FROM profile_links")
        .fetch_all(&d.pool)
        .await
        .unwrap();
    assert!(trust_before.iter().all(|m| *m == 3));

    seed_old_body(
        &d,
        kept,
        "dm",
        r#"{"type":"Create","to":["https://a.example/u/bob"],"cc":[]}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        kept,
        "followers",
        r#"{"type":"Create","to":["https://a.example/u/alice/followers"],"object":{"cc":[]}}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        kept,
        "public",
        r#"{"type":"Create","to":["https://www.w3.org/ns/activitystreams#Public"]}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        kept,
        "public-cc",
        r#"{"type":"Create","to":["https://a.example/u/bob"],"cc":["as:Public"]}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        kept,
        "control",
        r#"{"type":"Undo","object":{"type":"Follow"}}"#,
        now,
    )
    .await;
    seed_old_body(&d, kept, "garbage", "<unparseable>", now).await;
    // Not public by the activity's own address: an embedded object's Public, no addressing at all,
    // and a body without raw_body (unclassifiable).
    seed_old_body(
        &d,
        kept,
        "embedded-public",
        r#"{"type":"Create","object":{"to":["https://www.w3.org/ns/activitystreams#Public"]}}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        kept,
        "no-addressing",
        r#"{"type":"Create","object":{"type":"Note"}}"#,
        now,
    )
    .await;
    seed_old_body(&d, kept, "no-raw-body", "<no raw_body>", now).await;
    // Bodies of a link that is no longer active at their generation (scope "other" in the checks):
    // the migration keeps them as they are.
    seed_old_body(
        &d,
        retired,
        "o-public",
        r#"{"type":"Create","to":["as:Public"]}"#,
        now,
    )
    .await;
    seed_old_body(
        &d,
        retired,
        "o-dm",
        r#"{"type":"Create","to":["https://a.example/u/bob"]}"#,
        now,
    )
    .await;
    seed_old_body(&d, retired, "o-garbage", "<unparseable>", now).await;
    // The link is retired the way an unlink does it (state, generation, logical release of its usage);
    // the bodies stay until a purge removes them.
    let (retired_link, retired_generation, retired_owner): (String, i64, i64) = sqlx::query_as(
        "SELECT id, generation, owner_account_id FROM profile_links WHERE profile_id = $1",
    )
    .bind(retired.id().as_ref())
    .fetch_one(&d.pool)
    .await
    .unwrap();
    sqlx::query("UPDATE profile_links SET state='unlinked', unlinked_at=now(), unlink_reason='owner', generation=generation+1 WHERE id=$1")
        .bind(&retired_link)
        .execute(&d.pool)
        .await
        .unwrap();
    {
        let mut t = db.get_transaction().await.unwrap();
        let home = PostgresHomeLinkStore;
        home.lock_accounts(t.connection(), &[AccountId::new(retired_owner)])
            .await
            .unwrap();
        home.lock_profiles(t.connection(), &[retired.id().clone()])
            .await
            .unwrap();
        super::super::maintenance::cancel(t.connection(), &retired_link, retired_generation)
            .await
            .unwrap();
        t.commit().await.unwrap();
    }
    // Quarantined (dead-lettered, waiting for a manual redelivery).
    seed_old_quarantined(
        &d,
        kept,
        "q-dm",
        r#"{"type":"Create","to":["https://a.example/u/bob"]}"#,
        now,
    )
    .await;
    seed_old_quarantined(&d, kept, "q-garbage", "<unparseable>", now).await;
    seed_old_quarantined(
        &d,
        kept,
        "q-public",
        r#"{"type":"Create","cc":["https://www.w3.org/ns/activitystreams#Public"]}"#,
        now,
    )
    .await;
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_bodies").await,
        15
    );
    consistent(db, now).await;

    // The documented pre-migration check (LC-01) runs on the old schema; it classifies with the
    // migration's own classifier.
    let pre = run_check(
        &d,
        include_str!("../../../../../../docs/link-consent-migration-precheck.sql"),
    )
    .await;
    eprintln!("[LC-01] precheck (old schema):\n{}", render(&pre));
    let bodies = |rows: &[CheckRow], scope: &str, class: &str| value(rows, "bodies", scope, class);
    assert_eq!(value(&pre, "links", "total", ""), 3);
    assert_eq!(value(&pre, "links", "active", ""), 1);
    assert_eq!(value(&pre, "links", "unlinked", ""), 2);
    assert_eq!(value(&pre, "links", "trust_mode_3", ""), 3);
    assert_eq!(value(&pre, "links", "other_trust_mode", ""), 0);
    assert_eq!(value(&pre, "links", "unlink_reason_violations", ""), 0);
    let active = "active_link_current_generation";
    assert_eq!(
        [
            bodies(&pre, active, "public"),
            bodies(&pre, active, "private"),
            bodies(&pre, active, "unclassified")
        ],
        [3, 6, 3]
    );
    assert_eq!(
        [
            bodies(&pre, "other", "public"),
            bodies(&pre, "other", "private"),
            bodies(&pre, "other", "unclassified")
        ],
        [1, 1, 1]
    );
    assert_eq!(value(&pre, "misc", "jobs", ""), 12);
    assert_eq!(value(&pre, "misc", "dead_letters", ""), 3);

    d.apply_reset().await;

    // Every old link: sign / receive / collection stay on, private is off and was never requested.
    type OldRow = (String, bool, bool, bool, bool, bool, Option<String>, i64);
    let rows: Vec<OldRow> = sqlx::query_as(
        "SELECT state, perm_sign, perm_receive, perm_collection, perm_receive_private, private_requested, client_id, grant_seq FROM profile_links ORDER BY id",
    )
    .fetch_all(&d.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (_, sign, receive, collection, private, requested, client_id, _) in &rows {
        assert!(*sign && *receive && *collection);
        assert!(!*private && !*requested);
        assert!(client_id.is_none());
    }
    assert!(
        rows.iter().any(|r| r.0 == "unlinked"),
        "the unlinked row is kept"
    );
    let column: i64 = number(&d, "SELECT count(*) FROM information_schema.columns WHERE table_name='profile_links' AND column_name='trust_mode'").await;
    assert_eq!(column, 0);

    // The documented post-migration check and its comparison with the precheck (LC-01 pass criteria).
    let post = run_check(
        &d,
        include_str!("../../../../../../docs/link-consent-migration-postcheck.sql"),
    )
    .await;
    eprintln!("[LC-01] postcheck (migrated schema):\n{}", render(&post));
    for class in ["public", "private", "unclassified"] {
        assert_eq!(
            bodies(&post, "other", class),
            bodies(&pre, "other", class),
            "bodies outside active links are untouched: {class}"
        );
    }
    assert_eq!(
        bodies(&post, active, "public"),
        bodies(&pre, active, "public"),
        "public bodies are kept"
    );
    assert_eq!(
        bodies(&post, active, "private"),
        0,
        "unsent private bodies of active links are cancelled"
    );
    assert_eq!(
        bodies(&post, active, "unclassified"),
        0,
        "unclassified bodies of active links are cancelled"
    );
    let cancelled = bodies(&pre, active, "private") + bodies(&pre, active, "unclassified");
    assert_eq!(
        value(&post, "misc", "counter_cancelled", "")
            - value(&pre, "misc", "counter_cancelled", ""),
        cancelled,
        "the cancelled counter grows by the cancelled bodies"
    );
    assert_eq!(
        value(&post, "links", "total", ""),
        value(&pre, "links", "total", "")
    );
    assert_eq!(
        value(
            &post,
            "links",
            "migrated_rows_with_the_three_permissions_and_private_off",
            ""
        ),
        value(&pre, "links", "trust_mode_3", "")
    );
    assert_eq!(value(&post, "misc", "jobs", ""), 5);
    assert_eq!(value(&post, "misc", "dead_letters", ""), 1);

    // The unsent private / unclassified bodies are gone and the accounting is consistent.
    let remaining: Vec<String> =
        sqlx::query_scalar("SELECT receipt FROM post_relay_bodies ORDER BY receipt")
            .fetch_all(&d.pool)
            .await
            .unwrap();
    // Only an activity with its own Public address survives; no-addressing, control, embedded-only
    // and unreadable bodies are private or unclassified and were cancelled, quarantined ones too.
    assert_eq!(
        remaining,
        [
            "o-dm",
            "o-garbage",
            "o-public",
            "public",
            "public-cc",
            "q-public"
        ]
    );
    let classes: Vec<(String, Option<bool>)> =
        sqlx::query_as("SELECT receipt, audience_private FROM post_relay_bodies ORDER BY receipt")
            .fetch_all(&d.pool)
            .await
            .unwrap();
    assert!(classes
        .iter()
        .filter(|(r, _)| !r.starts_with("o-"))
        .all(|(_, c)| *c == Some(false)));
    assert_eq!(number(&d, "SELECT count(*) FROM post_relay_jobs").await, 5);
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_dead_letters").await,
        1
    );
    consistent(db, now).await;

    // Automatic delivery: only the two public bodies. Manual redelivery of the quarantine: only the
    // public one is selectable (the private and unreadable ones no longer exist).
    physical(db, now).await;
    assert_eq!(claim(db, now, 10).await.len(), 2);
    let req = operation(kept, "after-migration", OperatorAction::Redeliver);
    assert_eq!(begin(db, &req, now).await.count, 1);
    assert_eq!(operate(db, &req.id, now, false).await.changed, 1);
    assert_eq!(
        claim(db, now, 10).await.len(),
        1,
        "the quarantined public body is redelivered"
    );
    assert_eq!(
        admit_with(db, kept, "later-private", Some(true), now).await,
        Admission::Unlinked
    );
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_migrated_schema_enforces_the_consent_invariants() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    committed(consent(&d, "subject-1", &a, &p, false, "ch-1").await);
    let dup = sqlx::query("INSERT INTO profile_links (id,profile_id,owner_account_id,registered_account_version,actor_snapshot,origin,state,client_id,perm_sign,perm_receive,perm_collection,grant_id,grant_subject,grant_consent_id) SELECT 'dup',profile_id,owner_account_id,registered_account_version,actor_snapshot,origin,'active',client_id,true,true,false,'g','s','c' FROM profile_links LIMIT 1")
        .execute(&d.pool)
        .await;
    assert!(dup.is_err(), "one active link per (Profile, client)");
    let second_collection = sqlx::query("INSERT INTO profile_links (id,profile_id,owner_account_id,registered_account_version,actor_snapshot,origin,state,client_id,perm_sign,perm_receive,perm_collection,grant_id,grant_subject,grant_consent_id) SELECT 'dup2',profile_id,owner_account_id,registered_account_version,actor_snapshot,origin,'active','other-client',true,true,true,'g','s','c' FROM profile_links LIMIT 1")
        .execute(&d.pool)
        .await;
    assert!(
        second_collection.is_err(),
        "one active collection per Profile"
    );
    let private_without_request =
        sqlx::query("UPDATE profile_links SET perm_receive_private = true")
            .execute(&d.pool)
            .await;
    assert!(private_without_request.is_err(), "private needs a request");
    let reason = sqlx::query(
        "UPDATE profile_links SET state='unlinked', unlinked_at=now(), unlink_reason='bogus'",
    )
    .execute(&d.pool)
    .await;
    assert!(
        reason.is_err(),
        "unlink_reason is one of owner / account_deactivated / operator"
    );
    let operator = sqlx::query(
        "UPDATE profile_links SET state='unlinked', unlinked_at=now(), unlink_reason='operator'",
    )
    .execute(&d.pool)
    .await;
    assert!(operator.is_ok(), "operator is reserved");
    let kinds = sqlx::query("INSERT INTO link_audits (kind, link_id, profile_id, actor_account_id, actor_role) SELECT k, (SELECT id FROM profile_links LIMIT 1), 1, 1, NULL FROM (VALUES ('link_unlinked'), ('link_private_changed')) AS t(k)")
        .execute(&d.pool)
        .await;
    assert!(kinds.is_ok());
    let bad_kind = sqlx::query("INSERT INTO link_audits (kind, link_id, profile_id, actor_account_id) SELECT 'other', id, 1, 1 FROM profile_links LIMIT 1")
        .execute(&d.pool)
        .await;
    assert!(bad_kind.is_err());
}

#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn a_manual_redelivery_never_sends_a_private_or_unclassified_body_when_the_setting_is_off() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-1").await;
    let now = clock();
    physical(&d.database, now).await;
    let a = client("client-a", HOST_A, true);
    let attempt = committed(consent(&d, "subject-1", &a, &p, true, "ch-1").await);
    for (receipt, audience) in [("pub", Some(false)), ("priv", Some(true)), ("unk", None)] {
        assert_eq!(
            admit_with(&d.database, &p, receipt, audience, now).await,
            Admission::Queued
        );
    }
    // All three fail permanently while the setting is on: they wait in quarantine.
    for lease in claim(&d.database, now, 10).await {
        record(&d.database, &lease, now, AttemptResult::http(403, None)).await;
    }
    assert_eq!(
        number(&d, "SELECT count(*) FROM post_relay_dead_letters").await,
        3
    );
    // The setting goes off without the port (so nothing is cancelled): the manual redelivery
    // stages every selected body, and the send-time decision keeps the private ones back.
    sqlx::query("UPDATE profile_links SET perm_receive_private = false WHERE id = $1")
        .bind(&attempt.link_id)
        .execute(&d.pool)
        .await
        .unwrap();
    let req = operation(&p, "manual-after-off", OperatorAction::Redeliver);
    assert_eq!(begin(&d.database, &req, now).await.count, 3);
    assert_eq!(operate(&d.database, &req.id, now, false).await.changed, 3);
    let leases = claim(&d.database, now, 10).await;
    assert_eq!(leases.len(), 1, "only the public body is sent");
    assert_eq!(leases[0].receipt, "pub");
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Demote,
    Deactivate,
    Remove,
}

/// The membership change a manager would make, through the repository, in its own transaction.
async fn change_membership(d: &IsolatedDatabase, org: &Account, admin: &Account, change: Change) {
    use crate::database::postgres::organization_membership::PostgresOrganizationMembershipRepository;
    use kernel::interfaces::repository::OrganizationMembershipRepository;
    use kernel::prelude::entity::OrganizationMembershipStatus;
    let repository = PostgresOrganizationMembershipRepository;
    let mut t = d.database.get_transaction().await.unwrap();
    match change {
        Change::Demote => repository
            .update_role(t.connection(), org.id(), admin.id(), OrgRole::Member)
            .await
            .unwrap(),
        Change::Deactivate => repository
            .update_status(
                t.connection(),
                org.id(),
                admin.id(),
                OrganizationMembershipStatus::Pending,
            )
            .await
            .unwrap(),
        Change::Remove => repository
            .delete(t.connection(), org.id(), admin.id())
            .await
            .unwrap(),
    }
    t.commit().await.unwrap();
}

async fn nothing_was_written(d: &IsolatedDatabase, profile: &Profile) {
    assert!(links(d, profile).await.is_empty());
    assert_eq!(audits(d).await, 0);
    assert_eq!(
        number(d, "SELECT count(*) FROM link_consent_attempts").await,
        0
    );
}

/// A change that commits BEFORE the commit's membership check wins: 403 and no business change.
/// A change started while the commit holds the membership lock waits and applies AFTER the grant
/// (the grant was valid when it was committed). Never "the change committed first and the grant
/// still committed". Every kind of change, repeated.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn a_membership_change_racing_the_commit_is_serialized_either_way() {
    for change in [Change::Demote, Change::Deactivate, Change::Remove] {
        for round in 0..3 {
            // 1. The change commits while the commit is paused before its membership check.
            let d = std::sync::Arc::new(IsolatedDatabase::create().await);
            let (org, profiles) = fixture(&d.database, 2, false).await;
            let (admin, _) = person(&d, "admin").await;
            member(&d, &org, &admin, "admin").await;
            let a = client("client-a", HOST_A, false);
            let (shown, _) = choice(&d, "admin", &a, &profiles[0]).await.unwrap();
            let req = request(
                "admin",
                &a,
                &profiles[0],
                &shown.state,
                false,
                "ch-race",
                "sub-race",
            );
            let (reached, proceed) = super::super::super::link_consent::stop::arm(
                &req.challenge_digest,
                "before_membership",
            );
            let commit = {
                let d = d.clone();
                let req = req.clone();
                tokio::spawn(async move { run_commit(&d, &req).await })
            };
            reached.notified().await;
            change_membership(&d, &org, &admin, change).await;
            proceed.notify_one();
            let denied = rejected(commit.await.unwrap());
            assert_eq!(
                denied.kind,
                RecordedKind::NotPermitted,
                "{change:?} {round}"
            );
            nothing_was_written(&d, &profiles[0]).await;

            // 2. The change starts while the commit holds the membership lock: it waits.
            let d = std::sync::Arc::new(IsolatedDatabase::create().await);
            let (org, profiles) = fixture(&d.database, 2, false).await;
            let (admin, _) = person(&d, "admin").await;
            member(&d, &org, &admin, "admin").await;
            let (shown, _) = choice(&d, "admin", &a, &profiles[0]).await.unwrap();
            let req = request(
                "admin",
                &a,
                &profiles[0],
                &shown.state,
                false,
                "ch-race",
                "sub-race",
            );
            let (reached, proceed) = super::super::super::link_consent::stop::arm(
                &req.challenge_digest,
                "after_membership",
            );
            let commit = {
                let d = d.clone();
                let req = req.clone();
                tokio::spawn(async move { run_commit(&d, &req).await })
            };
            reached.notified().await;
            let racing = {
                let d = d.clone();
                let (org, admin) = (org.clone(), admin.clone());
                tokio::spawn(async move { change_membership(&d, &org, &admin, change).await })
            };
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert!(
                !racing.is_finished(),
                "{change:?} {round}: the change waits for the commit"
            );
            proceed.notify_one();
            let done = committed(commit.await.unwrap());
            racing.await.unwrap();
            assert_eq!(links(&d, &profiles[0]).await.len(), 1);
            assert!(!done.profile_name.is_empty());
            assert_eq!(audits(&d).await, 1);
        }
    }
}

/// The read-only look-up (`prior`) sees the attempt and the submission of one moment: a commit that
/// lands between its two reads must not turn into an internal error.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn the_read_only_lookup_is_one_snapshot_when_a_commit_lands_in_the_middle() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let (_, p) = person(&d, "subject-1").await;
    let a = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-1", &a, &p).await.unwrap();
    let req = request(
        "subject-1",
        &a,
        &p,
        &shown.state,
        false,
        "ch-prior",
        "sub-prior",
    );
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&req.challenge_digest, "prior_between");
    let reader = {
        let d = d.clone();
        let req = req.clone();
        tokio::spawn(async move {
            let mut c = d.database.connection().await.unwrap();
            PostgresLinkConsentStore
                .prior(
                    &mut c,
                    &req.challenge_digest,
                    &req.subject,
                    &req.submission_id,
                    &req.body_digest,
                )
                .await
        })
    };
    reached.notified().await;
    committed(run_commit(&d, &req).await);
    proceed.notify_one();
    let seen = reader.await.unwrap();
    assert!(seen.is_ok(), "{seen:?}");
}

/// LC-01: the classifier in the documented precheck is the migration's own function, character for
/// character, so the precheck counts exactly what the migration will classify.
#[test]
fn the_precheck_classifier_is_the_migrations_classifier() {
    fn classifier(sql: &str) -> &str {
        let start = sql
            .find("CREATE FUNCTION pg_temp.classify_relay_audience")
            .expect("classifier present");
        let end = start + sql[start..].find("END $$;").expect("classifier end") + "END $$;".len();
        &sql[start..end]
    }
    let migration = include_str!("../../../../../../migrations/20261215000001_link_consent.sql");
    let precheck = include_str!("../../../../../../docs/link-consent-migration-precheck.sql");
    assert_eq!(classifier(migration), classifier(precheck));
    assert!(classifier(migration).len() > 500);
}

// ---------------------------------------------------------------------------------------------
// D121: continuing a consent with another account. A switch ticket is issued for a challenge by the
// subject it belongs to and redeemed once by another account; a redeemed challenge is terminal and
// exclusive with a committed one. Orders are reproduced with separate connections and stop points.
// ---------------------------------------------------------------------------------------------

fn ticket_digest(label: &str) -> String {
    digest(&format!("tk-{label}"))
}

async fn issue_ticket(
    d: &IsolatedDatabase,
    challenge: &str,
    ticket: &str,
    subject: &str,
    c: &ClientSnapshot,
) -> SwitchIssueOutcome {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .issue_switch_ticket(
            t.connection(),
            &SwitchIssue {
                challenge_digest: digest(challenge),
                ticket_digest: ticket_digest(ticket),
                subject: subject.into(),
                client: c.clone(),
                challenge_expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(30),
                ticket_ttl: std::time::Duration::from_secs(1800),
            },
        )
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn redeem_ticket(
    d: &IsolatedDatabase,
    challenge: &str,
    ticket: &str,
    client_id: &str,
    switch_subject: &str,
) -> SwitchRedeemOutcome {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .redeem_switch_ticket(
            t.connection(),
            &SwitchRedeem {
                challenge_digest: digest(challenge),
                ticket_digest: ticket_digest(ticket),
                client_id: client_id.into(),
                switch_subject: switch_subject.into(),
            },
        )
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn precheck_ticket(d: &IsolatedDatabase, challenge: &str, ticket: &str) -> SwitchPrecheck {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .precheck_switch_ticket(t.connection(), &digest(challenge), &ticket_digest(ticket))
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn redeemed_of(d: &IsolatedDatabase, challenge: &str) -> Option<String> {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkConsentStore
        .redeemed_switch_subject(t.connection(), &digest(challenge))
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

/// The four switch columns of the challenge's row, with the timestamps themselves (not only whether
/// they are set), so that "unchanged" also means the expiry and the use time did not move.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
struct SwitchRow {
    #[sqlx(rename = "switch_ticket_digest")]
    digest: Option<String>,
    #[sqlx(rename = "switch_ticket_expires_at")]
    expires_at: Option<OffsetDateTime>,
    #[sqlx(rename = "switch_ticket_used_at")]
    used_at: Option<OffsetDateTime>,
    #[sqlx(rename = "switch_subject")]
    subject: Option<String>,
}

async fn switch_row(d: &IsolatedDatabase, challenge: &str) -> SwitchRow {
    sqlx::query_as(
        "SELECT switch_ticket_digest, switch_ticket_expires_at, switch_ticket_used_at, switch_subject \
           FROM link_consent_challenges WHERE challenge_digest = $1",
    )
    .bind(digest(challenge))
    .fetch_one(&d.pool)
    .await
    .unwrap()
}

async fn submissions_of(d: &IsolatedDatabase, challenge: &str) -> i64 {
    number(
        d,
        &format!(
            "SELECT count(*) FROM link_consent_submissions WHERE challenge_digest = '{}'",
            digest(challenge)
        ),
    )
    .await
}

/// No business change of any kind for the challenge.
async fn nothing_committed(d: &IsolatedDatabase, challenge: &str, profile: &Profile) {
    assert_eq!(attempts_of(d, &[challenge]).await, 0);
    assert!(links(d, profile).await.is_empty());
    assert_eq!(audits(d).await, 0);
}

fn abandoned_by(prior: &Prior, subject: &str) -> bool {
    matches!(prior, Prior::Abandoned { switch_subject } if switch_subject == subject)
}

/// DR-1: the redemption commits first, so the commit finds a terminal challenge and writes nothing.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_1_a_commit_after_the_redemption_is_abandoned_and_writes_nothing() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();
    let req = request("subject-a", &c, &p, &shown.state, false, "ch-dr1", "s1");
    assert_eq!(
        issue_ticket(&d, "ch-dr1", "t1", "subject-a", &c).await,
        SwitchIssueOutcome::Issued
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr1", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
    match run_commit(&d, &req).await {
        CommitOutcome::Prior(prior) => assert!(abandoned_by(&prior, "subject-a"), "{prior:?}"),
        other => panic!("expected a terminal challenge, got {other:?}"),
    }
    nothing_committed(&d, "ch-dr1", &p).await;
    assert_eq!(submissions_of(&d, "ch-dr1").await, 0);
}

/// DR-2: the commit holds the challenge lock first, so the redemption is `Busy` and consumes
/// nothing; after the commit the ticket is invalid, and the committed consent can still be resumed.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_2_a_redemption_during_the_commit_is_busy_and_invalid_after_it() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let (_, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();
    let req = request("subject-a", &c, &p, &shown.state, false, "ch-dr2", "s1");
    assert_eq!(
        issue_ticket(&d, "ch-dr2", "t1", "subject-a", &c).await,
        SwitchIssueOutcome::Issued
    );
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&req.challenge_digest, "after_membership");
    let commit = {
        let (d, req) = (d.clone(), req.clone());
        tokio::spawn(async move { run_commit(&d, &req).await })
    };
    reached.notified().await;
    assert_eq!(
        redeem_ticket(&d, "ch-dr2", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Busy
    );
    assert!(switch_row(&d, "ch-dr2").await.used_at.is_none());
    proceed.notify_one();
    let attempt = committed(commit.await.unwrap());
    assert_eq!(
        redeem_ticket(&d, "ch-dr2", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert_eq!(
        precheck_ticket(&d, "ch-dr2", "t1").await,
        SwitchPrecheck::Invalid
    );
    assert!(switch_row(&d, "ch-dr2").await.used_at.is_none());
    match run_commit(&d, &req).await {
        CommitOutcome::Prior(Prior::Resend(again)) => assert_eq!(again.id, attempt.id),
        other => panic!("expected the same committed consent, got {other:?}"),
    }
    assert_eq!(attempts_of(&d, &["ch-dr2"]).await, 1);
}

/// DR-3: a re-issue between a redemption's pre-check and its consumption invalidates the old ticket.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_3_a_reissued_ticket_replaces_the_one_that_passed_the_precheck() {
    let d = IsolatedDatabase::create().await;
    let c = client("client-a", HOST_A, false);
    issue_ticket(&d, "ch-dr3", "t1", "subject-a", &c).await;
    assert!(matches!(
        precheck_ticket(&d, "ch-dr3", "t1").await,
        SwitchPrecheck::Valid { .. }
    ));
    assert_eq!(
        issue_ticket(&d, "ch-dr3", "t2", "subject-a", &c).await,
        SwitchIssueOutcome::Issued
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr3", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert!(switch_row(&d, "ch-dr3").await.used_at.is_none());
    assert_eq!(
        redeem_ticket(&d, "ch-dr3", "t2", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
}

/// DR-4: an issue that arrives after the redemption changes nothing.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_4_an_issue_after_the_redemption_is_refused_and_changes_nothing() {
    let d = IsolatedDatabase::create().await;
    let c = client("client-a", HOST_A, false);
    issue_ticket(&d, "ch-dr4", "t1", "subject-a", &c).await;
    redeem_ticket(&d, "ch-dr4", "t1", "client-a", "subject-a").await;
    let before = switch_row(&d, "ch-dr4").await;
    assert_eq!(
        issue_ticket(&d, "ch-dr4", "t2", "subject-a", &c).await,
        SwitchIssueOutcome::Redeemed {
            switch_subject: "subject-a".into()
        }
    );
    assert_eq!(switch_row(&d, "ch-dr4").await, before);
    assert_eq!(before.digest, Some(ticket_digest("t1")));
    assert!(before.used_at.is_some());
    assert_eq!(
        redeemed_of(&d, "ch-dr4").await.as_deref(),
        Some("subject-a")
    );
}

/// DR-5: an issue in flight holds the challenge lock: the commit and the redemption are `Busy`, and
/// both proceed correctly once the issue is done.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_5_an_issue_in_flight_makes_the_commit_and_the_redemption_busy() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let (_, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();

    // A first issue: the commit is busy, then the issue lands and the same commit goes through
    // (a committed challenge and a redeemed one are exclusive, so the redemption is checked on
    // another challenge below).
    let req = request("subject-a", &c, &p, &shown.state, false, "ch-dr5a", "s1");
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&digest("ch-dr5a"), "switch_issue_locked");
    let issuing = {
        let (d, c) = (d.clone(), c.clone());
        tokio::spawn(async move { issue_ticket(&d, "ch-dr5a", "t1", "subject-a", &c).await })
    };
    reached.notified().await;
    assert!(matches!(run_commit(&d, &req).await, CommitOutcome::Busy));
    proceed.notify_one();
    assert_eq!(issuing.await.unwrap(), SwitchIssueOutcome::Issued);
    assert_eq!(attempts_of(&d, &["ch-dr5a"]).await, 0);
    committed(run_commit(&d, &req).await);
    assert_eq!(attempts_of(&d, &["ch-dr5a"]).await, 1);
    assert!(!links(&d, &p).await.is_empty());

    // A re-issue: the redemption of the old ticket is busy and, after the re-issue, invalid.
    issue_ticket(&d, "ch-dr5b", "t1", "subject-a", &c).await;
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&digest("ch-dr5b"), "switch_issue_locked");
    let reissuing = {
        let (d, c) = (d.clone(), c.clone());
        tokio::spawn(async move { issue_ticket(&d, "ch-dr5b", "t2", "subject-a", &c).await })
    };
    reached.notified().await;
    assert_eq!(
        redeem_ticket(&d, "ch-dr5b", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Busy
    );
    proceed.notify_one();
    assert_eq!(reissuing.await.unwrap(), SwitchIssueOutcome::Issued);
    assert_eq!(
        redeem_ticket(&d, "ch-dr5b", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr5b", "t2", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
}

/// DR-6: two redemptions of one ticket race: one is busy, only one consumes.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_6_two_concurrent_redemptions_consume_the_ticket_once() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let c = client("client-a", HOST_A, false);
    issue_ticket(&d, "ch-dr6", "t1", "subject-a", &c).await;
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&digest("ch-dr6"), "switch_redeem_locked");
    let first = {
        let d = d.clone();
        tokio::spawn(
            async move { redeem_ticket(&d, "ch-dr6", "t1", "client-a", "subject-a").await },
        )
    };
    reached.notified().await;
    assert_eq!(
        redeem_ticket(&d, "ch-dr6", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Busy
    );
    proceed.notify_one();
    assert_eq!(first.await.unwrap(), SwitchRedeemOutcome::Redeemed);
    assert_eq!(
        redeem_ticket(&d, "ch-dr6", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert_eq!(
        number(
            &d,
            "SELECT count(*) FROM link_consent_challenges WHERE switch_ticket_used_at IS NOT NULL"
        )
        .await,
        1
    );
}

/// DR-7: a consent screen GET that is recorded late never touches the ticket columns.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_7_a_late_get_record_leaves_the_switch_columns_alone() {
    let d = IsolatedDatabase::create().await;
    let c = client("client-a", HOST_A, false);
    for redeem in [false, true] {
        let challenge = format!("ch-dr7-{redeem}");
        issue_ticket(&d, &challenge, "t1", "subject-a", &c).await;
        if redeem {
            redeem_ticket(&d, &challenge, "t1", "client-a", "subject-a").await;
        }
        let before = switch_row(&d, &challenge).await;
        let mut t = d.database.get_transaction().await.unwrap();
        PostgresLinkConsentStore
            .record_challenge(
                t.connection(),
                &digest(&challenge),
                &c,
                OffsetDateTime::now_utc() + time::Duration::minutes(30),
            )
            .await
            .unwrap();
        t.commit().await.unwrap();
        assert_eq!(switch_row(&d, &challenge).await, before);
        assert_eq!(before.used_at.is_some(), redeem);
    }
}

/// DR-8: a ticket that expired by the database clock consumes no row.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_8_an_expired_ticket_is_not_redeemed() {
    let d = IsolatedDatabase::create().await;
    let c = client("client-a", HOST_A, false);
    issue_ticket(&d, "ch-dr8", "t1", "subject-a", &c).await;
    sqlx::query(
        "UPDATE link_consent_challenges SET switch_ticket_expires_at = clock_timestamp() - interval '1 second' \
          WHERE challenge_digest = $1",
    )
    .bind(digest("ch-dr8"))
    .execute(&d.pool)
    .await
    .unwrap();
    assert_eq!(
        precheck_ticket(&d, "ch-dr8", "t1").await,
        SwitchPrecheck::Invalid
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr8", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert!(switch_row(&d, "ch-dr8").await.used_at.is_none());
    assert_eq!(
        issue_ticket(&d, "ch-dr8", "t2", "subject-a", &c).await,
        SwitchIssueOutcome::Issued
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr8", "t2", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
}

/// An issue of a committed challenge is refused; a redemption with another client or subject than
/// the row's consumes nothing.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn a_committed_challenge_cannot_be_issued_and_a_foreign_redemption_consumes_nothing() {
    let d = IsolatedDatabase::create().await;
    let (_, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();
    committed(
        run_commit(
            &d,
            &request("subject-a", &c, &p, &shown.state, false, "ch-cm", "s1"),
        )
        .await,
    );
    assert_eq!(
        issue_ticket(&d, "ch-cm", "t1", "subject-a", &c).await,
        SwitchIssueOutcome::Committed
    );
    issue_ticket(&d, "ch-fo", "t1", "subject-a", &c).await;
    assert_eq!(
        redeem_ticket(&d, "ch-fo", "t1", "client-other", "subject-a").await,
        SwitchRedeemOutcome::Invalid
    );
    assert_eq!(
        redeem_ticket(&d, "ch-fo", "t1", "client-a", "subject-other").await,
        SwitchRedeemOutcome::Invalid
    );
    assert!(switch_row(&d, "ch-fo").await.used_at.is_none());
}

async fn record_unavailable(d: &IsolatedDatabase, req: &CommitRequest) {
    let mut missing = req.clone();
    missing.profile_nanoid = "no-such-profile".into();
    let out = run_commit(d, &missing).await;
    assert_eq!(rejected(out).kind, RecordedKind::ProfileUnavailable);
}

/// DR-9: the read-only look-up is one statement over the attempt, the submission and the redeemed
/// state: a refusal recorded (and a redemption committed) before it runs is answered as recorded,
/// never as abandoned.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_9_a_recorded_refusal_is_answered_as_recorded_not_abandoned() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let (_, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();
    let req = request("subject-a", &c, &p, &shown.state, false, "ch-dr9", "s1");
    issue_ticket(&d, "ch-dr9", "t1", "subject-a", &c).await;
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&req.challenge_digest, "prior_between");
    let reader = {
        let (d, req) = (d.clone(), req.clone());
        tokio::spawn(async move {
            prior_of(
                &d,
                "ch-dr9",
                &req.subject,
                &req.submission_id,
                &req.body_digest,
            )
            .await
        })
    };
    reached.notified().await;
    record_unavailable(&d, &req).await;
    assert_eq!(
        redeem_ticket(&d, "ch-dr9", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
    proceed.notify_one();
    match reader.await.unwrap() {
        Prior::Recorded(r) => assert_eq!(r.kind, RecordedKind::ProfileUnavailable),
        other => panic!("expected the recorded refusal, got {other:?}"),
    }
    assert!(matches!(
        prior_of(&d, "ch-dr9", "subject-a", "s1", "another-body").await,
        Prior::BodyMismatch
    ));
    let unrecorded = prior_of(&d, "ch-dr9", "subject-a", "s2", "body-s2").await;
    assert!(abandoned_by(&unrecorded, "subject-a"), "{unrecorded:?}");
    nothing_committed(&d, "ch-dr9", &p).await;
}

/// DR-10: a commit that ends in a recorded refusal holds the challenge lock like any commit: the
/// redemption is busy meanwhile, succeeds afterwards, and the recorded refusal keeps its answer.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn dr_10_a_refusal_in_flight_makes_the_redemption_busy_and_keeps_its_answer() {
    let d = std::sync::Arc::new(IsolatedDatabase::create().await);
    let (account, p) = person(&d, "subject-a").await;
    let c = client("client-a", HOST_A, false);
    let (shown, _) = choice(&d, "subject-a", &c, &p).await.unwrap();
    let req = request("subject-a", &c, &p, &shown.state, false, "ch-dr10", "s1");
    {
        let mut conn = d.database.connection().await.unwrap();
        let loaded = d
            .database
            .account_repository()
            .load(&mut conn, account.id())
            .await
            .unwrap();
        d.database
            .account_repository()
            .save(
                &mut conn,
                Account::ban(
                    account.id().clone(),
                    "test".to_owned(),
                    loaded.version().clone(),
                ),
            )
            .await
            .unwrap();
    }
    issue_ticket(&d, "ch-dr10", "t1", "subject-a", &c).await;
    let (reached, proceed) =
        super::super::super::link_consent::stop::arm(&req.challenge_digest, "after_membership");
    let commit = {
        let (d, req) = (d.clone(), req.clone());
        tokio::spawn(async move { run_commit(&d, &req).await })
    };
    reached.notified().await;
    assert_eq!(
        redeem_ticket(&d, "ch-dr10", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Busy
    );
    assert!(switch_row(&d, "ch-dr10").await.used_at.is_none());
    proceed.notify_one();
    assert_eq!(
        rejected(commit.await.unwrap()).kind,
        RecordedKind::ProfileUnavailable
    );
    assert_eq!(
        redeem_ticket(&d, "ch-dr10", "t1", "client-a", "subject-a").await,
        SwitchRedeemOutcome::Redeemed
    );
    match prior_of(&d, "ch-dr10", "subject-a", "s1", &req.body_digest).await {
        Prior::Recorded(r) => assert_eq!(r.kind, RecordedKind::ProfileUnavailable),
        other => panic!("expected the recorded refusal, got {other:?}"),
    }
    assert!(matches!(
        prior_of(&d, "ch-dr10", "subject-a", "s1", "another-body").await,
        Prior::BodyMismatch
    ));
    let a = prior_of(&d, "ch-dr10", "subject-a", "s2", "body-s2").await;
    assert!(abandoned_by(&a, "subject-a"), "{a:?}");
    let b = prior_of(&d, "ch-dr10", "subject-b", "s3", "body-s3").await;
    assert!(abandoned_by(&b, "subject-a"), "{b:?}");
    nothing_committed(&d, "ch-dr10", &p).await;
    assert_eq!(submissions_of(&d, "ch-dr10").await, 1);
}
