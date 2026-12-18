//! U5 `link-management-server`: the management store against a real PostgreSQL: the permission
//! table, the role races (stop points exist only in the driver's test build), the one-time unlink,
//! the private setting against the relay, the revocation decision of a `(grant_subject, client)` pair
//! and the status / `relink_available` table.
use super::consent::{
    admit_with, client, committed, consent, grant_id, link_of, member, person, seed_subject,
    HOST_A, HOST_X, HOST_Y,
};
use super::*;
use crate::database::postgres::link_consent::stop;
use crate::database::postgres::link_management::PostgresLinkManagementStore;
use kernel::interfaces::link_management::*;
use kernel::prelude::entity::OrgRole;
use std::sync::Arc;
use std::time::Duration;

async fn auth(d: &IsolatedDatabase, subject: &str) -> AuthAccountId {
    AuthAccountId::new(
        sqlx::query_scalar::<_, i64>("SELECT id FROM auth_accounts WHERE client_id = $1")
            .bind(subject)
            .fetch_one(&d.pool)
            .await
            .unwrap(),
    )
}

fn nano(p: &Profile) -> String {
    p.nanoid().as_ref().to_owned()
}

async fn do_list(
    d: &IsolatedDatabase,
    who: &AuthAccountId,
    p: &Profile,
) -> ManageResult<LinkListView> {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkManagementStore
        .list(t.connection(), who, &nano(p))
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn do_patch(
    d: &IsolatedDatabase,
    who: &AuthAccountId,
    p: &Profile,
    link: &str,
    on: bool,
) -> ManageResult<LinkItem> {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkManagementStore
        .set_private(t.connection(), who, &nano(p), link, on)
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn do_unlink(
    d: &IsolatedDatabase,
    who: &AuthAccountId,
    p: &Profile,
    link: &str,
) -> ManageResult<UnlinkDone> {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkManagementStore
        .unlink(t.connection(), who, &nano(p), link)
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

async fn audit_count(d: &IsolatedDatabase, kind: &str, link: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM link_audits WHERE kind = $1 AND link_id = $2")
        .bind(kind)
        .bind(link)
        .fetch_one(&d.pool)
        .await
        .unwrap()
}

async fn bodies_of(d: &IsolatedDatabase, link: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM post_relay_bodies WHERE link_id = $1")
        .bind(link)
        .fetch_one(&d.pool)
        .await
        .unwrap()
}

/// (state, generation, perm_receive_private, unlink_reason) of a link row.
async fn row(d: &IsolatedDatabase, link: &str) -> (String, i64, bool, Option<String>) {
    sqlx::query_as(
        "SELECT state, generation, perm_receive_private, unlink_reason FROM profile_links WHERE id = $1",
    )
    .bind(link)
    .fetch_one(&d.pool)
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn new_link(
    d: &IsolatedDatabase,
    subject: &str,
    client_id: &str,
    origin: &str,
    requests_private: bool,
    include_private: bool,
    p: &Profile,
    challenge: &str,
) -> String {
    let c = client(client_id, origin, requests_private);
    committed(consent(d, subject, &c, p, include_private, challenge).await).link_id
}

/// An organization with one Profile for each of its two accounts' worth of roles.
struct Roles {
    org: Account,
    profiles: Vec<Profile>,
    owner: AuthAccountId,
    admin: AuthAccountId,
    member: AuthAccountId,
    outsider: AuthAccountId,
    admin_account: Account,
}

async fn roles(d: &IsolatedDatabase) -> Roles {
    let (org, profiles) = fixture(&d.database, 2, false).await;
    let (owner_account, _) = person(d, "s-owner").await;
    let (admin_account, _) = person(d, "s-admin").await;
    let (member_account, _) = person(d, "s-member").await;
    person(d, "s-outsider").await;
    member(d, &org, &owner_account, "owner").await;
    member(d, &org, &admin_account, "admin").await;
    member(d, &org, &member_account, "member").await;
    Roles {
        org,
        profiles,
        owner: auth(d, "s-owner").await,
        admin: auth(d, "s-admin").await,
        member: auth(d, "s-member").await,
        outsider: auth(d, "s-outsider").await,
        admin_account,
    }
}

fn shown(r: &ManageResult<LinkListView>) -> String {
    match r {
        Ok(v) => format!(
            "200 can_manage={} org_role={:?} org_name={:?}",
            v.viewer.can_manage, v.viewer.org_role, v.viewer.org_name
        ),
        Err(e) => format!("{e:?}"),
    }
}

/// LM-02: individual owner / another person / organization Owner, Admin, Member and a non-member
/// x list, set private, unlink. A refused request writes nothing: no link change, no audit, no
/// cancelled body.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm02_the_permission_table_for_list_set_private_and_unlink() {
    let d = IsolatedDatabase::create().await;
    let now = clock();
    physical(&d.database, now).await;
    let r = roles(&d).await;
    let (alice_account, alice) = person(&d, "s-alice").await;
    let _ = alice_account;
    person(&d, "s-bob").await;
    let (alice_auth, bob_auth) = (auth(&d, "s-alice").await, auth(&d, "s-bob").await);

    // (label, profile, consenting subject, caller, can list, can manage, expected role)
    #[allow(clippy::type_complexity)]
    let cases: Vec<(
        &str,
        &Profile,
        &str,
        &AuthAccountId,
        bool,
        bool,
        Option<OrgRole>,
    )> = vec![
        (
            "personal owner",
            &alice,
            "s-alice",
            &alice_auth,
            true,
            true,
            None,
        ),
        (
            "personal other person",
            &alice,
            "s-alice",
            &bob_auth,
            false,
            false,
            None,
        ),
        (
            "org owner",
            &r.profiles[0],
            "s-owner",
            &r.owner,
            true,
            true,
            Some(OrgRole::Owner),
        ),
        (
            "org admin",
            &r.profiles[0],
            "s-owner",
            &r.admin,
            true,
            true,
            Some(OrgRole::Admin),
        ),
        (
            "org member",
            &r.profiles[0],
            "s-owner",
            &r.member,
            true,
            false,
            Some(OrgRole::Member),
        ),
        (
            "org non-member",
            &r.profiles[0],
            "s-owner",
            &r.outsider,
            false,
            false,
            None,
        ),
    ];
    eprintln!("[LM-02] actor | list | set_private(off) | unlink | writes(link changes, audits, cancelled bodies)");
    for (n, (label, profile, consenter, caller, can_list, can_manage, role)) in
        cases.into_iter().enumerate()
    {
        let link = new_link(
            &d,
            consenter,
            &format!("client-{n}"),
            &format!("https://svc-{n}.example"),
            true,
            true,
            profile,
            &format!("ch-m{n}"),
        )
        .await;
        assert_eq!(
            admit_with(
                &d.database,
                profile,
                &format!("m{n}-private"),
                Some(true),
                now
            )
            .await,
            Admission::Queued
        );
        assert_eq!(bodies_of(&d, &link).await, 1, "{label}");
        let before = row(&d, &link).await;

        let listed = do_list(&d, caller, profile).await;
        let list_line = shown(&listed);
        match (&listed, can_list) {
            (Ok(view), true) => {
                assert_eq!(view.viewer.can_manage, can_manage, "{label}");
                assert_eq!(view.viewer.org_role, role, "{label}");
                // ON-1: the organization's name exactly when there is an organization role.
                assert_eq!(
                    view.viewer.org_name,
                    role.map(|_| r.org.name().as_ref().to_owned()),
                    "{label}"
                );
                assert_eq!(
                    view.viewer.org_name.is_none(),
                    view.viewer.org_role.is_none(),
                    "{label}"
                );
                assert!(view.items.iter().any(|i| i.link.id == link), "{label}");
            }
            (Err(ManageDenied::NotPermitted), false) => {}
            other => panic!("{label}: list {other:?}"),
        }

        let patched = do_patch(&d, caller, profile, &link, false).await;
        let patch_line = format!(
            "{:?}",
            patched.as_ref().map(|i| i.link.perm_receive_private)
        );
        if can_manage {
            assert!(!patched.unwrap().link.perm_receive_private, "{label}");
            assert_eq!(
                bodies_of(&d, &link).await,
                0,
                "{label}: cancelled by the change"
            );
            assert_eq!(audit_count(&d, "link_private_changed", &link).await, 1);
        } else {
            assert_eq!(patched.unwrap_err(), ManageDenied::NotPermitted, "{label}");
            assert_eq!(row(&d, &link).await, before, "{label}: nothing changed");
            assert_eq!(bodies_of(&d, &link).await, 1, "{label}: nothing cancelled");
            assert_eq!(audit_count(&d, "link_private_changed", &link).await, 0);
        }

        let unlinked = do_unlink(&d, caller, profile, &link).await;
        let unlink_line = format!("{:?}", unlinked.as_ref().map(|_| "204"));
        let after = row(&d, &link).await;
        if can_manage {
            let done = unlinked.unwrap();
            assert_eq!(done.link_id, link);
            assert_eq!(after.0, "unlinked", "{label}");
            assert_eq!(after.1, before.1 + 1, "{label}");
            assert_eq!(audit_count(&d, "link_unlinked", &link).await, 1);
            // The pair is revoked for the subject who consented, never for the manager who unlinked.
            assert_eq!(done.revoke.unwrap().subject, consenter, "{label}");
        } else {
            assert_eq!(unlinked.unwrap_err(), ManageDenied::NotPermitted, "{label}");
            assert_eq!(after.0, "active", "{label}");
            assert_eq!(after.1, before.1, "{label}: no generation change");
            assert_eq!(audit_count(&d, "link_unlinked", &link).await, 0);
            assert_eq!(bodies_of(&d, &link).await, 1, "{label}: nothing cancelled");
        }
        eprintln!(
            "[LM-02] {label} | {list_line} | {patch_line} | {unlink_line} | state={} gen={} audits={}",
            after.0,
            after.1,
            audit_count(&d, "link_private_changed", &link).await
                + audit_count(&d, "link_unlinked", &link).await
        );
    }
    // Unknown Profile and unknown link.
    let mut t = d.database.get_transaction().await.unwrap();
    assert_eq!(
        PostgresLinkManagementStore
            .list(t.connection(), &alice_auth, "no-such-profile")
            .await
            .unwrap()
            .unwrap_err(),
        ManageDenied::NotFound
    );
    t.commit().await.unwrap();
    assert_eq!(
        do_unlink(&d, &alice_auth, &alice, "no-such-link")
            .await
            .unwrap_err(),
        ManageDenied::NotFound
    );
    // A non-manager learns nothing about the link: 403 before 404.
    assert_eq!(
        do_unlink(&d, &r.member, &r.profiles[0], "no-such-link")
            .await
            .unwrap_err(),
        ManageDenied::NotPermitted
    );
    // The audit names the actor (the personal account of the member) and the role.
    let (role_name, actor, subject): (Option<String>, i64, Option<String>) = sqlx::query_as(
        "SELECT actor_role, actor_account_id, actor_subject FROM link_audits \
          WHERE kind = 'link_unlinked' AND actor_subject = 's-owner'",
    )
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!(role_name.as_deref(), Some("owner"));
    assert_ne!(actor, 0);
    assert_eq!(subject.as_deref(), Some("s-owner"));
    let admin_audit: (Option<String>, i64) = sqlx::query_as(
        "SELECT actor_role, actor_account_id FROM link_audits WHERE kind = 'link_unlinked' AND actor_subject = 's-admin'",
    )
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!(admin_audit.0.as_deref(), Some("admin"));
    assert_eq!(admin_audit.1, *r.admin_account.id().as_ref());
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Patch,
    Unlink,
}

#[derive(Clone, Copy, Debug)]
enum Change {
    Demote,
    Deactivate,
    Remove,
}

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

async fn run_op(
    d: &IsolatedDatabase,
    who: &AuthAccountId,
    p: &Profile,
    link: &str,
    op: Op,
) -> ManageResult<()> {
    match op {
        Op::Patch => do_patch(d, who, p, link, false).await.map(|_| ()),
        Op::Unlink => do_unlink(d, who, p, link).await.map(|_| ()),
    }
}

/// LM-03: a role change that commits BEFORE the manage check wins (403, nothing written); one that
/// starts while the operation holds the membership lock waits and applies AFTER it (the operation
/// was valid when it was committed). Never "the change committed first and the operation still
/// committed". Both operations x every kind of change, 3 rounds each.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm03_a_role_change_racing_a_management_operation_is_serialized_either_way() {
    let mut runs = 0;
    for op in [Op::Patch, Op::Unlink] {
        for change in [Change::Demote, Change::Deactivate, Change::Remove] {
            for round in 0..3 {
                let label = format!("{op:?} {change:?} round {round}");
                // 1. The change commits while the operation is paused before its membership check.
                let d = Arc::new(IsolatedDatabase::create().await);
                let r = roles(&d).await;
                let link = new_link(
                    &d,
                    "s-owner",
                    "client-r",
                    HOST_A,
                    true,
                    true,
                    &r.profiles[0],
                    "ch-r",
                )
                .await;
                let before = row(&d, &link).await;
                let key = nano(&r.profiles[0]);
                let (reached, proceed) = stop::arm(&key, "mgmt_before_membership");
                let task = {
                    let (d, who, p, link) = (
                        d.clone(),
                        r.admin.clone(),
                        r.profiles[0].clone(),
                        link.clone(),
                    );
                    tokio::spawn(async move { run_op(&d, &who, &p, &link, op).await })
                };
                reached.notified().await;
                change_membership(&d, &r.org, &r.admin_account, change).await;
                proceed.notify_one();
                assert_eq!(
                    task.await.unwrap(),
                    Err(ManageDenied::NotPermitted),
                    "{label}"
                );
                assert_eq!(row(&d, &link).await, before, "{label}: nothing written");
                assert_eq!(
                    audit_count(&d, "link_private_changed", &link).await,
                    0,
                    "{label}"
                );
                assert_eq!(audit_count(&d, "link_unlinked", &link).await, 0, "{label}");

                // 2. The change starts while the operation holds the membership lock: it waits.
                let d = Arc::new(IsolatedDatabase::create().await);
                let r = roles(&d).await;
                let link = new_link(
                    &d,
                    "s-owner",
                    "client-r",
                    HOST_A,
                    true,
                    true,
                    &r.profiles[0],
                    "ch-r",
                )
                .await;
                let key = nano(&r.profiles[0]);
                let (reached, proceed) = stop::arm(&key, "mgmt_after_membership");
                let task = {
                    let (d, who, p, link) = (
                        d.clone(),
                        r.admin.clone(),
                        r.profiles[0].clone(),
                        link.clone(),
                    );
                    tokio::spawn(async move { run_op(&d, &who, &p, &link, op).await })
                };
                reached.notified().await;
                let racing = {
                    let (d, org, admin) = (d.clone(), r.org.clone(), r.admin_account.clone());
                    tokio::spawn(async move { change_membership(&d, &org, &admin, change).await })
                };
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(
                    !racing.is_finished(),
                    "{label}: the change waits for the operation"
                );
                proceed.notify_one();
                assert_eq!(task.await.unwrap(), Ok(()), "{label}");
                racing.await.unwrap();
                let after = row(&d, &link).await;
                match op {
                    Op::Patch => {
                        assert!(!after.2, "{label}");
                        assert_eq!(audit_count(&d, "link_private_changed", &link).await, 1);
                    }
                    Op::Unlink => {
                        assert_eq!(after.0, "unlinked", "{label}");
                        assert_eq!(audit_count(&d, "link_unlinked", &link).await, 1);
                    }
                }
                let role: Option<String> = sqlx::query_scalar(
                    "SELECT actor_role FROM link_audits WHERE link_id = $1 AND kind <> 'link_consented'",
                )
                .bind(&link)
                .fetch_one(&d.pool)
                .await
                .unwrap();
                assert_eq!(
                    role.as_deref(),
                    Some("admin"),
                    "{label}: acted as the Admin it was"
                );
                runs += 1;
            }
        }
    }
    eprintln!(
        "[LM-03] {runs} rounds of a change racing an operation, both orders each: 0 violations"
    );
}

/// LM-04: one unlink succeeds, the rest are 409 and write nothing; generation +1; unsent bodies
/// cancelled; the collection is not handed over; stopped and auto-unlinked rows are 409.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm04_an_unlink_happens_once_and_never_hands_the_collection_over() {
    let d = Arc::new(IsolatedDatabase::create().await);
    let now = clock();
    physical(&d.database, now).await;
    let (account, p) = person(&d, "s-one").await;
    let _ = account;
    let who = auth(&d, "s-one").await;

    // Y first, X second: X took the collection from Y (a new link takes it, E2).
    let y = new_link(&d, "s-one", "client-y", HOST_Y, false, false, &p, "ch-y").await;
    let x = new_link(&d, "s-one", "client-x", HOST_X, true, true, &p, "ch-x").await;
    let view = do_list(&d, &who, &p).await.unwrap();
    assert_eq!(
        view.collection.as_ref().map(|c| c.link_id.as_str()),
        Some(x.as_str())
    );
    assert_eq!(view.collection.unwrap().origin, HOST_X);
    assert_eq!(
        admit_with(&d.database, &p, "unsent", Some(false), now).await,
        Admission::Queued
    );
    assert_eq!(bodies_of(&d, &x).await, 1);
    let gen_before = row(&d, &x).await.1;

    assert!(do_unlink(&d, &who, &p, &x).await.is_ok());
    assert_eq!(row(&d, &x).await.1, gen_before + 1);
    assert_eq!(row(&d, &x).await.3.as_deref(), Some("owner"));
    purge(&d.database, &p, now).await;
    assert_eq!(bodies_of(&d, &x).await, 0, "unsent bodies were cancelled");
    consistent(&d.database, now).await;
    // Nobody inherits the collection; the list says so, and the outbox of the Profile stays empty.
    assert_eq!(super::consent::active_collections(&d, &p).await, 0);
    let view = do_list(&d, &who, &p).await.unwrap();
    assert!(view.collection.is_none());
    assert!(
        !link_of(&d, &p, "client-y").await.6,
        "Y was not given the collection"
    );
    assert_ne!(
        admit_with(&d.database, &p, "after-unlink", Some(false), now).await,
        Admission::Queued
    );
    // The row, its client and its origin stay.
    let kept: (Option<String>, String) =
        sqlx::query_as("SELECT client_id, origin FROM profile_links WHERE id = $1")
            .bind(&x)
            .fetch_one(&d.pool)
            .await
            .unwrap();
    assert_eq!(kept, (Some("client-x".into()), HOST_X.into()));

    // Again: 409, nothing changes, no second audit.
    let snapshot = row(&d, &x).await;
    assert_eq!(
        do_unlink(&d, &who, &p, &x).await.unwrap_err(),
        ManageDenied::AlreadyUnlinked
    );
    assert_eq!(
        do_patch(&d, &who, &p, &x, false).await.unwrap_err(),
        ManageDenied::AlreadyUnlinked
    );
    assert_eq!(row(&d, &x).await, snapshot);
    assert_eq!(audit_count(&d, "link_unlinked", &x).await, 1);

    // Two at once: exactly one 204 and one 409, one audit, one generation.
    for round in 0..5 {
        let id = new_link(
            &d,
            "s-one",
            &format!("client-c{round}"),
            &format!("https://concurrent-{round}.example"),
            false,
            false,
            &p,
            &format!("ch-c{round}"),
        )
        .await;
        let gen = row(&d, &id).await.1;
        let spawn = || {
            let (d, who, p, id) = (d.clone(), who.clone(), p.clone(), id.clone());
            tokio::spawn(async move { do_unlink(&d, &who, &p, &id).await.map(|_| ()) })
        };
        let (a, b) = (spawn(), spawn());
        let mut got = vec![a.await.unwrap(), b.await.unwrap()];
        got.sort_by_key(|r| r.is_err());
        assert_eq!(
            got,
            vec![Ok(()), Err(ManageDenied::AlreadyUnlinked)],
            "round {round}"
        );
        assert_eq!(row(&d, &id).await.1, gen + 1, "round {round}");
        assert_eq!(
            audit_count(&d, "link_unlinked", &id).await,
            1,
            "round {round}"
        );
    }

    // Stopped (operator) and auto-unlinked rows: 409 for both operations, nothing written.
    for (reason, status) in [
        ("operator", LinkStatus::Stopped),
        ("account_deactivated", LinkStatus::Unlinked),
    ] {
        let id = new_link(
            &d,
            "s-one",
            &format!("client-{reason}"),
            &format!("https://{reason}.example"),
            true,
            true,
            &p,
            &format!("ch-{reason}"),
        )
        .await;
        sqlx::query(
            "UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = $2, \
                generation = generation + 1 WHERE id = $1",
        )
        .bind(&id)
        .bind(reason)
        .execute(&d.pool)
        .await
        .unwrap();
        let snapshot = row(&d, &id).await;
        assert_eq!(
            do_unlink(&d, &who, &p, &id).await.unwrap_err(),
            ManageDenied::AlreadyUnlinked,
            "{reason}"
        );
        assert_eq!(
            do_patch(&d, &who, &p, &id, true).await.unwrap_err(),
            ManageDenied::AlreadyUnlinked,
            "{reason}"
        );
        assert_eq!(
            do_patch(&d, &who, &p, &id, false).await.unwrap_err(),
            ManageDenied::AlreadyUnlinked,
            "{reason}"
        );
        assert_eq!(row(&d, &id).await, snapshot, "{reason}");
        assert_eq!(audit_count(&d, "link_unlinked", &id).await, 0, "{reason}");
        assert_eq!(
            audit_count(&d, "link_private_changed", &id).await,
            0,
            "{reason}"
        );
        let item = do_list(&d, &who, &p)
            .await
            .unwrap()
            .items
            .into_iter()
            .find(|i| i.link.id == id)
            .unwrap();
        assert_eq!(item.status, status, "{reason}");
        assert_eq!(item.link.unlink_reason.as_deref(), Some(reason));
        // The permissions of a past link are still reported.
        assert!(item.link.perm_sign && item.link.perm_receive);
    }
    let _ = y;
}

/// LM-05: the private setting changes the Emumet setting only: the grant, the token and the peer are
/// untouched, unsent private and unclassified bodies are cancelled when it is turned off and never
/// come back, a link that never asked for it cannot be turned on, and the relay follows the setting
/// with and without the collection.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm05_the_private_setting_changes_only_the_setting_and_the_relay_follows_it() {
    let d = IsolatedDatabase::create().await;
    let now = clock();
    physical(&d.database, now).await;
    let (_, p) = person(&d, "s-p").await;
    let who = auth(&d, "s-p").await;

    let a = new_link(&d, "s-p", "client-a", HOST_A, true, true, &p, "ch-a").await;
    let grant = grant_id(&d, &a).await;
    let seq = link_of(&d, &p, "client-a").await.8;
    assert!(
        link_of(&d, &p, "client-a").await.6,
        "A holds the collection"
    );
    for (receipt, audience) in [
        ("public", Some(false)),
        ("private", Some(true)),
        ("unclassified", None),
    ] {
        assert_eq!(
            admit_with(&d.database, &p, receipt, audience, now).await,
            Admission::Queued,
            "{receipt}"
        );
    }
    assert_eq!(bodies_of(&d, &a).await, 3);

    // Off: the unsent private and unclassified bodies are cancelled in the same transaction.
    let item = do_patch(&d, &who, &p, &a, false).await.unwrap();
    assert!(!item.link.perm_receive_private);
    assert!(item.link.perm_receive && item.link.perm_sign && item.link.perm_collection);
    assert_eq!(bodies_of(&d, &a).await, 1);
    assert_eq!(
        number(
            &d,
            "SELECT count(*) FROM post_relay_bodies WHERE receipt = 'public'"
        )
        .await,
        1
    );
    consistent(&d.database, now).await;
    assert_eq!(audit_count(&d, "link_private_changed", &a).await, 1);
    let (before, after): (serde_json::Value, serde_json::Value) = sqlx::query_as(
        "SELECT before_value, after_value FROM link_audits WHERE link_id = $1 AND kind = 'link_private_changed'",
    )
    .bind(&a)
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!(before["receive_private"], true);
    assert_eq!(after["receive_private"], false);
    assert_eq!(after["cancelled_bodies"], 2);
    // The grant and the token are untouched.
    assert_eq!(grant_id(&d, &a).await, grant);
    assert_eq!(link_of(&d, &p, "client-a").await.8, seq);

    // With the collection and the setting off, private and unclassified bodies are not accepted
    // (so never sent); a public one is.
    assert_eq!(
        admit_with(&d.database, &p, "private-2", Some(true), now).await,
        Admission::Unlinked
    );
    assert_eq!(
        admit_with(&d.database, &p, "unclassified-2", None, now).await,
        Admission::Unlinked
    );
    assert_eq!(
        admit_with(&d.database, &p, "public-2", Some(false), now).await,
        Admission::Queued
    );

    // The same value: 200, nothing written, no second audit.
    let snapshot = row(&d, &a).await;
    assert!(
        !do_patch(&d, &who, &p, &a, false)
            .await
            .unwrap()
            .link
            .perm_receive_private
    );
    assert_eq!(row(&d, &a).await, snapshot);
    assert_eq!(audit_count(&d, "link_private_changed", &a).await, 1);

    // On again: the cancelled bodies do not come back; new private bodies are accepted.
    let bodies = bodies_of(&d, &a).await;
    assert!(
        do_patch(&d, &who, &p, &a, true)
            .await
            .unwrap()
            .link
            .perm_receive_private
    );
    assert_eq!(bodies_of(&d, &a).await, bodies);
    assert_eq!(audit_count(&d, "link_private_changed", &a).await, 2);
    assert_eq!(
        admit_with(&d.database, &p, "private-3", Some(true), now).await,
        Admission::Queued
    );
    assert_eq!(grant_id(&d, &a).await, grant);

    // A link that never asked for the private permission cannot be turned on; the off value is a
    // harmless no-op. It takes the collection from A, so A is now a link without the collection.
    let b = new_link(&d, "s-p", "client-b", HOST_X, false, true, &p, "ch-b").await;
    assert!(!row(&d, &b).await.2);
    let snapshot = row(&d, &b).await;
    assert_eq!(
        do_patch(&d, &who, &p, &b, true).await.unwrap_err(),
        ManageDenied::PrivateNotRequested
    );
    assert_eq!(row(&d, &b).await, snapshot);
    assert!(
        !do_patch(&d, &who, &p, &b, false)
            .await
            .unwrap()
            .link
            .perm_receive_private
    );
    assert_eq!(audit_count(&d, "link_private_changed", &b).await, 0);

    // A link without the collection can be changed too; its setting is only the setting.
    assert!(!link_of(&d, &p, "client-a").await.6);
    assert!(
        !do_patch(&d, &who, &p, &a, false)
            .await
            .unwrap()
            .link
            .perm_receive_private
    );
    assert_eq!(audit_count(&d, "link_private_changed", &a).await, 3);

    // A link without the receive permission cannot be turned on either, even if it asked.
    let c = new_link(&d, "s-p", "client-c", HOST_Y, true, false, &p, "ch-c").await;
    sqlx::query("UPDATE profile_links SET perm_receive = false WHERE id = $1")
        .bind(&c)
        .execute(&d.pool)
        .await
        .unwrap();
    assert_eq!(
        do_patch(&d, &who, &p, &c, true).await.unwrap_err(),
        ManageDenied::PrivateNotRequested
    );
    assert_eq!(audit_count(&d, "link_private_changed", &c).await, 0);
}

fn spawn_unlink(
    d: &Arc<IsolatedDatabase>,
    who: &AuthAccountId,
    p: &Profile,
    id: &str,
) -> tokio::task::JoinHandle<ManageResult<UnlinkDone>> {
    let (d, who, p, id) = (d.clone(), who.clone(), p.clone(), id.to_owned());
    tokio::spawn(async move { do_unlink(&d, &who, &p, &id).await })
}

fn pair(subject: &str, client: &str) -> GrantPair {
    GrantPair {
        subject: subject.into(),
        client_id: client.into(),
    }
}

async fn active_grant(d: &IsolatedDatabase, pair: &GrantPair) -> bool {
    let mut t = d.database.get_transaction().await.unwrap();
    let out = PostgresLinkManagementStore
        .has_active_grant(t.connection(), pair)
        .await
        .unwrap();
    t.commit().await.unwrap();
    out
}

/// LM-06 (the decision half; the Hydra call and the re-link ordering are tested at the HTTP level):
/// only the unlink that takes a `(grant_subject, client)` pair from one active link to none decides
/// to revoke, whoever unlinked, and of two concurrent last unlinks of one pair exactly one does.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm06_only_the_last_unlink_of_a_pair_decides_to_revoke() {
    let d = Arc::new(IsolatedDatabase::create().await);
    let r = roles(&d).await;
    let (p0, p1) = (&r.profiles[0], &r.profiles[1]);
    let c = "client-pair";

    // Two Profiles, one pair. The first unlink leaves one: no revocation. The second (by somebody
    // else) is the last: revoke the pair of the CONSENTING subject, not of the one who unlinked.
    let l0 = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-p0").await;
    let l1 = new_link(&d, "s-admin", c, HOST_A, false, false, p1, "ch-p1").await;
    assert_eq!(do_unlink(&d, &r.admin, p0, &l0).await.unwrap().revoke, None);
    assert!(active_grant(&d, &pair("s-admin", c)).await);
    assert_eq!(
        do_unlink(&d, &r.owner, p1, &l1).await.unwrap().revoke,
        Some(pair("s-admin", c))
    );
    assert!(!active_grant(&d, &pair("s-admin", c)).await);
    // An unlink of an already unlinked row never decides anything.
    assert_eq!(
        do_unlink(&d, &r.admin, p1, &l1).await.unwrap_err(),
        ManageDenied::AlreadyUnlinked
    );

    // Another subject's link of the same client is another pair.
    let other = new_link(&d, "s-owner", c, HOST_A, false, false, p0, "ch-other").await;
    let mine = new_link(&d, "s-admin", c, HOST_A, false, false, p1, "ch-mine").await;
    assert_eq!(
        do_unlink(&d, &r.admin, p1, &mine).await.unwrap().revoke,
        Some(pair("s-admin", c)),
        "the Owner's link of the same client does not keep the Admin's pair alive"
    );
    assert_eq!(
        do_unlink(&d, &r.owner, p0, &other).await.unwrap().revoke,
        Some(pair("s-owner", c))
    );

    // A link from before the consent flow has no pair: nothing to revoke.
    let (account, mut profiles) = fixture(&d.database, 1, true).await;
    seed_subject(&d, &account, "s-old").await;
    let old = profiles.remove(0);
    let old_link: String = sqlx::query_scalar("SELECT id FROM profile_links WHERE profile_id = $1")
        .bind(old.id().as_ref())
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert_eq!(
        do_unlink(&d, &auth(&d, "s-old").await, &old, &old_link)
            .await
            .unwrap()
            .revoke,
        None
    );

    // Forced interleaving: the first unlink of the pair holds the pair lock before it counts; the
    // second queues on the lock, then (after the first commits) counts zero. One decision, the
    // second one's.
    let l0 = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-p0b").await;
    let l1 = new_link(&d, "s-admin", c, HOST_A, false, false, p1, "ch-p1b").await;
    let (reached, proceed) = stop::arm(&l0, "mgmt_after_pair_lock");
    let first = spawn_unlink(&d, &r.admin, p0, &l0);
    reached.notified().await;
    let second = spawn_unlink(&d, &r.admin, p1, &l1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        !second.is_finished(),
        "the second unlink of the pair waits for the first"
    );
    proceed.notify_one();
    assert_eq!(first.await.unwrap().unwrap().revoke, None);
    assert_eq!(
        second.await.unwrap().unwrap().revoke,
        Some(pair("s-admin", c))
    );

    // Unforced: both at once, 10 rounds. Exactly one decision per round.
    let mut rounds = 0;
    for round in 0..10 {
        let l0 = new_link(
            &d,
            "s-admin",
            c,
            HOST_A,
            false,
            false,
            p0,
            &format!("ch-r0-{round}"),
        )
        .await;
        let l1 = new_link(
            &d,
            "s-admin",
            c,
            HOST_A,
            false,
            false,
            p1,
            &format!("ch-r1-{round}"),
        )
        .await;
        let (a, b) = (
            spawn_unlink(&d, &r.admin, p0, &l0),
            spawn_unlink(&d, &r.owner, p1, &l1),
        );
        let decisions = [
            a.await.unwrap().unwrap().revoke,
            b.await.unwrap().unwrap().revoke,
        ];
        assert_eq!(
            decisions.iter().filter(|x| x.is_some()).count(),
            1,
            "round {round}: {decisions:?}"
        );
        assert!(!active_grant(&d, &pair("s-admin", c)).await);
        rounds += 1;
    }
    eprintln!("[LM-06] decision: {rounds} concurrent rounds of two last unlinks of one pair: exactly 1 revocation each");

    // After the decision a grant created for the pair (a re-link on any Profile) is visible to the
    // re-check that precedes the Hydra call.
    let l0 = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-last").await;
    assert_eq!(
        do_unlink(&d, &r.admin, p0, &l0).await.unwrap().revoke,
        Some(pair("s-admin", c))
    );
    assert!(!active_grant(&d, &pair("s-admin", c)).await);
    new_link(&d, "s-admin", c, HOST_A, false, false, p1, "ch-relink").await;
    assert!(active_grant(&d, &pair("s-admin", c)).await);
}

/// LM-07: `status` and `relink_available` for every kind of row, as seen by a manager and by a
/// Member; stopped rows are listed and offered nothing.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm07_status_and_relink_available_for_every_kind_of_row() {
    let d = IsolatedDatabase::create().await;
    let r = roles(&d).await;
    let p = &r.profiles[0];
    let end = |id: String, reason: &'static str| {
        let pool = d.pool.clone();
        async move {
            sqlx::query(
                "UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = $2, \
                    generation = generation + 1 WHERE id = $1",
            )
            .bind(id)
            .bind(reason)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // a: unlinked by the owner, then linked again (the same client is active again).
    let a_old = new_link(&d, "s-owner", "client-a", HOST_A, false, false, p, "ch-1").await;
    end(a_old.clone(), "owner").await;
    let a_new = new_link(&d, "s-owner", "client-a", HOST_A, false, false, p, "ch-2").await;
    // b: unlinked by the owner, the client is not linked again.
    let b = new_link(&d, "s-owner", "client-b", HOST_X, false, false, p, "ch-3").await;
    end(b.clone(), "owner").await;
    // c: disconnected by the operator.
    let c = new_link(&d, "s-owner", "client-c", HOST_Y, false, false, p, "ch-4").await;
    end(c.clone(), "operator").await;
    // d: unlinked automatically when the Account was deactivated.
    let dd = new_link(
        &d,
        "s-owner",
        "client-d",
        "https://svc-d.example",
        false,
        false,
        p,
        "ch-5",
    )
    .await;
    end(dd.clone(), "account_deactivated").await;
    // e: a link from before the consent flow (no client), unlinked; compared by origin.
    // f: the same without a client, with an active link of the same origin (client a's origin).
    for (id, origin) in [
        ("legacy-e-link-0000000", "https://svc-e.example"),
        ("legacy-f-link-0000000", HOST_A),
    ] {
        sqlx::query(
            "INSERT INTO profile_links (id, profile_id, owner_account_id, registered_account_version, \
                actor_snapshot, origin, state, perm_sign, perm_receive, perm_collection, unlinked_at, unlink_reason, generation) \
             SELECT $1, $2, owner_account_id, registered_account_version, actor_snapshot, $3, 'unlinked', true, true, false, now(), 'owner', 2 \
               FROM profile_links WHERE id = $4",
        )
        .bind(id)
        .bind(p.id().as_ref())
        .bind(origin)
        .bind(&a_new)
        .execute(&d.pool)
        .await
        .unwrap();
    }

    let expected = [
        (a_old.as_str(), LinkStatus::Unlinked, false),
        (a_new.as_str(), LinkStatus::Active, false),
        (b.as_str(), LinkStatus::Unlinked, true),
        (c.as_str(), LinkStatus::Stopped, false),
        (dd.as_str(), LinkStatus::Unlinked, true),
        ("legacy-e-link-0000000", LinkStatus::Unlinked, true),
        ("legacy-f-link-0000000", LinkStatus::Unlinked, false),
    ];
    eprintln!("[LM-07] row | status | relink_available (manager / member)");
    for (who, manager) in [(&r.owner, true), (&r.admin, true), (&r.member, false)] {
        let view = do_list(&d, who, p).await.unwrap();
        assert_eq!(view.items.len(), expected.len(), "every row is listed");
        for (id, status, relink) in expected {
            let item = view.items.iter().find(|i| i.link.id == id).unwrap();
            assert_eq!(item.status, status, "{id}");
            assert_eq!(
                item.relink_available,
                relink && manager,
                "{id} manager={manager}"
            );
            if manager {
                eprintln!(
                    "[LM-07] {id} | {} | {}",
                    item.status.as_str(),
                    item.relink_available
                );
            }
        }
        // Later links took the collection and were unlinked since: nobody holds it now.
        assert!(view.collection.is_none());
        assert_eq!(view.viewer.can_manage, manager);
    }
    // Everything the consent stored is reported, including the permissions of unlinked rows.
    let view = do_list(&d, &r.owner, p).await.unwrap();
    let item = view.items.iter().find(|i| i.link.id == b).unwrap();
    assert_eq!(item.link.client_id.as_deref(), Some("client-b"));
    assert_eq!(item.link.client_name.as_deref(), Some("name of client-b"));
    assert!(item.link.perm_sign && item.link.perm_receive && item.link.perm_collection);
    assert_eq!(
        item.link.connect_url.as_deref(),
        Some("https://shuttle-x.example/connect")
    );
}

/// LM-06 (the serialization half, CB-05): the pair lock a Hydra revocation holds across its call is
/// the one a consent commit takes before it creates a grant for the pair. While it is held the
/// commit waits (nothing of it is visible), after the release it commits; a wait beyond the bound is
/// `Timeout` with nothing written and no consent recorded, and the same commit succeeds afterwards.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm08_a_consent_commit_for_a_pair_waits_for_the_revocation_holding_its_lock() {
    use crate::database::postgres::link_consent::PostgresLinkConsentStore;
    use kernel::interfaces::database::TransactionManager;
    use kernel::interfaces::link_consent::LinkConsentStore;
    let d = Arc::new(IsolatedDatabase::create().await);
    let r = roles(&d).await;
    let (p0, p1) = (&r.profiles[0], &r.profiles[1]);
    let c = "client-hold";
    let cl = client(c, HOST_A, false);
    let grant = pair("s-admin", c);

    let l0 = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-h0").await;
    assert_eq!(
        do_unlink(&d, &r.admin, p0, &l0).await.unwrap().revoke,
        Some(grant.clone())
    );

    // The revocation: a transaction that holds only the pair lock (here: while "Hydra" is called).
    let mut revocation = d.database.get_transaction().await.unwrap();
    PostgresLinkManagementStore
        .lock_pair(revocation.connection(), &grant)
        .await
        .unwrap();
    assert!(!active_grant(&d, &grant).await);

    let consenting = {
        let (d, cl, p1) = (d.clone(), cl.clone(), p1.clone());
        tokio::spawn(async move { consent(&d, "s-admin", &cl, &p1, false, "ch-h1").await })
    };
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !consenting.is_finished(),
        "the consent commit waits for the revocation"
    );
    assert!(
        !active_grant(&d, &grant).await,
        "nothing of the waiting commit is visible"
    );

    // The revocation ends: the consent commits after it.
    revocation.commit().await.unwrap();
    let attempt = committed(
        tokio::time::timeout(Duration::from_secs(10), consenting)
            .await
            .expect("the commit goes on after the revocation")
            .unwrap(),
    );
    assert!(active_grant(&d, &grant).await);
    assert_eq!(attempt.client_id, c);
    let l1 = attempt.link_id.clone();
    eprintln!("[LM-06/serial] consent commit waited for the held pair lock and committed after its release");

    // The other half: a revocation that starts after the commit sees the grant (nothing to revoke).
    let mut late = d.database.get_transaction().await.unwrap();
    PostgresLinkManagementStore
        .lock_pair(late.connection(), &grant)
        .await
        .unwrap();
    assert!(PostgresLinkManagementStore
        .has_active_grant(late.connection(), &grant)
        .await
        .unwrap());
    late.commit().await.unwrap();

    // The wait is bounded, through the production transaction manager (the 5 s budget that starts at
    // the first gate of a transaction): a lock held longer than the bound is `Timeout` (retryable,
    // 503 on the API), never the budget's `Internal`, and nothing is written.
    let other = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-h2").await;
    assert_eq!(
        do_unlink(&d, &r.admin, p0, &other).await.unwrap().revoke,
        None,
        "the consent's link of p1 is still active"
    );
    assert_eq!(
        do_unlink(&d, &r.admin, p1, &l1).await.unwrap().revoke,
        Some(grant.clone())
    );
    let busy = new_link(&d, "s-admin", c, HOST_A, false, false, p0, "ch-h2b").await;
    let mut stuck = d.database.get_transaction().await.unwrap();
    PostgresLinkManagementStore
        .lock_pair(stuck.connection(), &grant)
        .await
        .unwrap();
    let (shown, _) = super::consent::choice(&d, "s-admin", &cl, p0)
        .await
        .unwrap();
    let submission = super::consent::request(
        "s-admin",
        &cl,
        p0,
        &shown.state,
        false,
        "ch-h3",
        "sub-ch-h3",
    );
    let started = std::time::Instant::now();
    let err = d
        .database
        .transaction({
            let submission = submission.clone();
            move |c| Box::pin(async move { PostgresLinkConsentStore.commit(c, &submission).await })
        })
        .await
        .unwrap_err();
    let waited = started.elapsed();
    assert!(
        matches!(err.current_context(), kernel::KernelError::Timeout),
        "{err:?}"
    );
    assert!(
        waited >= Duration::from_millis(3400) && waited < Duration::from_millis(4800),
        "bounded wait: {waited:?}"
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM link_consent_attempts WHERE challenge_digest = $1",
    )
    .bind(&submission.challenge_digest)
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0, "a timed out commit records nothing");

    let started = std::time::Instant::now();
    let err = d
        .database
        .transaction({
            let (who, nanoid, busy) = (r.admin.clone(), nano(p0), busy.clone());
            move |c| {
                Box::pin(async move {
                    PostgresLinkManagementStore
                        .unlink(c, &who, &nanoid, &busy)
                        .await
                })
            }
        })
        .await
        .unwrap_err();
    let unlink_waited = started.elapsed();
    assert!(
        matches!(err.current_context(), kernel::KernelError::Timeout),
        "{err:?}"
    );
    assert!(
        unlink_waited >= Duration::from_millis(3400) && unlink_waited < Duration::from_millis(4800),
        "bounded wait: {unlink_waited:?}"
    );
    assert_eq!(
        row(&d, &busy).await.0,
        "active",
        "the timed out unlink wrote nothing"
    );
    assert_eq!(audit_count(&d, "link_unlinked", &busy).await, 0);

    stuck.commit().await.unwrap();
    assert!(
        do_unlink(&d, &r.admin, p0, &busy)
            .await
            .unwrap()
            .revoke
            .is_some(),
        "after the release the same unlink goes through"
    );
    committed(consent(&d, "s-admin", &cl, p0, false, "ch-h4").await);
    assert!(active_grant(&d, &grant).await);
    eprintln!("[LM-06/serial] wait bound through the transaction manager: consent commit Timeout after {waited:?}, unlink Timeout after {unlink_waited:?}, nothing written; both succeed after the release");
}

/// LM-02 / CB-01, issuer boundary: the role of a caller comes from the Accounts of the AUTHENTICATED
/// `auth_accounts` row. Another row with the same `sub` under another issuer (here with a personal
/// Account of its own and no membership) does not inherit the Admin role of the first one: 403 on
/// list, PATCH and DELETE, and no link change, audit or cancelled body.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn lm09_a_same_sub_under_another_issuer_does_not_inherit_the_organization_role() {
    let d = IsolatedDatabase::create().await;
    physical(&d.database, clock()).await;
    let r = roles(&d).await;
    let org_profile = &r.profiles[0];
    let link = new_link(
        &d,
        "s-owner",
        "client-issuer",
        "https://svc-issuer.example",
        true,
        true,
        org_profile,
        "ch-issuer",
    )
    .await;
    let before = row(&d, &link).await;

    // The same `sub` as the Admin, another issuer, an Account of its own that is no member.
    let (stranger_account, _) = fixture(&d.database, 1, false).await;
    let other_host = kernel::generate_id();
    let other_auth = kernel::generate_id();
    sqlx::query("INSERT INTO auth_hosts (id, url) VALUES ($1, $2)")
        .bind(other_host)
        .bind(format!("https://other-issuer.example/{other_host}"))
        .execute(&d.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_accounts (id, host_id, client_id) VALUES ($1, $2, 's-admin')")
        .bind(other_auth)
        .bind(other_host)
        .execute(&d.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth_emumet_accounts (emumet_id, auth_id) VALUES ($1, $2)")
        .bind(stranger_account.id().as_ref())
        .bind(other_auth)
        .execute(&d.pool)
        .await
        .unwrap();
    let stranger = AuthAccountId::new(other_auth);
    assert_ne!(stranger, r.admin);

    assert_eq!(
        do_list(&d, &stranger, org_profile).await.unwrap_err(),
        ManageDenied::NotPermitted
    );
    assert_eq!(
        do_patch(&d, &stranger, org_profile, &link, false)
            .await
            .unwrap_err(),
        ManageDenied::NotPermitted
    );
    assert_eq!(
        do_unlink(&d, &stranger, org_profile, &link)
            .await
            .unwrap_err(),
        ManageDenied::NotPermitted
    );
    assert_eq!(row(&d, &link).await, before, "nothing changed");
    assert_eq!(audit_count(&d, "link_private_changed", &link).await, 0);
    assert_eq!(audit_count(&d, "link_unlinked", &link).await, 0);

    // The Admin of the first issuer is still an Admin.
    let view = do_list(&d, &r.admin, org_profile).await.unwrap();
    assert!(view.viewer.can_manage);
    assert_eq!(view.viewer.org_role, Some(OrgRole::Admin));
    assert_eq!(view.viewer.org_name, Some(r.org.name().as_ref().to_owned()));
    eprintln!("[LM-02/issuer] same sub, other issuer: list / PATCH / DELETE = NotPermitted, link row and audits unchanged; the Admin of the first issuer still manages");
}

/// ON-2: for an organization whose name contains a space, the consent API's organization group
/// `org_name` and the list's `viewer.org_name` are the same value for the same subject.
#[tokio::test]
#[test_with::env(DATABASE_URL)]
async fn on02_viewer_org_name_equals_the_consent_api_org_name() {
    use crate::database::postgres::link_consent::PostgresLinkConsentStore;
    use kernel::interfaces::link_consent::{ChoiceGroup, LinkConsentStore};

    let d = IsolatedDatabase::create().await;
    let (org, profiles) = fixture_named(&d.database, 2, false, Some("Example Org")).await;
    let (admin_account, _) = person(&d, "s-on02").await;
    member(&d, &org, &admin_account, "admin").await;
    let who = auth(&d, "s-on02").await;

    let view = do_list(&d, &who, &profiles[0]).await.unwrap();
    assert_eq!(view.viewer.org_role, Some(OrgRole::Admin));
    assert_eq!(view.viewer.org_name.as_deref(), Some("Example Org"));

    let mut t = d.database.get_transaction().await.unwrap();
    let groups = PostgresLinkConsentStore
        .list_choices(
            t.connection(),
            "s-on02",
            &client("client-on02", HOST_A, false),
        )
        .await
        .unwrap();
    t.commit().await.unwrap();
    let consent_names: Vec<String> = groups
        .into_iter()
        .filter_map(|g| match g {
            ChoiceGroup::Organization { org_name, .. } => Some(org_name),
            ChoiceGroup::Personal { .. } => None,
        })
        .collect();
    assert_eq!(consent_names, vec!["Example Org".to_owned()]);
    assert_eq!(
        Some(consent_names[0].as_str()),
        view.viewer.org_name.as_deref()
    );
    eprintln!(
        "[ON-2] viewer.org_name == consent org_name == {:?}",
        consent_names[0]
    );
}
