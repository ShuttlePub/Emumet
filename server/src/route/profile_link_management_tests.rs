//! U5 `link-management-server` over HTTP: the production router, a real PostgreSQL and a mock Hydra
//! that counts the revocations. A link is seeded the way a committed consent leaves it (the consent
//! itself is U1's and is tested there and against the real Hydra in the post-relay E2E).
use super::*;
use crate::route::profile_graph_test_support::{GraphWorld, LocalProfile, User};
use application::dto::organization::CreateOrganizationDto;
use application::dto::profile::CreateProfileDto;
use application::projection::ProjectAccountBatch;
use application::service::link_management::test_hooks;
use application::service::organization::CreateOrganizationUseCase;
use application::service::profile::CreateOrganizationProfileUseCase;
use application::service::session_context::OrganizationContext;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use kernel::prelude::entity::{AccountEvent, AccountId, Nanoid, OrgRole, Profile, ProfileId};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct Scene {
    w: GraphWorld,
    hydra: MockServer,
}

async fn scene() -> Scene {
    scene_with_hydra_delay(Duration::ZERO).await
}

async fn scene_with_hydra_delay(delay: Duration) -> Scene {
    let mut w = GraphWorld::new().await;
    w.allow_all_permissions().await;
    let hydra = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/admin/oauth2/auth/sessions/consent"))
        .respond_with(ResponseTemplate::new(204).set_delay(delay))
        .mount(&hydra)
        .await;
    w.module = w
        .module
        .clone()
        .with_oauth2_endpoints(hydra.uri(), hydra.uri());
    Scene { w, hydra }
}

struct Reply {
    status: StatusCode,
    body: Value,
}

async fn call(
    w: &GraphWorld,
    who: Option<&User>,
    verb: &str,
    uri: &str,
    body: Option<&str>,
) -> Reply {
    call_with(
        w.root_router(),
        who.map(|u| u.token.as_str()),
        verb,
        uri,
        body,
    )
    .await
}

async fn call_with(
    router: axum::Router,
    token: Option<&str>,
    verb: &str,
    uri: &str,
    body: Option<&str>,
) -> Reply {
    let mut builder = Request::builder().method(verb).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(text) => {
            builder = builder.header("content-type", "application/json");
            Body::from(text.to_owned())
        }
        None => Body::empty(),
    };
    let response = router.oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

fn links_path(p: &LocalProfile) -> String {
    format!("/api/v1/profiles/{}/links", p.nanoid)
}

fn link_path(p: &LocalProfile, id: &str) -> String {
    format!("/api/v1/profiles/{}/links/{id}", p.nanoid)
}

async fn subject_of(w: &GraphWorld, u: &User) -> String {
    sqlx::query_scalar("SELECT client_id FROM auth_accounts WHERE id = $1")
        .bind(u.auth_account_id.as_ref())
        .fetch_one(w.pool())
        .await
        .unwrap()
}

struct Seed<'a> {
    subject: &'a str,
    client: &'a str,
    origin: &'a str,
    requests_private: bool,
    private: bool,
    collection: bool,
}

fn seed<'a>(subject: &'a str, client: &'a str, origin: &'a str) -> Seed<'a> {
    Seed {
        subject,
        client,
        origin,
        requests_private: true,
        private: true,
        collection: true,
    }
}

/// A link as a committed consent leaves it: client, snapshot, permissions and grant.
async fn seed_link(w: &GraphWorld, p: &LocalProfile, s: &Seed<'_>) -> String {
    let id = Nanoid::<Profile>::default().as_ref().to_owned();
    let account: i64 = sqlx::query_scalar("SELECT account_id FROM profiles WHERE id = $1")
        .bind(p.id.as_ref())
        .fetch_one(w.pool())
        .await
        .unwrap();
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM account_events WHERE id = $1")
        .bind(account)
        .fetch_one(w.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO profile_links (id, profile_id, owner_account_id, registered_account_version, \
            actor_snapshot, origin, state, client_id, connect_url, client_name, client_official, \
            private_requested, perm_sign, perm_receive, perm_receive_private, perm_collection, \
            grant_id, grant_seq, grant_subject, grant_consent_id) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, true, $10, true, true, $11, $12, $13, 1, $14, $15)",
    )
    .bind(&id)
    .bind(p.id.as_ref())
    .bind(account)
    .bind(version)
    .bind(&p.actor_url)
    .bind(s.origin)
    .bind(s.client)
    .bind(format!("{}/connect", s.origin))
    .bind(format!("Service {}", s.client))
    .bind(s.requests_private)
    .bind(s.private)
    .bind(s.collection)
    .bind(format!("grant-{}", uuid::Uuid::new_v4()))
    .bind(s.subject)
    .bind(format!("consent-{}", uuid::Uuid::new_v4()))
    .execute(w.pool())
    .await
    .unwrap();
    id
}

async fn count(w: &GraphWorld, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(w.pool())
        .await
        .unwrap()
}

async fn audits(w: &GraphWorld, link: &str) -> i64 {
    count(
        w,
        "SELECT count(*) FROM link_audits WHERE link_id = $1 AND kind <> 'link_consented'",
        link,
    )
    .await
}

/// (state, generation, perm_receive_private, grant_id) of a link row.
async fn row(w: &GraphWorld, link: &str) -> (String, i64, bool, Option<String>) {
    sqlx::query_as(
        "SELECT state, generation, perm_receive_private, grant_id FROM profile_links WHERE id = $1",
    )
    .bind(link)
    .fetch_one(w.pool())
    .await
    .unwrap()
}

impl Scene {
    /// The (subject, client) of every revocation request Hydra has received.
    async fn revocations(&self) -> Vec<(String, String)> {
        self.hydra
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| {
                let q: std::collections::HashMap<_, _> = r.url.query_pairs().into_owned().collect();
                (q["subject"].clone(), q["client"].clone())
            })
            .collect()
    }

    async fn hydra_calls(&self) -> usize {
        self.hydra.received_requests().await.unwrap().len()
    }
}

/// An organization with its Profile and one user for each role, plus a non-member.
struct Org {
    profile: LocalProfile,
    owner: User,
    admin: User,
    member: User,
    outsider: User,
}

async fn org(w: &GraphWorld) -> Org {
    let (owner, admin, member, outsider) = (
        w.new_user().await,
        w.new_user().await,
        w.new_user().await,
        w.new_user().await,
    );
    let mut personal = vec![];
    for u in [&owner, &admin, &member, &outsider] {
        let p = w.create_profile(u, false).await;
        let account: i64 = sqlx::query_scalar("SELECT account_id FROM profiles WHERE id = $1")
            .bind(p.id.as_ref())
            .fetch_one(w.pool())
            .await
            .unwrap();
        personal.push(account);
    }
    let created = w
        .module
        .create_organization(
            owner.auth_account_id.clone(),
            CreateOrganizationDto {
                name: format!("lmorg{}", kernel::generate_id()),
            },
        )
        .await
        .unwrap();
    let account = AccountId::new(
        sqlx::query_scalar::<_, i64>("SELECT id FROM accounts WHERE nanoid = $1")
            .bind(&created.account_id)
            .fetch_one(w.pool())
            .await
            .unwrap(),
    );
    w.module
        .create_organization_profile(
            OrganizationContext {
                org_account_id: account.clone(),
                org_account_nanoid: created.account_id.clone(),
                role: OrgRole::Owner,
            },
            CreateProfileDto {
                display_name: None,
                summary: None,
                username: format!("lmorgp{}", kernel::generate_id()),
            },
        )
        .await
        .unwrap();
    let (id, nanoid): (i64, String) =
        sqlx::query_as("SELECT id, nanoid FROM profiles WHERE account_id = $1 ORDER BY id LIMIT 1")
            .bind(account.as_ref())
            .fetch_one(w.pool())
            .await
            .unwrap();
    for (member_account, role) in [(personal[1], "admin"), (personal[2], "member")] {
        sqlx::query(
            "INSERT INTO organization_members (org_account_id, member_account_id, role, status, invited_by) \
             VALUES ($1, $2, $3, 'active', $2)",
        )
        .bind(account.as_ref())
        .bind(member_account)
        .bind(role)
        .execute(w.pool())
        .await
        .unwrap();
    }
    Org {
        profile: LocalProfile {
            id: ProfileId::new(id),
            actor_url: format!("{}/ap/profiles/{nanoid}", w.base_url),
            nanoid,
        },
        owner,
        admin,
        member,
        outsider,
    }
}

/// LM-02 over HTTP: every actor x GET, PATCH, DELETE with the status, the problem code and the
/// number of writes (link change, audit rows) a refused request leaves behind.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_permission_table_over_http() {
    let s = scene().await;
    let w = &s.w;
    let alice = w.new_user().await;
    let bob = w.new_user().await;
    let alice_profile = w.create_profile(&alice, true).await;
    w.create_profile(&bob, true).await;
    let o = org(w).await;
    let alice_subject = subject_of(w, &alice).await;
    let owner_subject = subject_of(w, &o.owner).await;

    // Unauthenticated: 401 for every verb, whatever the Profile.
    for (verb, uri, body) in [
        ("GET", links_path(&alice_profile), None),
        (
            "PATCH",
            link_path(&alice_profile, "x"),
            Some(r#"{"receive_private":false}"#),
        ),
        ("DELETE", link_path(&alice_profile, "x"), None),
    ] {
        assert_eq!(
            call(w, None, verb, &uri, body).await.status,
            StatusCode::UNAUTHORIZED,
            "{verb}"
        );
    }

    // (label, actor, profile, subject that consented, may list, may manage)
    let cases: [(&str, &User, &LocalProfile, &str, bool, bool); 6] = [
        (
            "personal owner",
            &alice,
            &alice_profile,
            &alice_subject,
            true,
            true,
        ),
        (
            "personal other person",
            &bob,
            &alice_profile,
            &alice_subject,
            false,
            false,
        ),
        (
            "org owner",
            &o.owner,
            &o.profile,
            &owner_subject,
            true,
            true,
        ),
        (
            "org admin",
            &o.admin,
            &o.profile,
            &owner_subject,
            true,
            true,
        ),
        (
            "org member",
            &o.member,
            &o.profile,
            &owner_subject,
            true,
            false,
        ),
        (
            "org non-member",
            &o.outsider,
            &o.profile,
            &owner_subject,
            false,
            false,
        ),
    ];
    eprintln!("[LM-02/http] actor | GET | PATCH | DELETE | writes after a refusal (link rows changed, audits)");
    for (n, (label, actor, profile, consenter, can_list, can_manage)) in cases.iter().enumerate() {
        let id = seed_link(
            w,
            profile,
            &Seed {
                collection: false,
                ..seed(
                    consenter,
                    &format!("client-t{n}"),
                    &format!("https://t{n}.example"),
                )
            },
        )
        .await;
        let before = row(w, &id).await;
        let got = call(w, Some(actor), "GET", &links_path(profile), None).await;
        let patch = call(
            w,
            Some(actor),
            "PATCH",
            &link_path(profile, &id),
            Some(r#"{"receive_private":false}"#),
        )
        .await;
        let after_patch = row(w, &id).await;
        let delete = call(w, Some(actor), "DELETE", &link_path(profile, &id), None).await;
        let after_delete = row(w, &id).await;
        let code = |r: &Reply| r.body["code"].as_str().unwrap_or("-").to_owned();
        eprintln!(
            "[LM-02/http] {label} | {} {} | {} {} | {} {} | state={} gen={} audits={}",
            got.status.as_u16(),
            code(&got),
            patch.status.as_u16(),
            code(&patch),
            delete.status.as_u16(),
            code(&delete),
            after_delete.0,
            after_delete.1,
            audits(w, &id).await
        );
        if *can_list {
            assert_eq!(got.status, StatusCode::OK, "{label}");
            assert_eq!(got.body["viewer"]["can_manage"], *can_manage, "{label}");
            assert!(got.body["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["id"] == id));
        } else {
            assert_eq!(got.status, StatusCode::FORBIDDEN, "{label}");
            assert_eq!(got.body["code"], "not_permitted", "{label}");
        }
        if *can_manage {
            assert_eq!(patch.status, StatusCode::OK, "{label}");
            assert_eq!(patch.body["permissions"]["receive_private"], false);
            assert_eq!(delete.status, StatusCode::NO_CONTENT, "{label}");
            assert_eq!(after_delete.0, "unlinked");
            assert_eq!(after_delete.1, before.1 + 1);
            assert_eq!(audits(w, &id).await, 2, "{label}: one change, one unlink");
        } else {
            for (what, r) in [("PATCH", &patch), ("DELETE", &delete)] {
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{label} {what}");
                assert_eq!(r.body["code"], "not_permitted", "{label} {what}");
            }
            assert_eq!(after_patch, before, "{label}: nothing changed");
            assert_eq!(after_delete, before, "{label}: nothing changed");
            assert_eq!(audits(w, &id).await, 0, "{label}: nothing audited");
        }
    }
    // Hydra was asked only by the three actors who could unlink, one request per unlink.
    assert_eq!(s.revocations().await.len(), 3);

    // Unknown Profile: 404 not_found; unknown link: 404 for a manager, 403 for a Member (the
    // list of links is not probed by somebody who cannot manage them).
    let missing = call(
        w,
        Some(&alice),
        "GET",
        "/api/v1/profiles/nobody/links",
        None,
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body["code"], "not_found");
    let unknown = call(
        w,
        Some(&alice),
        "DELETE",
        &link_path(&alice_profile, "no-such-link"),
        None,
    )
    .await;
    assert_eq!(
        (unknown.status, unknown.body["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    let hidden = call(
        w,
        Some(&o.member),
        "DELETE",
        &link_path(&o.profile, "no-such-link"),
        None,
    )
    .await;
    assert_eq!(hidden.status, StatusCode::FORBIDDEN);
}

/// LM-01 (b)/(c): the body, the status codes and the problem codes of PATCH and DELETE, and that a
/// PATCH touches neither the grant nor Hydra.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_patch_and_delete_answers() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let p = w.create_profile(&u, true).await;
    let subject = subject_of(w, &u).await;
    let a = seed_link(w, &p, &seed(&subject, "client-a", "https://a.example")).await;
    let b = seed_link(
        w,
        &p,
        &Seed {
            requests_private: false,
            private: false,
            collection: false,
            ..seed(&subject, "client-b", "https://b.example")
        },
    )
    .await;
    let grant = row(w, &a).await.3;
    let uri = link_path(&p, &a);

    // Malformed bodies: 400 invalid_request, nothing changes.
    for bad in [
        "{}",
        r#"{"receive_private":true,"permissions":{"sign":false}}"#,
        r#"{"receive_private":"yes"}"#,
        r#"{"receive_private":null}"#,
        "not json",
        "",
    ] {
        let r = call(w, Some(&u), "PATCH", &uri, Some(bad)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad:?}");
        assert_eq!(r.body["code"], "invalid_request", "{bad:?}");
    }
    assert_eq!(
        call(w, Some(&u), "PATCH", &uri, None).await.status,
        StatusCode::BAD_REQUEST,
        "no body at all"
    );
    assert_eq!(audits(w, &a).await, 0);

    // Off: 200 with the link; the same value again: 200 and nothing written (no second audit).
    let off = call(
        w,
        Some(&u),
        "PATCH",
        &uri,
        Some(r#"{"receive_private":false}"#),
    )
    .await;
    assert_eq!(off.status, StatusCode::OK);
    assert_eq!(off.body["id"], a);
    assert_eq!(
        off.body["permissions"],
        json!({"sign": true, "receive": true, "receive_private": false, "collection": true})
    );
    let after_off = row(w, &a).await;
    let same = call(
        w,
        Some(&u),
        "PATCH",
        &uri,
        Some(r#"{"receive_private":false}"#),
    )
    .await;
    assert_eq!(same.status, StatusCode::OK);
    assert_eq!(same.body, off.body);
    assert_eq!(row(w, &a).await, after_off);
    assert_eq!(audits(w, &a).await, 1);
    // The answer is the list's item of that link.
    let listed = call(w, Some(&u), "GET", &links_path(&p), None).await;
    let item = listed.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["id"] == a)
        .unwrap();
    assert_eq!(item, &off.body);
    // On again, then the grant is the one the consent made, and Hydra was never called.
    let on = call(
        w,
        Some(&u),
        "PATCH",
        &uri,
        Some(r#"{"receive_private":true}"#),
    )
    .await;
    assert_eq!(on.status, StatusCode::OK);
    assert_eq!(on.body["permissions"]["receive_private"], true);
    assert_eq!(row(w, &a).await.3, grant);
    assert_eq!(audits(w, &a).await, 2);
    assert_eq!(s.hydra_calls().await, 0, "a PATCH never calls Hydra");

    // 422: on although it was never requested; the off value of such a link is a no-op 200.
    let refused = call(
        w,
        Some(&u),
        "PATCH",
        &link_path(&p, &b),
        Some(r#"{"receive_private":true}"#),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.body["code"], "private_not_requested");
    assert_eq!(audits(w, &b).await, 0);
    assert_eq!(
        call(
            w,
            Some(&u),
            "PATCH",
            &link_path(&p, &b),
            Some(r#"{"receive_private":false}"#)
        )
        .await
        .status,
        StatusCode::OK
    );

    // DELETE: 204 once, then 409 link_already_unlinked for DELETE and PATCH; nothing changes.
    assert_eq!(
        call(w, Some(&u), "DELETE", &uri, None).await.status,
        StatusCode::NO_CONTENT
    );
    let snapshot = row(w, &a).await;
    let again = call(w, Some(&u), "DELETE", &uri, None).await;
    assert_eq!(
        (again.status, again.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("link_already_unlinked"))
    );
    let patch = call(
        w,
        Some(&u),
        "PATCH",
        &uri,
        Some(r#"{"receive_private":true}"#),
    )
    .await;
    assert_eq!(
        (patch.status, patch.body["code"].as_str()),
        (StatusCode::CONFLICT, Some("link_already_unlinked"))
    );
    assert_eq!(row(w, &a).await, snapshot);
    assert_eq!(audits(w, &a).await, 3);
    let unknown = call(
        w,
        Some(&u),
        "PATCH",
        &link_path(&p, "no-such-link"),
        Some(r#"{"receive_private":true}"#),
    )
    .await;
    assert_eq!(
        (unknown.status, unknown.body["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    // The problem body is RFC 9457 shaped.
    assert_eq!(again.body["status"], 409);
    assert_eq!(again.body["type"], "about:blank");
}

/// LM-01 (a), LM-07: the list's shape, the viewer, the collection holder, the snapshot, the status of
/// every kind of row and `relink_available`, as the owner and as a Member see it.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_list_shape_status_and_relink_table() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let p = w.create_profile(&u, true).await;
    let subject = subject_of(w, &u).await;
    let active = seed_link(w, &p, &seed(&subject, "client-a", "https://a.example")).await;

    let list = call(w, Some(&u), "GET", &links_path(&p), None).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(
        list.body["viewer"],
        json!({"can_manage": true, "org_role": null, "org_name": null})
    );
    assert_eq!(
        list.body["collection"],
        json!({"link_id": active, "origin": "https://a.example"})
    );
    let item = &list.body["items"][0];
    let keys: std::collections::BTreeSet<_> = item.as_object().unwrap().keys().cloned().collect();
    let expected_keys: std::collections::BTreeSet<_> = [
        "id",
        "status",
        "unlink_reason",
        "client_id",
        "service_name",
        "official",
        "origin",
        "connect_url",
        "linked_at",
        "unlinked_at",
        "permissions",
        "private_requested",
        "relink_available",
        "generation",
        "actor",
    ]
    .iter()
    .map(|k| k.to_string())
    .collect();
    assert_eq!(keys, expected_keys);
    assert_eq!(item["status"], "active");
    assert_eq!(item["unlink_reason"], Value::Null);
    assert_eq!(item["client_id"], "client-a");
    assert_eq!(item["service_name"], "Service client-a");
    assert_eq!(item["official"], true);
    assert_eq!(item["origin"], "https://a.example");
    assert_eq!(item["connect_url"], "https://a.example/connect");
    assert_eq!(item["unlinked_at"], Value::Null);
    assert_eq!(item["private_requested"], true);
    assert_eq!(item["relink_available"], false);
    assert_eq!(item["generation"], 1);
    assert_eq!(item["actor"], p.actor_url);
    assert!(item["linked_at"].as_str().unwrap().contains('T'));

    // The other kinds of row, ended the way each reason ends them.
    let mut rows = vec![];
    for (name, reason) in [
        ("owner", "owner"),
        ("operator", "operator"),
        ("deactivated", "account_deactivated"),
    ] {
        let id = seed_link(
            w,
            &p,
            &Seed {
                collection: false,
                ..seed(
                    &subject,
                    &format!("client-{name}"),
                    &format!("https://{name}.example"),
                )
            },
        )
        .await;
        sqlx::query(
            "UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = $2, \
                generation = generation + 1 WHERE id = $1",
        )
        .bind(&id)
        .bind(reason)
        .execute(w.pool())
        .await
        .unwrap();
        rows.push((id, reason));
    }
    // The same client as the active link, ended: not offered to link again (it is linked).
    let same_client = seed_link(
        w,
        &p,
        &Seed {
            collection: false,
            ..seed(&subject, "client-x", "https://x.example")
        },
    )
    .await;
    sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner', generation = 2 WHERE id = $1")
        .bind(&same_client)
        .execute(w.pool())
        .await
        .unwrap();
    let _ = same_client;

    let list = call(w, Some(&u), "GET", &links_path(&p), None).await;
    let by_id = |id: &str| {
        list.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == id)
            .unwrap()
            .clone()
    };
    eprintln!("[LM-07/http] row | status | unlink_reason | relink_available");
    for (id, reason) in &rows {
        let i = by_id(id);
        let status = if *reason == "operator" {
            "stopped"
        } else {
            "unlinked"
        };
        eprintln!(
            "[LM-07/http] {reason} | {} | {} | {}",
            i["status"], i["unlink_reason"], i["relink_available"]
        );
        assert_eq!(i["status"], status, "{reason}");
        assert_eq!(i["unlink_reason"], *reason);
        assert_eq!(i["relink_available"], *reason != "operator", "{reason}");
        assert!(i["unlinked_at"].is_string());
        // The permissions of a past link are reported too.
        assert_eq!(i["permissions"]["sign"], true);
        assert_eq!(i["permissions"]["receive"], true);
    }
    assert_eq!(
        list.body["items"].as_array().unwrap().len(),
        5,
        "every row is listed"
    );
    // Nothing but a manager is offered the re-link: the same list as an organization Member.
    let o = org(w).await;
    let osub = subject_of(w, &o.owner).await;
    let org_link = seed_link(w, &o.profile, &seed(&osub, "client-o", "https://o.example")).await;
    let ended = seed_link(
        w,
        &o.profile,
        &Seed {
            collection: false,
            ..seed(&osub, "client-p", "https://p.example")
        },
    )
    .await;
    sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner' WHERE id = $1")
        .bind(&ended)
        .execute(w.pool())
        .await
        .unwrap();
    let org_name: String = sqlx::query_scalar(
        "SELECT a.name FROM accounts a JOIN profiles p ON p.account_id = a.id WHERE p.id = $1",
    )
    .bind(o.profile.id.as_ref())
    .fetch_one(w.pool())
    .await
    .unwrap();
    for (who, label, manage, role) in [
        (&o.owner, "owner", true, "owner"),
        (&o.admin, "admin", true, "admin"),
        (&o.member, "member", false, "member"),
    ] {
        let seen = call(w, Some(who), "GET", &links_path(&o.profile), None).await;
        assert_eq!(
            seen.body["viewer"],
            json!({"can_manage": manage, "org_role": role, "org_name": org_name}),
            "{label}"
        );
        let item = seen.body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == ended)
            .unwrap();
        assert_eq!(item["relink_available"], manage, "{label}");
        assert_eq!(seen.body["collection"]["link_id"], org_link);
    }
}

/// LM-06: Hydra is asked to revoke the `(grant_subject, client)` pair after the commit of the
/// unlink that left the pair without an active link, and only then. The subject is the consenting
/// subject, not the Admin who unlinked.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_revokes_at_hydra_only_after_the_last_unlink_of_a_pair() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let (p0, p1) = (
        w.create_profile(&u, true).await,
        w.create_profile(&u, true).await,
    );
    let subject = subject_of(w, &u).await;
    let l0 = seed_link(w, &p0, &seed(&subject, "client-a", "https://a.example")).await;
    let l1 = seed_link(w, &p1, &seed(&subject, "client-a", "https://a.example")).await;
    let other_client = seed_link(
        w,
        &p0,
        &Seed {
            collection: false,
            ..seed(&subject, "client-z", "https://z.example")
        },
    )
    .await;
    eprintln!("[LM-06/http] step | status | hydra revocations so far");
    let step = |label: &'static str, status: StatusCode, n: usize| {
        eprintln!("[LM-06/http] {label} | {} | {n}", status.as_u16());
    };

    // Not the last of the pair: 0.
    let r = call(w, Some(&u), "DELETE", &link_path(&p0, &l0), None).await;
    step(
        "unlink 1 of 2 of the pair",
        r.status,
        s.revocations().await.len(),
    );
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert!(s.revocations().await.is_empty());
    // Already unlinked: 409 and still 0.
    let r = call(w, Some(&u), "DELETE", &link_path(&p0, &l0), None).await;
    step("unlink it again", r.status, s.revocations().await.len());
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(s.revocations().await.is_empty());
    // A PATCH and a refused request never call Hydra.
    let stranger = w.new_user().await;
    assert_eq!(
        call(w, Some(&stranger), "DELETE", &link_path(&p1, &l1), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            w,
            Some(&u),
            "PATCH",
            &link_path(&p1, &l1),
            Some(r#"{"receive_private":false}"#)
        )
        .await
        .status,
        StatusCode::OK
    );
    assert!(s.revocations().await.is_empty());
    // The last of the pair: exactly one revocation, for that pair.
    let r = call(w, Some(&u), "DELETE", &link_path(&p1, &l1), None).await;
    step(
        "unlink the last of the pair",
        r.status,
        s.revocations().await.len(),
    );
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.revocations().await,
        vec![(subject.clone(), "client-a".to_string())]
    );
    // Another client of the same subject is another pair: its own single revocation.
    let r = call(w, Some(&u), "DELETE", &link_path(&p0, &other_client), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.revocations().await,
        vec![
            (subject.clone(), "client-a".to_string()),
            (subject.clone(), "client-z".to_string())
        ]
    );
    // The answer and the stored state do not mention the revocation.
    assert_eq!(r.body, Value::Null);
    assert_eq!(row(w, &l1).await.0, "unlinked");

    // An organization Admin unlinks the Owner's link: the revoked subject is the Owner's.
    let o = org(w).await;
    let owner_subject = subject_of(w, &o.owner).await;
    let org_link = seed_link(
        w,
        &o.profile,
        &seed(&owner_subject, "client-o", "https://o.example"),
    )
    .await;
    let r = call(
        w,
        Some(&o.admin),
        "DELETE",
        &link_path(&o.profile, &org_link),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.revocations().await.last(),
        Some(&(owner_subject, "client-o".to_string()))
    );
    let total = s.revocations().await.len();

    // A link from before the consent flow has no pair: nothing is revoked.
    let legacy = w.create_profile(&u, true).await;
    let (legacy_link, _) = {
        use application::service::home_link::HomeLinkUseCase;
        use driver::home_origin::HomeOriginAllowlist;
        use driver::webhook::HostResolver;
        struct Dns;
        impl HostResolver for Dns {
            fn resolve<'a>(
                &'a self,
                _: &'a str,
                port: u16,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = std::io::Result<Vec<std::net::SocketAddr>>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(
                    async move { Ok(vec![std::net::SocketAddr::from(([93, 184, 216, 34], port))]) },
                )
            }
        }
        let module = w.module.clone().with_home_origin_policy(
            HomeOriginAllowlist::from_json(r#"["https://home.example"]"#)
                .unwrap()
                .with_resolver(Arc::new(Dns)),
        );
        module
            .register_home_link(
                &u.auth_account_id,
                None,
                &legacy.nanoid,
                "https://home.example",
                3,
            )
            .await
            .unwrap()
    };
    let r = call(
        w,
        Some(&u),
        "DELETE",
        &link_path(&legacy, &legacy_link.id),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.revocations().await.len(),
        total,
        "a link without a client revokes nothing"
    );
}

/// A Hydra that fails or hangs never changes the answer: the unlink is committed, 204 is returned
/// and the failure is only logged.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_a_hydra_failure_never_changes_the_answer() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let p = w.create_profile(&u, true).await;
    let subject = subject_of(w, &u).await;
    Mock::given(method("DELETE"))
        .and(path("/admin/oauth2/auth/sessions/consent"))
        .respond_with(ResponseTemplate::new(500).set_body_string("down"))
        .with_priority(1)
        .mount(&s.hydra)
        .await;
    let l = seed_link(w, &p, &seed(&subject, "client-a", "https://a.example")).await;
    let r = call(w, Some(&u), "DELETE", &link_path(&p, &l), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{:?}", r.body);
    assert_eq!(s.revocations().await.len(), 1, "it was attempted");
    assert_eq!(row(w, &l).await.0, "unlinked");
    assert_eq!(audits(w, &l).await, 1);
    // The retry of the unlink is a 409: the unlink happened, the revocation is not retried.
    assert_eq!(
        call(w, Some(&u), "DELETE", &link_path(&p, &l), None)
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(s.revocations().await.len(), 1);

    // A Hydra nobody listens on: the same.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let mut broken = scene().await;
    broken.w.module = broken
        .w
        .module
        .clone()
        .with_oauth2_endpoints(dead.clone(), dead);
    let u2 = broken.w.new_user().await;
    let p2 = broken.w.create_profile(&u2, true).await;
    let sub2 = subject_of(&broken.w, &u2).await;
    let l2 = seed_link(
        &broken.w,
        &p2,
        &seed(&sub2, "client-c", "https://c.example"),
    )
    .await;
    let r = call(&broken.w, Some(&u2), "DELETE", &link_path(&p2, &l2), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);
    assert_eq!(row(&broken.w, &l2).await.0, "unlinked");
}

/// LM-06: two last unlinks of one pair on two Profiles, at the same time, ask Hydra exactly once
/// between them; repeated, whichever commits first.
#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_link_management_concurrent_last_unlinks_revoke_once() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let (p0, p1) = (
        w.create_profile(&u, true).await,
        w.create_profile(&u, true).await,
    );
    let subject = subject_of(w, &u).await;
    let rounds = 10;
    for round in 0..rounds {
        let client = format!("client-r{round}");
        let l0 = seed_link(w, &p0, &seed(&subject, &client, "https://a.example")).await;
        let l1 = seed_link(
            w,
            &p1,
            &Seed {
                collection: true,
                ..seed(&subject, &client, "https://a.example")
            },
        )
        .await;
        let go = |profile: &LocalProfile, id: &str| {
            let (router, token, uri) = (w.root_router(), u.token.clone(), link_path(profile, id));
            tokio::spawn(async move {
                call_with(router, Some(&token), "DELETE", &uri, None)
                    .await
                    .status
            })
        };
        let (a, b) = (go(&p0, &l0), go(&p1, &l1));
        assert_eq!(a.await.unwrap(), StatusCode::NO_CONTENT, "round {round}");
        assert_eq!(b.await.unwrap(), StatusCode::NO_CONTENT, "round {round}");
        let calls = s
            .revocations()
            .await
            .into_iter()
            .filter(|(_, c)| *c == client)
            .count();
        assert_eq!(calls, 1, "round {round}: the pair is revoked exactly once");
    }
    eprintln!(
        "[LM-06/http] {rounds} concurrent rounds: one Hydra revocation per round (total {})",
        s.revocations().await.len()
    );
    assert_eq!(s.revocations().await.len(), rounds);
}

/// LM-06 (B3): the order "unlink commits -> the same pair is linked again (committed) -> the
/// revocation is processed" revokes nothing, so the later grant stays valid; and the reverse order
/// ("the revocation is processed -> linked again") leaves the later grant outside the revocation.
/// The stop point sits between the commit and the re-check (test builds only).
#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_link_management_a_later_grant_of_the_pair_is_never_revoked() {
    let s = scene().await;
    let w = &s.w;
    let u = w.new_user().await;
    let (p0, p1) = (
        w.create_profile(&u, true).await,
        w.create_profile(&u, true).await,
    );
    let subject = subject_of(w, &u).await;

    for round in 0..5 {
        // 1. unlink commits -> the pair is linked again on another Profile -> revocation processing.
        let client = format!("client-order1-{round}");
        let l0 = seed_link(w, &p0, &seed(&subject, &client, "https://a.example")).await;
        let (reached, proceed) = test_hooks::arm(&l0, "before_revoke_check");
        let unlink = {
            let (router, token, uri) = (w.root_router(), u.token.clone(), link_path(&p0, &l0));
            tokio::spawn(async move {
                call_with(router, Some(&token), "DELETE", &uri, None)
                    .await
                    .status
            })
        };
        tokio::time::timeout(Duration::from_secs(10), reached.notified())
            .await
            .expect("the unlink reached its stop point");
        assert_eq!(
            row(w, &l0).await.0,
            "unlinked",
            "the unlink is already committed"
        );
        let later = seed_link(w, &p1, &seed(&subject, &client, "https://a.example")).await;
        let later_grant = row(w, &later).await.3;
        proceed.notify_one();
        assert_eq!(unlink.await.unwrap(), StatusCode::NO_CONTENT);
        let calls = s
            .revocations()
            .await
            .into_iter()
            .filter(|(_, c)| *c == client)
            .count();
        assert_eq!(calls, 0, "round {round}: the later grant is not revoked");
        assert_eq!(
            row(w, &later).await,
            ("active".to_string(), 1, true, later_grant),
            "round {round}"
        );
        // The later link is unlinked on its own: now it is the last, and it revokes once.
        let r = call(w, Some(&u), "DELETE", &link_path(&p1, &later), None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        assert_eq!(
            s.revocations()
                .await
                .into_iter()
                .filter(|(_, c)| *c == client)
                .count(),
            1
        );

        // 2. The reverse order: the revocation is processed (one call), then the pair is linked again.
        let client = format!("client-order2-{round}");
        let l0 = seed_link(w, &p0, &seed(&subject, &client, "https://a.example")).await;
        let r = call(w, Some(&u), "DELETE", &link_path(&p0, &l0), None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
        assert_eq!(
            s.revocations()
                .await
                .into_iter()
                .filter(|(_, c)| *c == client)
                .count(),
            1
        );
        let later = seed_link(w, &p1, &seed(&subject, &client, "https://a.example")).await;
        assert_eq!(row(w, &later).await.0, "active");
        assert_eq!(
            s.revocations()
                .await
                .into_iter()
                .filter(|(_, c)| *c == client)
                .count(),
            1,
            "round {round}: nothing was revoked after the later grant"
        );
        let r = call(w, Some(&u), "DELETE", &link_path(&p1, &later), None).await;
        assert_eq!(r.status, StatusCode::NO_CONTENT);
    }
    eprintln!("[LM-06/http] ordered: 5 rounds of (unlink commit -> re-link commit -> revocation processing) = 0 calls; 5 rounds of (revocation -> re-link) = 1 call each, none after the later grant");
}

async fn raw_event(w: &GraphWorld, account: i64, event: AccountEvent) {
    sqlx::query(
        "INSERT INTO account_events(version,id,event_name,data) VALUES ($1,$2,'u5_fixture',$3)",
    )
    .bind(kernel::generate_id())
    .bind(account)
    .bind(serde_json::to_value(event).unwrap())
    .execute(w.pool())
    .await
    .unwrap();
}

/// LM-02/LM-07: a suspended or banned owner can still list, change the private setting and unlink.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn home_link_management_a_suspended_or_banned_owner_can_still_manage() {
    let s = scene().await;
    let w = &s.w;
    for event in [
        AccountEvent::Banned {
            reason: "U5 held-owner regression".into(),
            banned_at: time::OffsetDateTime::now_utc(),
        },
        AccountEvent::Suspended {
            reason: "U5 held-owner regression".into(),
            suspended_at: time::OffsetDateTime::now_utc(),
            expires_at: None,
        },
    ] {
        let label = format!("{event:?}");
        let u = w.new_user().await;
        let p = w.create_profile(&u, true).await;
        let subject = subject_of(w, &u).await;
        let id = seed_link(w, &p, &seed(&subject, "client-a", "https://a.example")).await;
        let account: i64 = sqlx::query_scalar("SELECT account_id FROM profiles WHERE id = $1")
            .bind(p.id.as_ref())
            .fetch_one(w.pool())
            .await
            .unwrap();
        raw_event(w, account, event).await;
        w.module.project_batch().await.unwrap();
        let list = call(w, Some(&u), "GET", &links_path(&p), None).await;
        assert_eq!(list.status, StatusCode::OK, "{label}");
        assert_eq!(list.body["viewer"]["can_manage"], true, "{label}");
        let patch = call(
            w,
            Some(&u),
            "PATCH",
            &link_path(&p, &id),
            Some(r#"{"receive_private":false}"#),
        )
        .await;
        assert_eq!(patch.status, StatusCode::OK, "{label}");
        assert_eq!(patch.body["permissions"]["receive_private"], false);
        let delete = call(w, Some(&u), "DELETE", &link_path(&p, &id), None).await;
        assert_eq!(delete.status, StatusCode::NO_CONTENT, "{label}");
        eprintln!(
            "[LM-07/http] {} owner: GET 200, PATCH 200, DELETE 204",
            label.split(' ').next().unwrap()
        );
    }
}

/// 503 with `Retry-After` and a problem body for a retryable failure; a server fault is a 500 and
/// never looks like a success or a 4xx.
#[tokio::test]
async fn home_link_management_retryable_failures_are_503_with_retry_after() {
    use error_stack::Report;
    for context in [KernelError::Timeout, KernelError::Concurrency] {
        let response = failed(Report::new(context));
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "temporarily_unavailable");
        assert_eq!(body["status"], 503);
    }
    let response = failed(Report::new(KernelError::Internal));
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    for (reason, status, code) in [
        (ManageDenied::NotFound, StatusCode::NOT_FOUND, "not_found"),
        (
            ManageDenied::NotPermitted,
            StatusCode::FORBIDDEN,
            "not_permitted",
        ),
        (
            ManageDenied::AlreadyUnlinked,
            StatusCode::CONFLICT,
            "link_already_unlinked",
        ),
        (
            ManageDenied::PrivateNotRequested,
            StatusCode::UNPROCESSABLE_ENTITY,
            "private_not_requested",
        ),
    ] {
        let response = denied(reason);
        assert_eq!(response.status(), status);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], code);
    }
}

/// Whether the pair lock (the one a consent commit takes before it creates a grant for the pair) is
/// free right now.
async fn pair_lock_is_free(w: &GraphWorld, subject: &str, client: &str) -> bool {
    let mut t = w.pool().begin().await.unwrap();
    let free: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('emumet/link-grant-pair/' || $1 || '/' || $2, 0))",
    )
    .bind(subject)
    .bind(client)
    .fetch_one(&mut *t)
    .await
    .unwrap();
    t.rollback().await.unwrap();
    free
}

/// CB-05 (serialization): the revocation holds the pair lock from its re-check across the Hydra call
/// and releases it after, so that a consent commit for the pair (which takes the same lock, driver
/// test `lm08`) lands before the re-check or after the call, never inside it. Without the lock a
/// grant created while Hydra is processing the revocation would be revoked with the old one.
#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_link_management_the_pair_lock_is_held_across_the_hydra_call() {
    let s = scene_with_hydra_delay(Duration::from_millis(2500)).await;
    let w = &s.w;
    let u = w.new_user().await;
    let p0 = w.create_profile(&u, true).await;
    let subject = subject_of(w, &u).await;
    let client = "client-held-across-hydra";
    let l0 = seed_link(w, &p0, &seed(&subject, client, "https://a.example")).await;
    assert!(pair_lock_is_free(w, &subject, client).await);

    let unlink = {
        let (router, token, uri) = (w.root_router(), u.token.clone(), link_path(&p0, &l0));
        tokio::spawn(async move {
            call_with(router, Some(&token), "DELETE", &uri, None)
                .await
                .status
        })
    };
    // The request is at Hydra (the mock answers after its delay).
    let mut at_hydra = false;
    for _ in 0..100 {
        if !s.revocations().await.is_empty() {
            at_hydra = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(at_hydra, "the revocation reached Hydra");
    assert!(
        !pair_lock_is_free(w, &subject, client).await,
        "the pair lock is held while Hydra processes the revocation"
    );
    assert_eq!(unlink.await.unwrap(), StatusCode::NO_CONTENT);
    assert!(
        pair_lock_is_free(w, &subject, client).await,
        "released after the call"
    );

    // A skipped revocation (the pair was linked again) never takes the lock longer than its re-check.
    let client = "client-skipped";
    let a = seed_link(w, &p0, &seed(&subject, client, "https://a.example")).await;
    let (reached, proceed) = test_hooks::arm(&a, "before_revoke_check");
    let unlink = {
        let (router, token, uri) = (w.root_router(), u.token.clone(), link_path(&p0, &a));
        tokio::spawn(async move {
            call_with(router, Some(&token), "DELETE", &uri, None)
                .await
                .status
        })
    };
    tokio::time::timeout(Duration::from_secs(10), reached.notified())
        .await
        .expect("reached");
    let p1 = w.create_profile(&u, true).await;
    seed_link(w, &p1, &seed(&subject, client, "https://a.example")).await;
    proceed.notify_one();
    assert_eq!(unlink.await.unwrap(), StatusCode::NO_CONTENT);
    assert!(pair_lock_is_free(w, &subject, client).await);
    assert_eq!(
        s.revocations()
            .await
            .into_iter()
            .filter(|(_, c)| c == client)
            .count(),
        0
    );
    eprintln!("[LM-06/http] pair lock: held while Hydra processes the revocation (free before and after); a skipped revocation leaves it free");
}
