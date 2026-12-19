//! The consent screen API over a real PostgreSQL and mock Hydra / Kratos (contract
//! `link-consent-api`, examples E1-E11). Every Hydra call is counted: a pre-commit decision sends
//! nothing, and the business change of a challenge happens once.
use crate::route::profile_graph_test_support::{GraphWorld, LocalProfile, User};
use application::dto::organization::CreateOrganizationDto;
use application::dto::profile::CreateProfileDto;
use application::service::organization::CreateOrganizationUseCase;
use application::service::profile::CreateOrganizationProfileUseCase;
use application::service::session_context::OrganizationContext;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use kernel::prelude::entity::{AccountId, OrgRole, ProfileId};
use serde_json::{json, Value};
use tower::ServiceExt;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const EXAMPLES: [(&str, &str); 11] = [
    (
        "E11",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E11.json"),
    ),
    (
        "E1",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E1.json"),
    ),
    (
        "E2",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E2.json"),
    ),
    (
        "E3",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E3.json"),
    ),
    (
        "E4",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E4.json"),
    ),
    (
        "E5",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E5.json"),
    ),
    (
        "E6",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E6.json"),
    ),
    (
        "E7",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E7.json"),
    ),
    (
        "E8",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E8.json"),
    ),
    (
        "E9",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E9.json"),
    ),
    (
        "E10",
        include_str!("../../../../docs/contracts/link-consent-api/examples/E10.json"),
    ),
];

fn example(id: &str) -> Value {
    let (_, text) = EXAMPLES.iter().find(|(name, _)| *name == id).unwrap();
    serde_json::from_str(text).unwrap()
}

struct Spec {
    id: &'static str,
    origin: &'static str,
    private: bool,
}

const A: Spec = Spec {
    id: "client-a",
    origin: "https://shuttle-a.example",
    private: true,
};
const X: Spec = Spec {
    id: "client-x",
    origin: "https://shuttle-x.example",
    private: true,
};
const Y: Spec = Spec {
    id: "client-y",
    origin: "https://shuttle-y.example",
    private: false,
};

/// The authorization request Hydra recorded for the challenge: the provider's public endpoint.
fn request_url_of(spec: &Spec, challenge: &str) -> String {
    format!(
        "https://hydra.example/oauth2/auth?client_id={}&response_type=code&scope=openid+offline_access\
         &redirect_uri=https%3A%2F%2Fclient.example%2Fcb&state=st-{challenge}&nonce=n-{challenge}\
         &code_challenge=cc&code_challenge_method=S256",
        spec.id
    )
}

struct Actor {
    #[allow(dead_code)]
    user: User,
    subject: String,
    profile: LocalProfile,
}

impl Actor {
    fn cookie(&self) -> String {
        format!("ory_kratos_session=session-of-{}", self.subject)
    }
}

struct Scene {
    w: GraphWorld,
    hydra: MockServer,
    kratos: MockServer,
    me: Actor,
}

impl Scene {
    async fn new() -> Self {
        let mut w = GraphWorld::new().await;
        let hydra = MockServer::start().await;
        let kratos = MockServer::start().await;
        w.module = w
            .module
            .clone()
            .with_hydra_issuer_url("https://hydra.example/")
            .with_oauth2_endpoints(hydra.uri(), kratos.uri());
        let mut scene = Self {
            me: Actor {
                user: w.new_user().await,
                subject: String::new(),
                profile: LocalProfile {
                    id: ProfileId::new(0),
                    nanoid: String::new(),
                    actor_url: String::new(),
                },
            },
            w,
            hydra,
            kratos,
        };
        scene.me = scene.actor().await;
        scene
    }

    async fn actor(&self) -> Actor {
        let user = self.w.new_user().await;
        let profile = self.w.create_profile(&user, true).await;
        let subject: String =
            sqlx::query_scalar("SELECT client_id FROM auth_accounts WHERE id = $1")
                .bind(user.auth_account_id.as_ref())
                .fetch_one(self.w.pool())
                .await
                .unwrap();
        Mock::given(method("GET"))
            .and(path("/sessions/whoami"))
            .and(header(
                "cookie",
                format!("ory_kratos_session=session-of-{subject}").as_str(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": format!("session-of-{subject}"),
                "active": true,
                "identity": {"id": subject, "traits": {}},
            })))
            .mount(&self.kratos)
            .await;
        Actor {
            user,
            subject,
            profile,
        }
    }

    fn audience(&self) -> String {
        format!("{}/internal/emumet/sign", self.w.base_url)
    }

    fn consent_request(
        &self,
        challenge: &str,
        subject: &str,
        spec: &Spec,
        offline: bool,
        refresh: bool,
    ) -> Value {
        let mut scope = vec![
            "openid",
            "emumet:sign",
            "emumet:receive.inbox",
            "emumet:forward.outbox",
        ];
        if offline {
            scope.push("offline_access");
        }
        if spec.private {
            scope.push("emumet:receive.inbox.private");
        }
        json!({
            "challenge": challenge,
            "skip": false,
            "subject": subject,
            "client": {
                "client_id": spec.id,
                "client_name": "Shuttle A",
                "logo_uri": "https://shuttle-a.example/logo.png",
                "grant_types": if refresh {
                    json!(["authorization_code", "refresh_token"])
                } else {
                    json!(["authorization_code"])
                },
                "metadata": {
                    "origin": spec.origin,
                    "connect_url": format!("{}/connect", spec.origin),
                },
            },
            "requested_scope": scope,
            "requested_access_token_audience": [self.audience()],
            "context": {},
            "request_url": request_url_of(spec, challenge),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_as(
        &self,
        challenge: &str,
        who: &Actor,
        spec: &Spec,
        offline: bool,
        refresh: bool,
        priority: u8,
        times: Option<u64>,
    ) {
        let mut mock = Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(self.consent_request(
                    challenge,
                    &who.subject,
                    spec,
                    offline,
                    refresh,
                )),
            )
            .with_priority(priority);
        if let Some(times) = times {
            mock = mock.up_to_n_times(times);
        }
        mock.mount(&self.hydra).await;
    }

    async fn request(&self, challenge: &str, spec: &Spec) {
        self.request_as(challenge, &self.me, spec, true, true, 5, None)
            .await;
    }

    async fn accepts(&self, challenge: &str) {
        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/accept"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "redirect_to": format!("https://hydra.example/continue/{challenge}"),
            })))
            .with_priority(9)
            .mount(&self.hydra)
            .await;
    }

    async fn accept_answers(&self, challenge: &str, response: ResponseTemplate, times: u64) {
        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/accept"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(response)
            .up_to_n_times(times)
            .with_priority(1)
            .mount(&self.hydra)
            .await;
    }

    async fn rejects(&self, challenge: &str) {
        Mock::given(method("PUT"))
            .and(path("/admin/oauth2/auth/requests/consent/reject"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "redirect_to": format!("https://hydra.example/rejected/{challenge}"),
            })))
            .mount(&self.hydra)
            .await;
    }

    async fn calls(&self, verb: &str, suffix: &str) -> Vec<wiremock::Request> {
        self.hydra
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method.as_str() == verb && r.url.path().ends_with(suffix))
            .collect()
    }

    async fn accept_puts(&self) -> usize {
        self.calls("PUT", "/consent/accept").await.len()
    }

    async fn hydra_writes(&self) -> usize {
        self.hydra
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method.as_str() != "GET")
            .count()
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.w.root_router().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn get(&self, challenge: &str, cookie: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::get(format!("/oauth2/consent?consent_challenge={challenge}"));
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::empty()).unwrap()).await
    }

    async fn post(&self, body: Value, cookie: Option<&str>) -> (StatusCode, Value) {
        let mut request =
            Request::post("/oauth2/consent/link").header("content-type", "application/json");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn screen_of(&self, who: &Actor, challenge: &str) -> Value {
        let (status, body) = self.get(challenge, Some(&who.cookie())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn screen(&self, challenge: &str) -> Value {
        self.screen_of(&self.me, challenge).await
    }

    /// The selection of the Profile `nanoid`, found in any group of the screen.
    fn pick(
        &self,
        screen: &Value,
        nanoid: &str,
        challenge: &str,
        submission: &str,
        include_private: bool,
    ) -> Value {
        let profile = screen["groups"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|g| g["profiles"].as_array().unwrap().iter())
            .find(|p| p["profile_id"] == nanoid)
            .unwrap_or_else(|| panic!("{nanoid} not on the screen {screen}"));
        json!({
            "consent_challenge": challenge,
            "submission_id": submission,
            "profile_id": profile["profile_id"],
            "selection_token": profile["selection_token"],
            "include_private": include_private,
        })
    }

    fn mine(
        &self,
        screen: &Value,
        challenge: &str,
        submission: &str,
        include_private: bool,
    ) -> Value {
        self.pick(
            screen,
            &self.me.profile.nanoid,
            challenge,
            submission,
            include_private,
        )
    }

    /// One full consent of my Profile for `spec`.
    async fn consent(&self, challenge: &str, spec: &Spec, include_private: bool) -> Value {
        self.request(challenge, spec).await;
        self.accepts(challenge).await;
        let screen = self.screen(challenge).await;
        let post = self.mine(
            &screen,
            challenge,
            &format!("submission-{challenge}-0001"),
            include_private,
        );
        let (status, body) = self.post(post, Some(&self.me.cookie())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn link(&self, client: &str) -> (String, String, bool, bool, bool, i64) {
        sqlx::query_as(
            "SELECT id, grant_id, perm_receive_private, perm_collection, private_requested, grant_seq \
             FROM profile_links WHERE client_id = $1 AND profile_id = $2",
        )
        .bind(client)
        .bind(self.me.profile.id.as_ref())
        .fetch_one(self.w.pool())
        .await
        .unwrap()
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(self.w.pool())
            .await
            .unwrap()
    }

    async fn audits(&self) -> i64 {
        self.count("SELECT count(*) FROM link_audits WHERE kind = 'link_consented'")
            .await
    }
}

fn normalize(mut body: Value) -> Value {
    fn walk(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for key in [
                    "profile_id",
                    "selection_token",
                    "display_name",
                    "username",
                    "same_client_link_id",
                ] {
                    if let Some(slot) = map.get_mut(key) {
                        if !slot.is_null() {
                            *slot = json!("<v>");
                        }
                    }
                }
                if map.contains_key("selectable") {
                    map.insert("icon_url".into(), json!("<v>"));
                }
                map.values_mut().for_each(walk);
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut body);
    body
}

fn matches_example(id: &str, mut actual: Value) {
    for group in actual["groups"].as_array_mut().unwrap() {
        if group["kind"] == "organization" {
            group["org_name"] = json!("Example Org");
        }
    }
    assert_eq!(
        normalize(actual),
        normalize(example(id)["get"]["body"].clone()),
        "contract example {id}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e1_the_screen_and_the_first_consent_match_the_contract_example() {
    let s = Scene::new().await;
    s.request("ch-e1", &A).await;
    s.accepts("ch-e1").await;
    let screen = s.screen("ch-e1").await;
    matches_example("E1", screen.clone());
    assert_eq!(
        s.hydra_writes().await,
        0,
        "a GET never accepts or rejects a link consent"
    );

    let (status, body) = s
        .post(
            s.mine(&screen, "ch-e1", "submission-e1-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"redirect_to": "https://hydra.example/continue/ch-e1", "mode": "new"})
    );

    let accepts = s.calls("PUT", "/consent/accept").await;
    assert_eq!(accepts.len(), 1);
    let sent: Value = serde_json::from_slice(&accepts[0].body).unwrap();
    let (link_id, grant_id, private, collection, requested, seq) = s.link("client-a").await;
    assert_eq!(
        sent["session"]["access_token"],
        json!({"link_id": link_id, "profile_actor": s.me.profile.actor_url, "grant_id": grant_id})
    );
    assert_eq!(sent["remember"], false);
    assert_eq!(sent["grant_access_token_audience"], json!([s.audience()]));
    assert_eq!(
        sent["grant_scope"],
        json!([
            "openid",
            "emumet:sign",
            "emumet:receive.inbox",
            "emumet:forward.outbox",
            "offline_access",
            "emumet:receive.inbox.private"
        ])
    );
    assert!(private && collection && requested);
    assert_eq!(seq, 1);
    assert_eq!(s.audits().await, 1);
    assert_eq!(s.calls("DELETE", "").await.len(), 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_private_choice_never_changes_the_granted_scope() {
    let on = Scene::new().await;
    on.consent("ch-on", &A, true).await;
    let off = Scene::new().await;
    off.consent("ch-off", &A, false).await;
    let scopes = |r: Vec<wiremock::Request>| {
        serde_json::from_slice::<Value>(&r[0].body).unwrap()["grant_scope"].clone()
    };
    assert_eq!(
        scopes(on.calls("PUT", "/consent/accept").await),
        scopes(off.calls("PUT", "/consent/accept").await)
    );
    assert!(on.link("client-a").await.2);
    assert!(!off.link("client-a").await.2);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e2_to_e6_states_of_a_profile_match_the_contract_examples() {
    let s = Scene::new().await;
    s.consent("ch-x1", &X, true).await;
    s.request("ch-a1", &A).await;
    s.accepts("ch-a1").await;
    matches_example("E2", s.screen("ch-a1").await);

    let screen = s.screen("ch-a1").await;
    s.post(
        s.mine(&screen, "ch-a1", "submission-a1-0001", true),
        Some(&s.me.cookie()),
    )
    .await;
    s.request("ch-a2", &A).await;
    s.accepts("ch-a2").await;
    matches_example("E3", s.screen("ch-a2").await);

    s.consent("ch-x2", &X, true).await;
    s.request("ch-a3", &A).await;
    matches_example("E4", s.screen("ch-a3").await);

    sqlx::query("UPDATE profile_links SET perm_collection = false")
        .execute(s.w.pool())
        .await
        .unwrap();
    sqlx::query(
        "UPDATE profile_links SET perm_receive_private = false WHERE client_id = 'client-a'",
    )
    .execute(s.w.pool())
    .await
    .unwrap();
    matches_example("E5", s.screen("ch-a3").await);

    sqlx::query("UPDATE profile_links SET perm_collection = (client_id = 'client-a')")
        .execute(s.w.pool())
        .await
        .unwrap();
    let screen = s.screen("ch-a3").await;
    matches_example("E6", screen.clone());
    s.accepts("ch-a3").await;
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-a3", "submission-a3-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!((status, &body["mode"]), (StatusCode::OK, &json!("skip")));
    assert!(
        !s.link("client-a").await.2,
        "include_private=true is ignored for a skip"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e8_a_link_without_a_client_is_shown_as_the_holder_and_replaced() {
    let s = Scene::new().await;
    sqlx::query(
        "INSERT INTO profile_links (id, profile_id, owner_account_id, registered_account_version, actor_snapshot, origin, state, perm_sign, perm_receive, perm_collection) \
         SELECT 'legacy-link-0000000001', p.id, p.account_id, a.version, 'https://emumet.example/ap/profiles/x', 'https://legacy.example', 'active', true, true, true \
         FROM profiles p JOIN accounts a ON a.id = p.account_id WHERE p.id = $1",
    )
    .bind(s.me.profile.id.as_ref())
    .execute(s.w.pool())
    .await
    .unwrap();
    s.request("ch-e8", &A).await;
    s.accepts("ch-e8").await;
    let screen = s.screen("ch-e8").await;
    matches_example("E8", screen.clone());
    let (status, _) = s
        .post(
            s.mine(&screen, "ch-e8", "submission-e8-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        s.count("SELECT count(*) FROM profile_links WHERE id = 'legacy-link-0000000001' AND state = 'active' AND NOT perm_collection").await,
        1
    );
    assert!(s.link("client-a").await.3);
}

async fn organization(s: &Scene, role: &str) -> (Actor, LocalProfile) {
    let org =
        s.w.module
            .create_organization(
                s.me.user.auth_account_id.clone(),
                CreateOrganizationDto {
                    name: format!("org{}", kernel::generate_id()),
                },
            )
            .await
            .unwrap();
    let account = AccountId::new(
        sqlx::query_scalar::<_, i64>("SELECT id FROM accounts WHERE nanoid = $1")
            .bind(&org.account_id)
            .fetch_one(s.w.pool())
            .await
            .unwrap(),
    );
    s.w.module
        .create_organization_profile(
            OrganizationContext {
                org_account_id: account.clone(),
                org_account_nanoid: org.account_id.clone(),
                role: OrgRole::Owner,
            },
            CreateProfileDto {
                display_name: None,
                summary: None,
                username: format!("orgp{}", kernel::generate_id()),
            },
        )
        .await
        .unwrap();
    let (id, nanoid): (i64, String) =
        sqlx::query_as("SELECT id, nanoid FROM profiles WHERE account_id = $1 ORDER BY id LIMIT 1")
            .bind(account.as_ref())
            .fetch_one(s.w.pool())
            .await
            .unwrap();
    let member = s.actor().await;
    let member_account: i64 = sqlx::query_scalar("SELECT account_id FROM profiles WHERE id = $1")
        .bind(member.profile.id.as_ref())
        .fetch_one(s.w.pool())
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO organization_members (org_account_id, member_account_id, role, status, invited_by) VALUES ($1, $2, $3, 'active', $2)",
    )
    .bind(account.as_ref())
    .bind(member_account)
    .bind(role)
    .execute(s.w.pool())
    .await
    .unwrap();
    let profile = LocalProfile {
        id: ProfileId::new(id),
        actor_url: format!("{}/ap/profiles/{nanoid}", s.w.base_url),
        nanoid,
    };
    (member, profile)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e7_a_member_sees_the_organization_as_locked_and_is_refused() {
    let s = Scene::new().await;
    let (member, org_profile) = organization(&s, "member").await;
    s.request_as("ch-e7", &member, &A, true, true, 5, None)
        .await;
    s.accepts("ch-e7").await;
    let screen = s.screen_of(&member, "ch-e7").await;
    matches_example("E7", screen.clone());
    let post = {
        let mut p = s.pick(
            &screen,
            &member.profile.nanoid,
            "ch-e7",
            "submission-e7-0001",
            true,
        );
        p["profile_id"] = json!(org_profile.nanoid);
        p
    };
    let (status, body) = s.post(post, Some(&member.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert_eq!(s.hydra_writes().await, 0);
    assert_eq!(s.count("SELECT count(*) FROM profile_links").await, 0);
    assert_eq!(s.audits().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e7_an_admin_is_demoted_after_the_list_and_is_refused_then_an_admin_consents() {
    let s = Scene::new().await;
    let (admin, org_profile) = organization(&s, "admin").await;
    s.request_as("ch-e7a", &admin, &A, true, true, 5, None)
        .await;
    s.accepts("ch-e7a").await;
    let screen = s.screen_of(&admin, "ch-e7a").await;
    assert_eq!(screen["groups"][1]["role"], "admin");
    assert_eq!(screen["groups"][1]["profiles"][0]["selectable"], true);
    sqlx::query("UPDATE organization_members SET role = 'member' WHERE role = 'admin'")
        .execute(s.w.pool())
        .await
        .unwrap();
    let post = s.pick(
        &screen,
        &org_profile.nanoid,
        "ch-e7a",
        "submission-e7a-0001",
        true,
    );
    let (status, body) = s.post(post.clone(), Some(&admin.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert_eq!(s.hydra_writes().await, 0);
    assert_eq!(s.count("SELECT count(*) FROM profile_links").await, 0);
    // The refusal is recorded for that submission only.
    let (again, _) = s.post(post, Some(&admin.cookie())).await;
    assert_eq!(again, StatusCode::FORBIDDEN);

    sqlx::query("UPDATE organization_members SET role = 'admin' WHERE role = 'member' AND member_account_id <> 0")
        .execute(s.w.pool())
        .await
        .unwrap();
    let screen = s.screen_of(&admin, "ch-e7a").await;
    let (status, _) = s
        .post(
            s.pick(
                &screen,
                &org_profile.nanoid,
                "ch-e7a",
                "submission-e7a-0002",
                false,
            ),
            Some(&admin.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s.audits().await, 1);
    let role: String = sqlx::query_scalar("SELECT actor_role FROM link_audits LIMIT 1")
        .fetch_one(s.w.pool())
        .await
        .unwrap();
    assert_eq!(role, "admin");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_link_challenge_is_never_accepted_automatically_or_by_the_generic_post() {
    let s = Scene::new().await;
    let mut skipped = s.consent_request("ch-skip", &s.me.subject, &A, true, true);
    skipped["skip"] = json!(true);
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-skip"))
        .respond_with(ResponseTemplate::new(200).set_body_json(skipped))
        .mount(&s.hydra)
        .await;
    let (status, body) = s.get("ch-skip", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["type"].as_str()),
        (StatusCode::OK, Some("show_link_consent"))
    );
    assert_eq!(s.hydra_writes().await, 0);

    let generic = |accept: bool| {
        Request::post("/oauth2/consent")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"consent_challenge": "ch-skip", "accept": accept, "grant_scope": null})
                    .to_string(),
            ))
            .unwrap()
    };
    let (status, body) = s.call(generic(true)).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("link_consent_required"))
    );
    assert_eq!(s.hydra_writes().await, 0);

    s.rejects("ch-skip").await;
    let response = s.w.root_router().oneshot(generic(false)).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::FOUND,
        "a rejection still works"
    );
    assert_eq!(s.calls("PUT", "/consent/reject").await.len(), 1);
    assert_eq!(s.accept_puts().await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn e9_a_request_that_cannot_get_a_refresh_token_is_rejected_without_a_change() {
    let s = Scene::new().await;
    s.consent("ch-first", &A, true).await;
    let before = s.link("client-a").await;
    let seq = before.5;

    for (label, offline, refresh) in [
        ("no-offline", false, true),
        ("no-refresh-grant", true, false),
    ] {
        let challenge = format!("ch-e9-{label}");
        // A valid screen first (the comparison value is issued for it), then the request that cannot be granted.
        s.request_as(&challenge, &s.me, &A, true, true, 5, Some(1))
            .await;
        s.rejects(&challenge).await;
        let screen = s.screen(&challenge).await;
        s.request_as(&challenge, &s.me, &A, offline, refresh, 1, None)
            .await;
        let (status, body) = s.get(&challenge, Some(&s.me.cookie())).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_scope")),
            "{label}"
        );
        assert_eq!(
            body["redirect_to"],
            format!("https://hydra.example/rejected/{challenge}")
        );
        let (status, body) = s
            .post(
                s.mine(
                    &screen,
                    &challenge,
                    &format!("submission-{label}-0001"),
                    true,
                ),
                Some(&s.me.cookie()),
            )
            .await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_scope")),
            "{label}"
        );
    }
    let after = s.link("client-a").await;
    assert_eq!(
        (after.1, after.5),
        (before.1, seq),
        "the grant of the existing link is untouched"
    );
    assert_eq!(s.audits().await, 1);
    assert_eq!(
        s.accept_puts().await,
        1,
        "only the first consent was accepted"
    );
    assert_eq!(
        s.count("SELECT count(*) FROM link_consent_attempts").await,
        1
    );

    // The audience is part of the same rule.
    let mut no_audience = s.consent_request("ch-aud", &s.me.subject, &X, true, true);
    no_audience["requested_access_token_audience"] = json!(["https://elsewhere.example"]);
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-aud"))
        .respond_with(ResponseTemplate::new(200).set_body_json(no_audience))
        .mount(&s.hydra)
        .await;
    s.rejects("ch-aud").await;
    let (status, body) = s.get("ch-aud", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request"))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn another_subject_or_no_session_gets_nothing_and_changes_nothing() {
    let s = Scene::new().await;
    let stranger = s.actor().await;
    s.request("ch-s", &A).await;
    s.accepts("ch-s").await;
    let screen = s.screen("ch-s").await;
    let post = s.mine(&screen, "ch-s", "submission-s-0001", true);
    for cookie in [
        Some(stranger.cookie()),
        None,
        Some("ory_kratos_session=unknown".to_owned()),
    ] {
        let (status, body) = s.get("ch-s", cookie.as_deref()).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
        let (status, body) = s.post(post.clone(), cookie.as_deref()).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
        assert!(body.get("resume_token").is_none());
    }
    assert_eq!(s.hydra_writes().await, 0);
    assert_eq!(s.count("SELECT count(*) FROM profile_links").await, 0);

    // After the commit the stranger still receives neither the choice nor a resume token.
    s.accept_answers("ch-s", ResponseTemplate::new(500), 1)
        .await;
    let (status, _) = s.post(post, Some(&s.me.cookie())).await;
    assert!(status.is_server_error(), "{status}");
    let (status, body) = s.get("ch-s", Some(&stranger.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert!(body.get("resume_token").is_none() && body.get("profile_name").is_none());
    let (status, body) = s
        .post(
            json!({"consent_challenge": "ch-s", "resume_token": "forged.value"}),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_failed_accept_is_retried_from_the_stored_content_without_repeating_the_change() {
    let s = Scene::new().await;
    s.request("ch-c", &A).await;
    s.accepts("ch-c").await;
    s.accept_answers("ch-c", ResponseTemplate::new(503), 2)
        .await;
    let screen = s.screen("ch-c").await;
    let post = s.mine(&screen, "ch-c", "submission-c-0001", true);

    // Hydra stops: the commit stands, the answer is a retryable failure.
    let (status, body) = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert!(status.is_server_error(), "{status}");
    assert!(body["code"].is_string());
    let first = s.link("client-a").await;
    assert_eq!(
        s.count("SELECT count(*) FROM link_consent_attempts WHERE state = 'committed'")
            .await,
        1
    );
    let (status, _) = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert!(status.is_server_error(), "{status}");
    assert_eq!(s.accept_puts().await, 2);

    // Hydra is back: the same submission completes with the stored content.
    let (status, body) = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["mode"].as_str()),
        (StatusCode::OK, Some("new"))
    );
    assert_eq!(s.accept_puts().await, 3);
    let bodies: Vec<Value> = s
        .calls("PUT", "/consent/accept")
        .await
        .iter()
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert!(
        bodies.iter().all(|b| b == &bodies[0]),
        "every accept carries the stored content"
    );
    assert_eq!(s.link("client-a").await, first);
    assert_eq!(s.audits().await, 1);
    assert_eq!(s.count("SELECT count(*) FROM profile_links").await, 1);

    // A verified consent answers from the stored record and never calls Hydra again.
    let (status, again) = s.post(post, Some(&s.me.cookie())).await;
    assert_eq!((status, &again), (StatusCode::OK, &body));
    assert_eq!(s.accept_puts().await, 3);
    let (status, view) = s.get("ch-c", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, view["type"].as_str()),
        (StatusCode::OK, Some("link_consent_committed"))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_committed_challenge_is_resumed_by_token_from_any_tab_and_never_by_a_new_selection() {
    let s = Scene::new().await;
    s.request("ch-r", &A).await;
    s.accepts("ch-r").await;
    s.accept_answers("ch-r", ResponseTemplate::new(500), 1)
        .await;
    let screen = s.screen("ch-r").await;
    let (status, _) = s
        .post(
            s.mine(&screen, "ch-r", "submission-r-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert!(status.is_server_error(), "{status}");

    // A tab without the original POST.
    let (status, view) = s.get("ch-r", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, view["type"].as_str()),
        (StatusCode::OK, Some("link_consent_committed"))
    );
    assert_eq!(view["include_private"], true);
    assert!(view["profile_name"].is_string());

    // A different selection is not a new commit: it is told what was committed, with a token.
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-r", "submission-r-0002", false),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("consent_committed"))
    );
    assert_eq!(body["include_private"], true);
    let token = body["resume_token"].as_str().unwrap().to_owned();
    assert_eq!(s.accept_puts().await, 1);

    let (status, done) = s
        .post(
            json!({"consent_challenge": "ch-r", "resume_token": token}),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(
        (status, done["mode"].as_str()),
        (StatusCode::OK, Some("new"))
    );
    assert_eq!(s.audits().await, 1);
    // The token of another challenge is not accepted.
    let (status, _) = s
        .post(
            json!({"consent_challenge": "other", "resume_token": token}),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn only_a_hydra_401_after_the_commit_is_restart_required_and_the_change_stays() {
    let s = Scene::new().await;
    s.request("ch-401", &A).await;
    s.accepts("ch-401").await;
    s.accept_answers(
        "ch-401",
        ResponseTemplate::new(401).set_body_json(json!({"error": "request_unauthorized"})),
        1,
    )
    .await;
    let screen = s.screen("ch-401").await;
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-401", "submission-401-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::GONE, Some("consent_restart_required"))
    );
    assert_eq!(body["return_origin"], "https://shuttle-a.example");
    assert_eq!(
        s.count("SELECT count(*) FROM profile_links WHERE client_id = 'client-a'")
            .await,
        1
    );
    assert_eq!(s.audits().await, 1);
    // Other failures are retryable, not a restart: 404 / 400 answers of Hydra are 5xx here.
    s.request("ch-404", &X).await;
    s.accept_answers("ch-404", ResponseTemplate::new(404), 1)
        .await;
    s.accepts("ch-404").await;
    let screen = s.screen("ch-404").await;
    let (status, _) = s
        .post(
            s.mine(&screen, "ch-404", "submission-404-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert!(status.is_server_error(), "{status}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn two_deliveries_of_one_submission_commit_and_accept_once() {
    let s = Scene::new().await;
    s.request("ch-p", &A).await;
    s.accept_answers(
        "ch-p",
        ResponseTemplate::new(200)
            .set_body_json(json!({"redirect_to": "https://hydra.example/continue/ch-p"}))
            .set_delay(std::time::Duration::from_millis(600)),
        1,
    )
    .await;
    s.accepts("ch-p").await;
    let screen = s.screen("ch-p").await;
    let post = s.mine(&screen, "ch-p", "submission-p-0001", true);
    let cookie = s.me.cookie();
    let (a, b) = tokio::join!(s.post(post.clone(), Some(&cookie)), async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        s.post(post.clone(), Some(&cookie)).await
    });
    let statuses = [a.0, b.0];
    assert!(statuses.contains(&StatusCode::OK), "{statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::OK || *s == StatusCode::CONFLICT),
        "{statuses:?}"
    );
    assert_eq!(
        s.accept_puts().await,
        1,
        "one accept at a time and one in total"
    );
    assert_eq!(s.audits().await, 1);
    assert_eq!(
        s.count("SELECT count(*) FROM link_consent_attempts").await,
        1
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_conflict_before_the_commit_sends_nothing_and_leaves_the_challenge_usable() {
    let s = Scene::new().await;
    s.consent("ch-x", &X, true).await;
    s.request("ch-m", &A).await;
    s.accepts("ch-m").await;
    let first = s.screen("ch-m").await;
    assert_eq!(
        first["groups"][0]["profiles"][0]["collection"]["holder"],
        "other"
    );
    // Y takes the collection while A's screen is open (E10 a).
    s.consent("ch-y", &Y, false).await;
    let writes = s.hydra_writes().await;
    let post_a = s.mine(&first, "ch-m", "submission-m-0001", true);
    let (status, body) = s.post(post_a.clone(), Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("collection_moved"))
    );
    assert!(body["profile_name"].is_string());
    assert_eq!(s.hydra_writes().await, writes, "nothing is sent to Hydra");
    assert_eq!(
        s.count("SELECT count(*) FROM link_consent_attempts WHERE client_id = 'client-a'")
            .await,
        0
    );

    // The same challenge is shown again; a new submission commits.
    let second = s.screen("ch-m").await;
    assert_eq!(
        second["groups"][0]["profiles"][0]["collection"],
        json!({"holder": "other", "host": "https://shuttle-y.example"})
    );
    let (status, _) = s
        .post(
            s.mine(&second, "ch-m", "submission-m-0002", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    // The first submission, replayed after the commit, still gets its recorded answer and sends nothing.
    let puts = s.accept_puts().await;
    let (status, replay) = s.post(post_a, Some(&s.me.cookie())).await;
    assert_eq!(
        (status, replay["code"].as_str()),
        (StatusCode::CONFLICT, Some("collection_moved"))
    );
    assert_eq!(s.accept_puts().await, puts);
    // The same submission id with another body is a mismatch.
    let mut other = s.mine(&second, "ch-m", "submission-m-0001", false);
    other["include_private"] = json!(false);
    let (status, body) = s.post(other, Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("submission_mismatch")
        )
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_holder_that_disappeared_is_a_stale_selection_not_a_move() {
    let s = Scene::new().await;
    s.consent("ch-x", &X, true).await;
    s.request("ch-e10e", &A).await;
    s.accepts("ch-e10e").await;
    let screen = s.screen("ch-e10e").await;
    sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner', perm_collection = false WHERE client_id = 'client-x'")
        .execute(s.w.pool())
        .await
        .unwrap();
    let writes = s.hydra_writes().await;
    let post = s.mine(&screen, "ch-e10e", "submission-e10e-0001", true);
    let (status, body) = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("selection_stale"))
    );
    assert!(body.get("profile_name").is_none());
    assert_eq!(s.hydra_writes().await, writes);
    let (status, again) = s.post(post, Some(&s.me.cookie())).await;
    assert_eq!(
        (status, again["code"].as_str()),
        (StatusCode::CONFLICT, Some("selection_stale"))
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_reconsent_replaces_the_grant_only_and_never_revokes_at_hydra() {
    let s = Scene::new().await;
    s.consent("ch-1", &A, true).await;
    let first = s.link("client-a").await;
    let sibling = s.w.create_profile(&s.me.user, true).await;
    s.request("ch-2", &A).await;
    s.accepts("ch-2").await;
    let screen = s.screen("ch-2").await;
    let mode_of = |nanoid: &str| {
        screen["groups"][0]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["profile_id"] == nanoid)
            .unwrap()["mode"]
            .clone()
    };
    assert_eq!(mode_of(&s.me.profile.nanoid), "skip");
    assert_eq!(mode_of(&sibling.nanoid), "new");
    let (status, _) = s
        .post(
            s.mine(&screen, "ch-2", "submission-2-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let second = s.link("client-a").await;
    assert_eq!(second.0, first.0);
    assert_ne!(second.1, first.1, "grant_id is replaced");
    assert_eq!(second.5, first.5 + 1);
    assert_eq!(
        s.hydra
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "DELETE"
                || r.url.path().contains("/sessions/consent")
                || r.url.path().contains("/revoke"))
            .count(),
        0,
        "no (subject, client) revocation, and no other Hydra write besides accept"
    );
    assert_eq!(s.accept_puts().await, 2);
    // The sibling Profile has no link and is untouched.
    assert_eq!(
        s.count(&format!(
            "SELECT count(*) FROM profile_links WHERE profile_id = {}",
            sibling.id.as_ref()
        ))
        .await,
        0
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_return_origin_is_only_the_recorded_one() {
    let s = Scene::new().await;
    // Unknown challenge (Hydra 404) and a challenge that never passed GET: no origin.
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-unknown"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&s.hydra)
        .await;
    let (status, body) = s.get("ch-unknown", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert!(body["return_origin"].is_null());

    // A challenge that passed GET and then expired at Hydra (401): the recorded origin.
    s.request_as("ch-exp", &s.me, &A, true, true, 5, Some(1))
        .await;
    s.screen("ch-exp").await;
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-exp"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(json!({"error": "request_unauthorized"})),
        )
        .with_priority(1)
        .mount(&s.hydra)
        .await;
    let (status, body) = s.get("ch-exp", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert_eq!(body["return_origin"], "https://shuttle-a.example");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_consent_snapshot_is_overwritten_on_every_consent_and_survives_the_client() {
    let s = Scene::new().await;
    s.consent("ch-1", &A, true).await;
    async fn row(s: &Scene) -> (Option<String>, Option<String>, bool) {
        sqlx::query_as(
            "SELECT connect_url, client_name, private_requested FROM profile_links WHERE client_id = 'client-a'",
        )
        .fetch_one(s.w.pool())
        .await
        .unwrap()
    }
    assert_eq!(
        row(&s).await,
        (
            Some("https://shuttle-a.example/connect".into()),
            Some("Shuttle A".into()),
            true
        )
    );

    // The next consent (a skip) carries a changed client: a foreign connect_url is dropped, the
    // name changes, c2 is no longer requested.
    let mut changed = s.consent_request(
        "ch-2",
        &s.me.subject,
        &Spec {
            private: false,
            ..A
        },
        true,
        true,
    );
    changed["client"]["client_name"] = json!("Renamed");
    changed["client"]["metadata"]["connect_url"] = json!("http://shuttle-a.example/insecure");
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(changed))
        .mount(&s.hydra)
        .await;
    s.accepts("ch-2").await;
    let screen = s.screen("ch-2").await;
    let (status, _) = s
        .post(
            s.mine(&screen, "ch-2", "submission-2-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(row(&s).await, (None, Some("Renamed".into()), false));
    assert!(
        !s.link("client-a").await.2,
        "no request for c2 stores the private setting as off"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_generic_consent_is_unchanged() {
    let s = Scene::new().await;
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-plain"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "challenge": "ch-plain", "skip": true, "subject": "someone", "client": null,
            "requested_scope": ["openid"], "requested_access_token_audience": ["account"],
        })))
        .mount(&s.hydra)
        .await;
    s.accepts("ch-plain").await;
    let response =
        s.w.root_router()
            .oneshot(
                Request::get("/oauth2/consent?consent_challenge=ch-plain")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(s.accept_puts().await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_invalid_request_is_a_403_without_the_matching_session_and_never_rejects_before_it() {
    let s = Scene::new().await;
    let stranger = s.actor().await;
    s.request_as("ch-e9-auth", &s.me, &A, false, true, 5, None)
        .await;
    s.rejects("ch-e9-auth").await;
    for cookie in [
        None,
        Some("ory_kratos_session=unknown".to_owned()),
        Some(stranger.cookie()),
    ] {
        let (status, body) = s.get("ch-e9-auth", cookie.as_deref()).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
        assert!(body.get("redirect_to").is_none(), "{body}");
    }
    assert_eq!(s.hydra_writes().await, 0, "Hydra was not told to reject");
    // With the matching session the same request is rejected and the client can continue.
    let (status, body) = s.get("ch-e9-auth", Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_scope"))
    );
    assert!(body["redirect_to"].is_string());
    assert_eq!(s.calls("PUT", "/consent/reject").await.len(), 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_reject_that_hydra_cannot_take_is_a_retryable_failure_not_a_rejection() {
    let s = Scene::new().await;
    s.request_as("ch-e9-down", &s.me, &A, false, true, 5, None)
        .await;
    Mock::given(method("PUT"))
        .and(path("/admin/oauth2/auth/requests/consent/reject"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&s.hydra)
        .await;
    let (status, body) = s.get("ch-e9-down", Some(&s.me.cookie())).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert!(body.get("redirect_to").is_none());
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_same_client_holding_the_collection_again_is_stale_not_moved() {
    let s = Scene::new().await;
    s.consent("ch-x1", &X, true).await;
    s.request("ch-a", &A).await;
    s.accepts("ch-a").await;
    let screen = s.screen("ch-a").await;
    assert_eq!(
        screen["groups"][0]["profiles"][0]["collection"]["holder"],
        "other"
    );
    // X is unlinked and links again as the same service: a different link of the same client.
    sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner', perm_collection = false WHERE client_id = 'client-x'")
        .execute(s.w.pool())
        .await
        .unwrap();
    s.consent("ch-x2", &X, true).await;
    let writes = s.hydra_writes().await;
    let post = s.mine(&screen, "ch-a", "submission-a-0001", true);
    let (status, body) = s.post(post, Some(&s.me.cookie())).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("selection_stale"))
    );
    assert!(
        body.get("profile_name").is_none(),
        "no 'moved to another service' hint"
    );
    assert_eq!(s.hydra_writes().await, writes);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_unusable_redirect_is_never_stored_and_the_attempt_stays_retryable() {
    let s = Scene::new().await;
    s.request("ch-bad", &A).await;
    s.accepts("ch-bad").await;
    for bad in ["", "   ", "not a url", "javascript:alert(1)"] {
        s.accept_answers(
            "ch-bad",
            ResponseTemplate::new(200).set_body_json(json!({"redirect_to": bad})),
            1,
        )
        .await;
    }
    let screen = s.screen("ch-bad").await;
    let post = s.mine(&screen, "ch-bad", "submission-bad-0001", true);
    for _ in 0..4 {
        let (status, _) = s.post(post.clone(), Some(&s.me.cookie())).await;
        assert!(status.is_server_error(), "{status}");
        assert_eq!(
            s.count("SELECT count(*) FROM link_consent_attempts WHERE state = 'committed' AND redirect_to IS NULL")
                .await,
            1,
            "still committed, nothing stored"
        );
    }
    let (status, body) = s.post(post, Some(&s.me.cookie())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["redirect_to"], "https://hydra.example/continue/ch-bad");
    assert_eq!(s.audits().await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn only_a_request_unauthorized_401_of_the_accept_is_restart_required() {
    let s = Scene::new().await;
    s.request("ch-other-401", &A).await;
    s.accepts("ch-other-401").await;
    s.accept_answers(
        "ch-other-401",
        ResponseTemplate::new(401).set_body_json(json!({"error": "invalid_client"})),
        1,
    )
    .await;
    let screen = s.screen("ch-other-401").await;
    let post = s.mine(&screen, "ch-other-401", "submission-o-0001", true);
    let (status, _) = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert!(status.is_server_error(), "{status}");
    let (status, _) = s.post(post, Some(&s.me.cookie())).await;
    assert_eq!(status, StatusCode::OK, "the retry completes");
}

// ---------------------------------------------------------------------------------------------
// D121 / E11: continuing a consent with another account. Rows of the response tables R-T / R-X, G2
// and 5' of the contract are named in the test names. A = the owner of the challenge (`s.me`),
// B = the account that logged in instead.
// ---------------------------------------------------------------------------------------------

const TICKET_PATH: &str = "/oauth2/consent/link/switch/ticket";
const REDEEM_PATH: &str = "/oauth2/consent/link/switch/redeem";

/// The switch columns of the challenge's record, with the timestamps themselves, so that
/// "unchanged" also means the expiry and the use time did not move.
#[derive(Debug, Clone, PartialEq, sqlx::FromRow)]
struct SwitchRow {
    #[sqlx(rename = "switch_ticket_digest")]
    digest: Option<String>,
    #[sqlx(rename = "switch_ticket_expires_at")]
    expires_at: Option<time::OffsetDateTime>,
    #[sqlx(rename = "switch_ticket_used_at")]
    used_at: Option<time::OffsetDateTime>,
    #[sqlx(rename = "switch_subject")]
    subject: Option<String>,
}

fn outcome(response: &(StatusCode, Value)) -> (StatusCode, Option<&str>) {
    (response.0, response.1["code"].as_str())
}

impl Scene {
    async fn post_to(&self, uri: &str, body: Value, cookie: Option<&str>) -> (StatusCode, Value) {
        let mut request = Request::post(uri).header("content-type", "application/json");
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        self.call(request.body(Body::from(body.to_string())).unwrap())
            .await
    }

    async fn ticket(&self, challenge: &str, cookie: Option<&str>) -> (StatusCode, Value) {
        self.post_to(TICKET_PATH, json!({"consent_challenge": challenge}), cookie)
            .await
    }

    async fn redeem(
        &self,
        challenge: &str,
        ticket: &str,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        self.post_to(
            REDEEM_PATH,
            json!({"consent_challenge": challenge, "switch_ticket": ticket}),
            cookie,
        )
        .await
    }

    /// A issues a ticket for the challenge (the consent request must be mocked).
    async fn issue(&self, challenge: &str) -> String {
        let (status, body) = self.ticket(challenge, Some(&self.me.cookie())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["switch_ticket"].as_str().unwrap().to_owned()
    }

    async fn row(&self, challenge: &str) -> Option<SwitchRow> {
        sqlx::query_as(
            "SELECT switch_ticket_digest, switch_ticket_expires_at, switch_ticket_used_at, switch_subject \
               FROM link_consent_challenges \
              WHERE challenge_digest = encode(sha256(convert_to($1, 'UTF8')), 'hex')",
        )
        .bind(challenge)
        .fetch_optional(self.w.pool())
        .await
        .unwrap()
    }

    async fn redeemed(&self, challenge: &str) -> bool {
        self.row(challenge)
            .await
            .is_some_and(|row| row.used_at.is_some())
    }

    async fn digest_of(&self, text: &str) -> String {
        sqlx::query_scalar("SELECT encode(sha256(convert_to($1, 'UTF8')), 'hex')")
            .bind(text)
            .fetch_one(self.w.pool())
            .await
            .unwrap()
    }

    async fn hydra_gets(&self) -> usize {
        self.calls("GET", "/requests/consent").await.len()
    }

    async fn hydra_gets_of(&self, challenge: &str) -> usize {
        self.calls("GET", "/requests/consent")
            .await
            .iter()
            .filter(|r| {
                r.url
                    .query_pairs()
                    .any(|(k, v)| k == "consent_challenge" && v == challenge)
            })
            .count()
    }

    /// Waits until Hydra has received one more consent-request GET of the challenge than `seen`
    /// (the one its mock holds back), so that the next request is ordered after it without a fixed
    /// delay.
    async fn hydra_get_arrived(&self, challenge: &str, seen: usize) {
        for _ in 0..500 {
            if self.hydra_gets_of(challenge).await > seen {
                return;
            }
            sleep(10).await;
        }
        panic!("Hydra never received the consent request GET of {challenge}");
    }

    /// Nothing but a switch ticket was written for any challenge.
    async fn nothing_committed(&self) {
        assert_eq!(self.accept_puts().await, 0);
        assert_eq!(self.hydra_writes().await, 0, "nothing is sent to Hydra");
        assert_eq!(
            self.count("SELECT count(*) FROM link_consent_attempts")
                .await,
            0
        );
        assert_eq!(self.count("SELECT count(*) FROM profile_links").await, 0);
        assert_eq!(self.audits().await, 0);
    }

    /// Hydra answers the consent request of the challenge with `request_url` (JSON null: none).
    async fn request_with(
        &self,
        challenge: &str,
        request_url: Value,
        delay_ms: Option<u64>,
        times: Option<u64>,
    ) {
        let mut body = self.consent_request(challenge, &self.me.subject, &A, true, true);
        body["request_url"] = request_url;
        let mut response = ResponseTemplate::new(200).set_body_json(body);
        if let Some(delay) = delay_ms {
            response = response.set_delay(std::time::Duration::from_millis(delay));
        }
        let mut mock = Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(response)
            .with_priority(1);
        if let Some(times) = times {
            mock = mock.up_to_n_times(times);
        }
        mock.mount(&self.hydra).await;
    }

    async fn request_fails(&self, challenge: &str, response: ResponseTemplate, times: u64) {
        Mock::given(method("GET"))
            .and(path("/admin/oauth2/auth/requests/consent"))
            .and(query_param("consent_challenge", challenge))
            .respond_with(response)
            .up_to_n_times(times)
            .with_priority(1)
            .mount(&self.hydra)
            .await;
    }

    /// A transaction holding the challenge lock of a consent commit, issue or redemption.
    async fn hold_lock(&self, challenge: &str) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self.w.pool().begin().await.unwrap();
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('emumet/link-consent/' || \
                encode(sha256(convert_to($1, 'UTF8')), 'hex'), 0))",
        )
        .bind(challenge)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx
    }

    /// A's consent screen is shown, then A's ticket is issued and B redeems it.
    async fn switched(&self, challenge: &str, b: &Actor) -> String {
        self.request(challenge, &A).await;
        let ticket = self.issue(challenge).await;
        let (status, body) = self.redeem(challenge, &ticket, Some(&b.cookie())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        ticket
    }
}

fn sleep(ms: u64) -> impl std::future::Future<Output = ()> {
    tokio::time::sleep(std::time::Duration::from_millis(ms))
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t9_the_ticket_is_stored_as_a_digest_and_a_reissue_replaces_it() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-t9", &A).await;
    let (status, body) = s.ticket("ch-t9", Some(&s.me.cookie())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["type"], "link_consent_switch_ticket");
    assert_eq!(body.as_object().unwrap().len(), 2);
    let first = body["switch_ticket"].as_str().unwrap().to_owned();
    assert_eq!(first.len(), 43, "256 bits as base64url without padding");
    assert!(first
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    let SwitchRow {
        digest,
        used_at,
        subject,
        ..
    } = s.row("ch-t9").await.unwrap();
    assert_eq!(digest.as_deref(), Some(s.digest_of(&first).await.as_str()));
    assert!(used_at.is_none());
    assert_eq!(subject.as_deref(), Some(s.me.subject.as_str()));
    let left: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM (switch_ticket_expires_at - clock_timestamp()))::float8 \
           FROM link_consent_challenges",
    )
    .fetch_one(s.w.pool())
    .await
    .unwrap();
    assert!(
        (1700.0..=1800.0).contains(&left),
        "about 30 minutes: {left}"
    );
    s.nothing_committed().await;

    // A re-issue makes the first ticket invalid; the subject it was issued for stays.
    let second = s.issue("ch-t9").await;
    assert_ne!(first, second);
    let stale = s.redeem("ch-t9", &first, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&stale),
        (StatusCode::CONFLICT, Some("switch_ticket_invalid"))
    );
    assert!(!s.redeemed("ch-t9").await);
    let (status, body) = s.redeem("ch-t9", &second, Some(&b.cookie())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.row("ch-t9").await.unwrap().subject, subject);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t1_no_session_or_a_failing_session_check_issues_nothing() {
    let s = Scene::new().await;
    s.request("ch-t1", &A).await;
    Mock::given(method("GET"))
        .and(path("/sessions/whoami"))
        .and(header("cookie", "ory_kratos_session=broken"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&s.kratos)
        .await;
    for cookie in [None, Some("ory_kratos_session=broken")] {
        let response = s.ticket("ch-t1", cookie).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
    }
    assert!(s.row("ch-t1").await.is_none(), "no ticket written");
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t2_a_committed_challenge_cannot_be_switched() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.consent("ch-t2", &A, true).await;
    let writes = s.hydra_writes().await;
    let response = s.ticket("ch-t2", Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("switch_unavailable"))
    );
    let response = s.ticket("ch-t2", Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert_eq!(s.hydra_writes().await, writes);
    assert!(
        s.row("ch-t2").await.is_some_and(|row| row.digest.is_none()),
        "no ticket"
    );
    assert_eq!(s.audits().await, 1, "only the consent itself");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t3_a_redeemed_challenge_is_terminal_for_the_issue() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.switched("ch-t3", &b).await;
    let before = s.row("ch-t3").await.unwrap();
    assert!(before.used_at.is_some());
    let response = s.ticket("ch-t3", Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert_eq!(response.1["return_origin"], A.origin);
    let response = s.ticket("ch-t3", Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert_eq!(
        s.row("ch-t3").await.unwrap(),
        before,
        "digest, expiry, use time and subject are unchanged"
    );
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t4_hydra_failures_issue_nothing() {
    let s = Scene::new().await;
    s.request("ch-t4", &A).await;
    s.screen("ch-t4").await;
    for (response, expected) in [
        (
            ResponseTemplate::new(401).set_body_json(json!({"error": "request_unauthorized"})),
            StatusCode::GONE,
        ),
        (ResponseTemplate::new(404), StatusCode::GONE),
        (ResponseTemplate::new(500), StatusCode::BAD_GATEWAY),
    ] {
        s.request_fails("ch-t4", response, 1).await;
        let (status, body) = s.ticket("ch-t4", Some(&s.me.cookie())).await;
        assert_eq!(status, expected, "{body}");
    }
    assert!(
        s.row("ch-t4").await.is_some_and(|row| row.digest.is_none()),
        "no ticket"
    );
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t5_another_subject_cannot_issue() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-t5", &A).await;
    let response = s.ticket("ch-t5", Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert!(s.row("ch-t5").await.is_none());
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t6_a_challenge_that_cannot_be_continued_is_refused_before_anything_is_sent() {
    let s = Scene::new().await;
    // Not a link consent.
    let mut generic = s.consent_request("ch-t6-generic", &s.me.subject, &A, true, true);
    generic["requested_scope"] = json!(["openid"]);
    Mock::given(method("GET"))
        .and(path("/admin/oauth2/auth/requests/consent"))
        .and(query_param("consent_challenge", "ch-t6-generic"))
        .respond_with(ResponseTemplate::new(200).set_body_json(generic))
        .mount(&s.hydra)
        .await;
    // The issue conditions (E9) are violated: no refresh token.
    s.request_as("ch-t6-e9", &s.me, &A, false, true, 5, None)
        .await;
    // No continuation URL can be derived.
    s.request_with("ch-t6-url", Value::Null, None, None).await;
    for challenge in ["ch-t6-generic", "ch-t6-e9", "ch-t6-url"] {
        let response = s.ticket(challenge, Some(&s.me.cookie())).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("switch_unavailable")),
            "{challenge}"
        );
        assert!(s.row(challenge).await.is_none(), "{challenge}");
    }
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t6_the_continuation_url_negatives_of_e11_are_refused_before_the_logout() {
    let s = Scene::new().await;
    let e = example("E11");
    let mut urls: Vec<Value> = Vec::new();
    for case in e["derive"]["negative"].as_array().unwrap() {
        match case.get("variants") {
            Some(variants) => urls.extend(
                variants
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v["request_url"].clone()),
            ),
            None => urls.push(case["request_url"].clone()),
        }
    }
    assert_eq!(urls.len(), 8, "n1-n5, n6 (two) and n7");
    for (n, url) in urls.into_iter().enumerate() {
        let challenge = format!("ch-t6-neg-{n}");
        let url = match url {
            Value::String(url) => json!(url.replace("client_E11", A.id)),
            other => other,
        };
        s.request_with(&challenge, url.clone(), None, None).await;
        let response = s.ticket(&challenge, Some(&s.me.cookie())).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("switch_unavailable")),
            "{url}"
        );
        assert!(s.row(&challenge).await.is_none(), "{url}");
    }
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t7_a_busy_challenge_issues_nothing_and_keeps_the_existing_ticket() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-t7", &A).await;
    let ticket = s.issue("ch-t7").await;
    let before = s.row("ch-t7").await.unwrap();
    let lock = s.hold_lock("ch-t7").await;
    let response = s.ticket("ch-t7", Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::CONFLICT, Some("consent_in_progress"))
    );
    assert_eq!(
        s.row("ch-t7").await.unwrap(),
        before,
        "the existing ticket is untouched"
    );
    lock.rollback().await.unwrap();
    let (status, body) = s.redeem("ch-t7", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the existing ticket is still valid: {body}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn t8_a_commit_or_a_redemption_after_the_prechecks_is_answered_from_the_locked_state() {
    // A redemption lands while the issue waits for Hydra: 410 and nothing changes.
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-t8-redeemed", &A).await;
    let ticket = s.issue("ch-t8-redeemed").await;
    let before = s.row("ch-t8-redeemed").await.unwrap();
    s.request_with(
        "ch-t8-redeemed",
        json!(request_url_of(&A, "ch-t8-redeemed")),
        Some(600),
        Some(1),
    )
    .await;
    let seen = s.hydra_gets_of("ch-t8-redeemed").await;
    let (a_cookie, b_cookie) = (s.me.cookie(), b.cookie());
    let (issued, redeemed) = tokio::join!(s.ticket("ch-t8-redeemed", Some(&a_cookie)), async {
        s.hydra_get_arrived("ch-t8-redeemed", seen).await;
        s.redeem("ch-t8-redeemed", &ticket, Some(&b_cookie)).await
    });
    assert_eq!(redeemed.0, StatusCode::OK, "{}", redeemed.1);
    assert_eq!(
        outcome(&issued),
        (StatusCode::GONE, Some("consent_expired"))
    );
    let after = s.row("ch-t8-redeemed").await.unwrap();
    assert_eq!(
        (after.digest, after.expires_at, after.subject),
        (before.digest, before.expires_at, before.subject)
    );
    assert!(before.used_at.is_none() && after.used_at.is_some());

    // A commit lands while the issue waits for Hydra: 422 and no ticket.
    let s = Scene::new().await;
    s.request_with(
        "ch-t8-committed",
        json!(request_url_of(&A, "ch-t8-committed")),
        Some(900),
        Some(1),
    )
    .await;
    let seen = s.hydra_gets_of("ch-t8-committed").await;
    let a_cookie = s.me.cookie();
    let (issued, ()) = tokio::join!(s.ticket("ch-t8-committed", Some(&a_cookie)), async {
        s.hydra_get_arrived("ch-t8-committed", seen).await;
        s.consent("ch-t8-committed", &A, true).await;
    });
    assert_eq!(
        outcome(&issued),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("switch_unavailable"))
    );
    assert!(s
        .row("ch-t8-committed")
        .await
        .is_some_and(|row| row.digest.is_none()));
    assert_eq!(s.audits().await, 1, "only the consent itself");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x9_b_redeems_and_gets_only_the_continuation_url_for_every_prompt_shape() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let e = example("E11");
    let positives = e["derive"]["positive"].as_array().unwrap();
    assert_eq!(
        positives.len(),
        5,
        "no prompt, consent, none, two prompts, fragment"
    );
    for case in positives {
        let challenge = format!("ch-x9-{}", case["id"].as_str().unwrap());
        let url = case["request_url"]
            .as_str()
            .unwrap()
            .replace("client_E11", A.id);
        let expected = case["expect"].as_str().unwrap().replace("client_E11", A.id);
        s.request_with(&challenge, json!(url), None, None).await;
        let ticket = s.issue(&challenge).await;
        let (status, body) = s.redeem(&challenge, &ticket, Some(&b.cookie())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, json!({"redirect_to": expected}), "{}", case["id"]);
        assert!(s.redeemed(&challenge).await);
    }
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x9_the_contract_example_is_the_continuation_of_its_premise() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let e = example("E11");
    let premise = &e["premise"];
    let url = premise["request_url"]
        .as_str()
        .unwrap()
        .replace("client_E11", A.id);
    s.request_with("ch-x9-e11", json!(url), None, None).await;
    let ticket = s.issue("ch-x9-e11").await;
    let (_, body) = s.redeem("ch-x9-e11", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        body["redirect_to"].as_str().unwrap(),
        premise["resume_url"]
            .as_str()
            .unwrap()
            .replace("client_E11", A.id)
    );
    assert_eq!(
        e["redeem"]["rows"]["X9"]["body_has_only"],
        json!(["redirect_to"])
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x1_no_session_or_a_failing_session_check_consumes_nothing() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-x1", &A).await;
    let ticket = s.issue("ch-x1").await;
    Mock::given(method("GET"))
        .and(path("/sessions/whoami"))
        .and(header("cookie", "ory_kratos_session=broken"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&s.kratos)
        .await;
    for cookie in [None, Some("ory_kratos_session=broken".to_owned())] {
        let response = s.redeem("ch-x1", &ticket, cookie.as_deref()).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
    }
    // A's session check fails once while A holds a valid ticket: 403, nothing consumed; after the
    // recovery A still sees the consent screen of the same challenge.
    Mock::given(method("GET"))
        .and(path("/sessions/whoami"))
        .and(header("cookie", s.me.cookie().as_str()))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&s.kratos)
        .await;
    let response = s.redeem("ch-x1", &ticket, Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert!(!s.redeemed("ch-x1").await);
    let screen = s.screen("ch-x1").await;
    assert!(screen["groups"].is_array());
    let (status, _) = s.redeem("ch-x1", &ticket, Some(&b.cookie())).await;
    assert_eq!(status, StatusCode::OK, "the ticket was never consumed");
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x2_a_ticket_that_does_not_redeem_the_challenge_consumes_nothing() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let conflict = (StatusCode::CONFLICT, Some("switch_ticket_invalid"));

    // No row at all, and a row without a ticket.
    s.request("ch-x2-norow", &A).await;
    let response = s
        .redeem("ch-x2-norow", "any-ticket", Some(&b.cookie()))
        .await;
    assert_eq!(outcome(&response), conflict);
    s.request("ch-x2-noticket", &A).await;
    s.screen("ch-x2-noticket").await;
    let response = s
        .redeem("ch-x2-noticket", "any-ticket", Some(&b.cookie()))
        .await;
    assert_eq!(outcome(&response), conflict);

    // A tampered ticket, and the ticket of another challenge (which does not spoil the right one).
    s.request("ch-x2-x", &A).await;
    s.request("ch-x2-z", &A).await;
    let ticket_x = s.issue("ch-x2-x").await;
    let ticket_z = s.issue("ch-x2-z").await;
    let response = s
        .redeem("ch-x2-x", &format!("{ticket_x}x"), Some(&b.cookie()))
        .await;
    assert_eq!(outcome(&response), conflict);
    let response = s.redeem("ch-x2-x", &ticket_z, Some(&b.cookie())).await;
    assert_eq!(outcome(&response), conflict);
    assert!(!s.redeemed("ch-x2-x").await && !s.redeemed("ch-x2-z").await);
    let (status, _) = s.redeem("ch-x2-x", &ticket_x, Some(&b.cookie())).await;
    assert_eq!(status, StatusCode::OK);

    // Used.
    let response = s.redeem("ch-x2-x", &ticket_x, Some(&b.cookie())).await;
    assert_eq!(outcome(&response), conflict);

    // Expired by the database clock.
    sqlx::query(
        "UPDATE link_consent_challenges SET switch_ticket_expires_at = clock_timestamp() - interval '1 second' \
          WHERE challenge_digest = encode(sha256(convert_to('ch-x2-z', 'UTF8')), 'hex')",
    )
    .execute(s.w.pool())
    .await
    .unwrap();
    let response = s.redeem("ch-x2-z", &ticket_z, Some(&b.cookie())).await;
    assert_eq!(outcome(&response), conflict);
    assert!(!s.redeemed("ch-x2-z").await);

    // Committed.
    s.request("ch-x2-c", &A).await;
    s.accepts("ch-x2-c").await;
    let ticket_c = s.issue("ch-x2-c").await;
    let screen = s.screen("ch-x2-c").await;
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-x2-c", "submission-x2c-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let response = s.redeem("ch-x2-c", &ticket_c, Some(&b.cookie())).await;
    assert_eq!(outcome(&response), conflict);
    assert!(!s.redeemed("ch-x2-c").await);
    assert_eq!(s.accept_puts().await, 1, "only the consent itself");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x3_the_issuing_account_cannot_redeem_and_continues_the_challenge_as_is() {
    let s = Scene::new().await;
    s.request("ch-x3", &A).await;
    s.accepts("ch-x3").await;
    let screen = s.screen("ch-x3").await;
    let ticket = s.issue("ch-x3").await;
    let response = s.redeem("ch-x3", &ticket, Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    assert!(!s.redeemed("ch-x3").await);
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-x3", "submission-x3-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "A continues as is: {body}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x4_hydra_failures_consume_nothing_and_the_retry_after_recovery_redeems() {
    let s = Scene::new().await;
    let b = s.actor().await;
    for (n, (response, expected)) in [
        (
            ResponseTemplate::new(401).set_body_json(json!({"error": "request_unauthorized"})),
            StatusCode::GONE,
        ),
        (ResponseTemplate::new(404), StatusCode::GONE),
        (ResponseTemplate::new(500), StatusCode::BAD_GATEWAY),
    ]
    .into_iter()
    .enumerate()
    {
        let challenge = format!("ch-x4-{n}");
        s.request(&challenge, &A).await;
        let ticket = s.issue(&challenge).await;
        s.request_fails(&challenge, response, 1).await;
        let (status, body) = s.redeem(&challenge, &ticket, Some(&b.cookie())).await;
        assert_eq!(status, expected, "{body}");
        assert!(!s.redeemed(&challenge).await);
        if expected == StatusCode::BAD_GATEWAY {
            let (status, body) = s.redeem(&challenge, &ticket, Some(&b.cookie())).await;
            assert_eq!(status, StatusCode::OK, "after the recovery: {body}");
        }
    }
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x5_another_hydra_subject_or_client_consumes_nothing() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let other = s.actor().await;
    let conflict = (StatusCode::CONFLICT, Some("switch_ticket_invalid"));
    s.request("ch-x5-subject", &A).await;
    let ticket = s.issue("ch-x5-subject").await;
    s.request_as("ch-x5-subject", &other, &A, true, true, 1, None)
        .await;
    let response = s.redeem("ch-x5-subject", &ticket, Some(&b.cookie())).await;
    assert_eq!(outcome(&response), conflict, "H differs from O");
    assert!(!s.redeemed("ch-x5-subject").await);

    s.request("ch-x5-client", &A).await;
    let ticket = s.issue("ch-x5-client").await;
    s.request_as("ch-x5-client", &s.me, &Y, true, true, 1, None)
        .await;
    let response = s.redeem("ch-x5-client", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        conflict,
        "another client than the recorded one"
    );
    assert!(!s.redeemed("ch-x5-client").await);
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x6_a_request_url_that_cannot_be_continued_consumes_nothing() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let e = example("E11");
    let mut urls: Vec<Value> = Vec::new();
    for case in e["derive"]["negative"].as_array().unwrap() {
        match case.get("variants") {
            Some(variants) => urls.extend(
                variants
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v["request_url"].clone()),
            ),
            None => urls.push(case["request_url"].clone()),
        }
    }
    for (n, url) in urls.into_iter().enumerate() {
        let challenge = format!("ch-x6-{n}");
        s.request(&challenge, &A).await;
        let ticket = s.issue(&challenge).await;
        let url = match url {
            Value::String(url) => json!(url.replace("client_E11", A.id)),
            other => other,
        };
        s.request_with(&challenge, url.clone(), None, None).await;
        let response = s.redeem(&challenge, &ticket, Some(&b.cookie())).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("switch_unavailable")),
            "{url}"
        );
        assert!(!s.redeemed(&challenge).await, "{url}");
    }
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x7_a_busy_challenge_keeps_the_ticket_valid_for_the_retry() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-x7", &A).await;
    let ticket = s.issue("ch-x7").await;
    let lock = s.hold_lock("ch-x7").await;
    let response = s.redeem("ch-x7", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::CONFLICT, Some("consent_in_progress"))
    );
    assert!(!s.redeemed("ch-x7").await);
    lock.rollback().await.unwrap();
    let (status, body) = s.redeem("ch-x7", &ticket, Some(&b.cookie())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x8_a_reissue_after_the_precheck_makes_the_old_ticket_invalid() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-x8", &A).await;
    let first = s.issue("ch-x8").await;
    s.request_with(
        "ch-x8",
        json!(request_url_of(&A, "ch-x8")),
        Some(600),
        Some(1),
    )
    .await;
    let seen = s.hydra_gets_of("ch-x8").await;
    let b_cookie = b.cookie();
    let (redeemed, second) = tokio::join!(s.redeem("ch-x8", &first, Some(&b_cookie)), async {
        s.hydra_get_arrived("ch-x8", seen).await;
        s.issue("ch-x8").await
    });
    assert_eq!(
        outcome(&redeemed),
        (StatusCode::CONFLICT, Some("switch_ticket_invalid"))
    );
    assert!(!s.redeemed("ch-x8").await);
    let (status, body) = s.redeem("ch-x8", &second, Some(&b.cookie())).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "only the new ticket is valid: {body}"
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn x9_a_response_lost_after_the_redemption_is_not_answered_again() {
    let s = Scene::new().await;
    let b = s.actor().await;
    let ticket = s.switched("ch-lost", &b).await;
    let response = s.get("ch-lost", Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    let response = s.redeem("ch-lost", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::CONFLICT, Some("switch_ticket_invalid"))
    );
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn g2_a_redeemed_challenge_is_not_shown_and_hydra_is_not_asked() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.switched("ch-g2", &b).await;
    let gets = s.hydra_gets().await;
    let response = s.get("ch-g2", Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert_eq!(response.1["return_origin"], A.origin);
    for cookie in [Some(b.cookie()), None] {
        let response = s.get("ch-g2", cookie.as_deref()).await;
        assert_eq!(
            outcome(&response),
            (StatusCode::FORBIDDEN, Some("not_permitted"))
        );
        assert!(response.1.get("return_origin").is_none() || response.1["return_origin"].is_null());
    }
    assert_eq!(s.hydra_gets().await, gets, "Hydra is not asked");
    s.nothing_committed().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn r1_5prime_a_new_submission_for_a_redeemed_challenge_is_gone_for_a_and_forbidden_for_b() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-p5", &A).await;
    s.accepts("ch-p5").await;
    let screen = s.screen("ch-p5").await;
    let ticket = s.issue("ch-p5").await;
    let (status, _) = s.redeem("ch-p5", &ticket, Some(&b.cookie())).await;
    assert_eq!(status, StatusCode::OK);
    let post = s.mine(&screen, "ch-p5", "sub-new", true);
    let response = s.post(post.clone(), Some(&s.me.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert_eq!(response.1["return_origin"], A.origin);
    let response = s.post(post, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&response),
        (StatusCode::FORBIDDEN, Some("not_permitted"))
    );
    s.nothing_committed().await;
}

/// The refusal recorded before the redemption keeps its answer afterwards (same snapshot, E11
/// `recorded_before_redeem`); another body under the same id is a mismatch; a new id is 5'.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn r1_a_refusal_recorded_before_the_redemption_keeps_its_answer() {
    for recorded in [
        "collection_moved",
        "selection_stale",
        "not_permitted",
        "profile_unavailable",
    ] {
        let s = Scene::new().await;
        let b = s.actor().await;
        let challenge = format!("ch-rec-{recorded}");
        if matches!(recorded, "collection_moved" | "selection_stale") {
            s.consent("ch-rec-x", &X, true).await;
        }
        s.request(&challenge, &A).await;
        s.accepts(&challenge).await;
        let screen = s.screen(&challenge).await;
        let mut post = s.mine(&screen, &challenge, "sub-rec", true);
        let (status, code) = match recorded {
            "collection_moved" => {
                s.consent("ch-rec-y", &Y, false).await;
                (StatusCode::CONFLICT, "collection_moved")
            }
            "selection_stale" => {
                sqlx::query("UPDATE profile_links SET state = 'unlinked', unlinked_at = now(), unlink_reason = 'owner', perm_collection = false WHERE client_id = 'client-x'")
                    .execute(s.w.pool())
                    .await
                    .unwrap();
                (StatusCode::CONFLICT, "selection_stale")
            }
            "not_permitted" => {
                post["profile_id"] = json!(b.profile.nanoid);
                (StatusCode::FORBIDDEN, "not_permitted")
            }
            _ => {
                post["profile_id"] = json!("no-such-profile");
                (StatusCode::UNPROCESSABLE_ENTITY, "profile_unavailable")
            }
        };
        let first = s.post(post.clone(), Some(&s.me.cookie())).await;
        assert_eq!(outcome(&first), (status, Some(code)), "{recorded}");
        let links = s.count("SELECT count(*) FROM profile_links").await;
        let puts = s.accept_puts().await;
        let writes = s.hydra_writes().await;

        let ticket = s.issue(&challenge).await;
        let (redeemed, body) = s.redeem(&challenge, &ticket, Some(&b.cookie())).await;
        assert_eq!(redeemed, StatusCode::OK, "{recorded}: {body}");

        let again = s.post(post.clone(), Some(&s.me.cookie())).await;
        assert_eq!(
            outcome(&again),
            (status, Some(code)),
            "{recorded}: the same body"
        );
        let mut other = post.clone();
        other["include_private"] = json!(false);
        let mismatch = s.post(other, Some(&s.me.cookie())).await;
        assert_eq!(
            outcome(&mismatch),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("submission_mismatch")
            ),
            "{recorded}"
        );
        let mut fresh = post.clone();
        fresh["submission_id"] = json!("sub-new");
        let fresh_a = s.post(fresh.clone(), Some(&s.me.cookie())).await;
        assert_eq!(
            outcome(&fresh_a),
            (StatusCode::GONE, Some("consent_expired")),
            "{recorded}"
        );
        let fresh_b = s.post(fresh, Some(&b.cookie())).await;
        assert_eq!(
            outcome(&fresh_b),
            (StatusCode::FORBIDDEN, Some("not_permitted")),
            "{recorded}"
        );
        assert_eq!(
            s.count("SELECT count(*) FROM link_consent_attempts WHERE client_id = 'client-a'")
                .await,
            0
        );
        assert_eq!(
            s.count("SELECT count(*) FROM profile_links").await,
            links,
            "{recorded}: no link is written by the redemption or the re-sends"
        );
        assert_eq!(
            s.accept_puts().await,
            puts,
            "{recorded}: no accept PUT by the redemption or the re-sends"
        );
        assert_eq!(
            s.hydra_writes().await,
            writes,
            "{recorded}: nothing is sent to Hydra"
        );
        let other_consents = match recorded {
            "collection_moved" => 2,
            "selection_stale" => 1,
            _ => 0,
        };
        assert_eq!(
            s.audits().await,
            other_consents,
            "{recorded}: only the preparing consents"
        );
    }
}

/// DR-2 (route): the consent was committed first, so B's redemption of the ticket issued for the
/// same challenge is refused (X2) without consuming it, and A can still resume the committed
/// consent with its `resume_token`, which changes nothing that was committed.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn dr_2_a_commit_that_came_first_refuses_the_redemption_and_keeps_the_resume() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-dr2", &A).await;
    s.accepts("ch-dr2").await;
    let screen = s.screen("ch-dr2").await;
    let ticket = s.issue("ch-dr2").await;
    let before_row = s.row("ch-dr2").await.unwrap();
    let (status, body) = s
        .post(
            s.mine(&screen, "ch-dr2", "submission-dr2-0001", true),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let link = s.link("client-a").await;
    let attempts = s
        .count("SELECT count(*) FROM link_consent_attempts WHERE client_id = 'client-a'")
        .await;
    assert_eq!(attempts, 1);
    let puts = s.accept_puts().await;
    assert_eq!(puts, 1);

    let redeemed = s.redeem("ch-dr2", &ticket, Some(&b.cookie())).await;
    assert_eq!(
        outcome(&redeemed),
        (StatusCode::CONFLICT, Some("switch_ticket_invalid"))
    );
    assert_eq!(
        s.row("ch-dr2").await.unwrap(),
        before_row,
        "nothing consumed"
    );

    let (status, body) = s
        .post(
            s.mine(&screen, "ch-dr2", "submission-dr2-0002", false),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("consent_committed"))
    );
    let token = body["resume_token"].as_str().unwrap().to_owned();
    let (status, done) = s
        .post(
            json!({"consent_challenge": "ch-dr2", "resume_token": token}),
            Some(&s.me.cookie()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["mode"], "new");
    assert_eq!(
        s.link("client-a").await,
        link,
        "the committed content is unchanged"
    );
    assert_eq!(
        s.count("SELECT count(*) FROM link_consent_attempts WHERE client_id = 'client-a'")
            .await,
        attempts
    );
    assert_eq!(s.audits().await, 1);
    assert_eq!(s.row("ch-dr2").await.unwrap(), before_row);
}

/// DR-1 (route): a selection that passed the look-up before the redemption is turned away at the
/// commit and sends nothing to Hydra.
#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn dr_1_a_selection_that_passed_the_lookup_before_the_redemption_is_gone_at_the_commit() {
    let s = Scene::new().await;
    let b = s.actor().await;
    s.request("ch-dr1", &A).await;
    s.accepts("ch-dr1").await;
    let screen = s.screen("ch-dr1").await;
    let ticket = s.issue("ch-dr1").await;
    let post = s.mine(&screen, "ch-dr1", "sub-dr1", true);
    s.request_with(
        "ch-dr1",
        json!(request_url_of(&A, "ch-dr1")),
        Some(700),
        Some(1),
    )
    .await;
    let seen = s.hydra_gets_of("ch-dr1").await;
    let (a_cookie, b_cookie) = (s.me.cookie(), b.cookie());
    let (selected, redeemed) = tokio::join!(s.post(post, Some(&a_cookie)), async {
        s.hydra_get_arrived("ch-dr1", seen).await;
        s.redeem("ch-dr1", &ticket, Some(&b_cookie)).await
    });
    assert_eq!(redeemed.0, StatusCode::OK, "{}", redeemed.1);
    assert_eq!(
        outcome(&selected),
        (StatusCode::GONE, Some("consent_expired"))
    );
    assert_eq!(s.accept_puts().await, 0);
    s.nothing_committed().await;
}
