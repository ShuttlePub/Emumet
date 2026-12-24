//! Real-database tests for the Profile relationship routes (P3o), run against an isolated database
//! that has all production migrations applied, with a fake peer (HTTP mock).

use super::ProfileRelationshipRouter;
use crate::api::profile_delivery_worker::spawn_profile_delivery_worker;
use crate::auth::{
    auth_middleware, encode_test_jwt, generate_test_keys, AuthClaims, JwksCache, OidcConfig,
};
use crate::handler::AppModule;
use crate::route::profile_follow_list::ProfileFollowListRouter;
use application::profile_signing_key::CreateProfileSigningKeyUseCase;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use driver::crypto::FilePasswordProvider;
use driver::database::isolated_db::IsolatedDatabase;
use http_body_util::BodyExt;
use kernel::interfaces::config::DependOnPublicBaseUrl;
use kernel::interfaces::crypto::SigningAlgorithm;
use kernel::interfaces::database::{
    DatabaseConnection, DependOnDatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::read_model::{
    AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
};
use kernel::interfaces::repository::{
    AuthAccountRepository, AuthHostRepository, DependOnAuthAccountRepository,
    DependOnAuthHostRepository,
};
use kernel::prelude::entity::{
    Account, AccountKind, AuthAccountId, AuthHostId, Nanoid, Profile, ProfileDeliveryPolicy,
    ProfileId,
};
use kernel::test_utils::{
    unique_account_name, AccountBuilder, AuthAccountBuilder, AuthHostBuilder, ProfileBuilder,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const AUDIENCE: &str = "emumet";

struct User {
    token: String,
    account: Account,
    profile: Profile,
}

struct Harness {
    iso: IsolatedDatabase,
    module: AppModule,
    router: axum::Router,
    issuer: String,
    host_id: AuthHostId,
    keys: crate::auth::TestKeys,
    peer: MockServer,
    password: tempfile::NamedTempFile,
}

impl Harness {
    async fn new() -> Self {
        kernel::ensure_generator_initialized();
        let iso = IsolatedDatabase::create().await;
        let password = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(password.path(), b"relationship-route-password").unwrap();
        let issuer = format!("https://issuer.example/{}", uuid::Uuid::new_v4());
        let module = AppModule::new_for_oauth2_test(
            "http://localhost:65535".to_string(),
            "http://localhost:65535".to_string(),
        )
        .await
        .expect("AppModule init failed (is DATABASE_URL set?)")
        .with_database(iso.database.clone())
        .with_loopback_profile_delivery()
        .with_password_provider(FilePasswordProvider::with_paths(
            password.path(),
            password.path(),
        ))
        .await;
        let keys = generate_test_keys();
        let host_id = AuthHostId::default();
        let auth_host = AuthHostBuilder::new()
            .id(host_id.clone())
            .url(issuer.clone())
            .build();
        let mut executor = module.database_connection().connection().await.unwrap();
        module
            .auth_host_repository()
            .create(&mut executor, &auth_host)
            .await
            .expect("seed auth host");
        drop(executor);

        let oidc_config = Arc::new(OidcConfig {
            issuer_url: issuer.clone(),
            expected_audience: AUDIENCE.to_string(),
            jwks_refetch_interval_secs: 0,
        });
        let jwks_cache = Arc::new(JwksCache::new_with_jwks(
            issuer.clone(),
            keys.jwk_set.clone(),
        ));
        let router = axum::Router::new()
            // Both mount functions on one router: the paths must not overlap (axum panics on a
            // duplicate method registration for a path).
            .nest(
                "/api/v1",
                axum::Router::new()
                    .route_profile_relationships()
                    .route_profile_follow_lists(),
            )
            .layer(axum::middleware::from_fn_with_state(
                module.clone(),
                crate::api::organization_context::organization_context_middleware,
            ))
            .layer(axum::middleware::from_fn_with_state(
                (oidc_config, jwks_cache),
                auth_middleware,
            ))
            .with_state(module.clone());
        Self {
            iso,
            module,
            router,
            issuer,
            host_id,
            keys,
            peer: MockServer::start().await,
            password,
        }
    }

    fn token_for(&self, subject: &str) -> String {
        let claims = AuthClaims {
            iss: self.issuer.clone(),
            sub: subject.to_string(),
            aud: crate::auth::OneOrMany::One(AUDIENCE.to_string()),
            exp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock after Unix epoch")
                .as_secs()
                + 3600,
        };
        encode_test_jwt(&claims, &self.keys.encoding_key, &self.keys.kid)
    }

    async fn seed_account(&self, kind: AccountKind) -> Account {
        let account = AccountBuilder::new()
            .kind(kind)
            .name(unique_account_name())
            .build();
        let mut executor = self
            .module
            .database_connection()
            .connection()
            .await
            .unwrap();
        self.module
            .account_read_model()
            .create(&mut executor, &account)
            .await
            .expect("seed account");
        account
    }

    async fn seed_profile(&self, account: &Account) -> Profile {
        let profile = ProfileBuilder::new()
            .id(ProfileId::new(kernel::generate_id()))
            .account_id(account.id().clone())
            .nanoid(Nanoid::default())
            .build();
        use kernel::interfaces::database::{Transaction, TransactionalDatabaseConnection};
        use kernel::interfaces::home_link::{DependOnHomeLinkStore, HomeLinkStore};
        let mut tx = self
            .module
            .database_connection()
            .get_transaction()
            .await
            .unwrap();
        self.module
            .home_link_store()
            .lock_accounts(tx.connection(), std::slice::from_ref(profile.account_id()))
            .await
            .unwrap();
        self.module
            .profile_read_model()
            .create(tx.connection(), &profile)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        profile
    }

    async fn user(&self) -> User {
        let subject = format!("subject-{}", uuid::Uuid::new_v4());
        let auth_account_id = AuthAccountId::default();
        let auth_account = AuthAccountBuilder::new()
            .id(auth_account_id.clone())
            .host(self.host_id.clone())
            .client_id(subject.clone())
            .build();
        let account = self.seed_account(AccountKind::Personal).await;
        {
            let mut executor = self
                .module
                .database_connection()
                .connection()
                .await
                .unwrap();
            self.module
                .auth_account_repository()
                .create(&mut executor, &auth_account)
                .await
                .expect("seed auth account");
            self.module
                .account_read_model()
                .link_auth_account(&mut executor, account.id(), &auth_account_id)
                .await
                .expect("link auth account");
        }
        let profile = self.seed_profile(&account).await;
        User {
            token: self.token_for(&subject),
            account,
            profile,
        }
    }

    async fn call(
        &self,
        http_method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(http_method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        let request = match body {
            Some(body) => builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        }
        .expect("valid request");
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn mount_actor(&self, actor_path: &str) -> String {
        let id = format!("{}{actor_path}", self.peer.uri());
        Mock::given(method("GET"))
            .and(path(actor_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": id,
                "type": "Person",
                "inbox": format!("{}/inbox", self.peer.uri()),
            })))
            .mount(&self.peer)
            .await;
        id
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar::<_, i64>(sql)
            .fetch_one(&self.iso.pool)
            .await
            .unwrap()
    }
}

fn uri(profile: &Profile, tail: &str) -> String {
    format!("/api/v1/profiles/{}/{tail}", profile.nanoid().as_ref())
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn follow_list_and_unfollow_round_trip_through_the_routes() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_actor("/users/bob").await;

    let (status, created) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "follows"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created["profile_id"],
        alice.profile.nanoid().as_ref().as_str()
    );
    assert_eq!(created["target"], bob);
    assert_eq!(created["state"], "pending");
    let follow_id = created["id"].as_str().unwrap().to_string();
    assert_eq!(
        h.count("SELECT count(*) FROM profile_delivery_jobs").await,
        1
    );

    let (status, again) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "follows"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{again}");

    let (status, list) = h
        .call(
            Method::GET,
            &uri(&alice.profile, "following"),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], follow_id);

    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(&alice.profile, &format!("follows/{follow_id}")),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, list) = h
        .call(
            Method::GET,
            &uri(&alice.profile, "following"),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(list["items"].as_array().unwrap().is_empty());
    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(&alice.profile, &format!("follows/{follow_id}")),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn relationship_routes_authenticate_authorize_and_validate() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let mallory = h.user().await;
    let bob = h.mount_actor("/users/bob").await;
    let follows = uri(&alice.profile, "follows");

    let (status, _) = h
        .call(Method::POST, &follows, None, Some(json!({"target": bob})))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .call(
            Method::POST,
            &follows,
            Some(&mallory.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Method::POST,
            "/api/v1/profiles/no-such-profile/follows",
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(
            Method::POST,
            &follows,
            Some(&alice.token),
            Some(json!({"target": "ftp://nope"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = h
        .call(
            Method::GET,
            &uri(&alice.profile, "following"),
            Some(&mallory.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.count("SELECT count(*) FROM profile_follows").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn block_and_mute_routes_apply_the_individual_actor_semantics() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_actor("/users/bob").await;

    let (status, mute) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mute}");
    assert_eq!(mute["kind"], "mute");
    let (status, _) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "follows"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a mute does not reject follows"
    );

    let (status, block) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "blocks"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{block}");
    assert_eq!(block["kind"], "block");
    assert_eq!(
        h.count(
            "SELECT count(*) FROM profile_follows WHERE state = 'ended' AND end_reason = 'blocked'"
        )
        .await,
        1,
        "blocking detaches the follow"
    );
    let (status, _) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "follows"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a block rejects new follows"
    );

    let block_id = block["id"].as_str().unwrap();
    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(&alice.profile, &format!("blocks/{block_id}")),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(&alice.profile, &format!("blocks/{block_id}")),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(
                &alice.profile,
                &format!("mutes/{}", mute["id"].as_str().unwrap()),
            ),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(h.count("SELECT count(*) FROM profile_blocks").await, 0);
    assert_eq!(h.count("SELECT count(*) FROM profile_mutes").await, 0);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_delivery_worker_loop_delivers_and_stops_on_shutdown() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_actor("/users/bob").await;
    Mock::given(method("POST"))
        .and(path("/inbox"))
        .respond_with(ResponseTemplate::new(202))
        .mount(&h.peer)
        .await;
    {
        let deps = h.module.clone();
        let profile_id = alice.profile.id().clone();
        let nanoid = alice.profile.nanoid().clone();
        h.module
            .transaction_manager()
            .transaction(move |executor| {
                Box::pin(async move {
                    deps.create_profile_signing_key(
                        executor,
                        profile_id,
                        &nanoid,
                        SigningAlgorithm::Rsa3072,
                    )
                    .await
                    .map(|_| ())
                })
            })
            .await
            .unwrap();
    }
    let (status, _) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "follows"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (shutdown, handle) = spawn_profile_delivery_worker(
        Arc::new(h.module.clone()),
        ProfileDeliveryPolicy::default(),
        Duration::from_millis(50),
    );
    let mut delivered = false;
    for _ in 0..200 {
        if h.count("SELECT count(*) FROM profile_delivery_jobs WHERE state = 'delivered'")
            .await
            == 1
        {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.trigger();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("the worker stops after shutdown")
        .unwrap();

    assert!(delivered, "the loop delivered the Follow");
    let inbox_hits = h
        .peer
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(inbox_hits, 1);
    let _ = (&alice.account, &h.password);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn following_a_local_profile_completes_through_the_routes_without_a_delivery_job() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.user().await;
    let alice_url = format!(
        "{}/ap/profiles/{}",
        h.module.public_base_url().as_str().trim_end_matches('/'),
        alice.profile.nanoid().as_ref()
    );

    let (status, created) = h
        .call(
            Method::POST,
            &uri(&bob.profile, "follows"),
            Some(&bob.token),
            Some(json!({"target": alice_url})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["state"], "accepted");
    assert_eq!(created["target"], alice_url);
    assert_eq!(
        h.count("SELECT count(*) FROM profile_delivery_jobs").await,
        0
    );

    let (status, following) = h
        .call(
            Method::GET,
            &uri(&bob.profile, "following"),
            Some(&bob.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(following["items"].as_array().unwrap().len(), 1);
    let (status, followers) = h
        .call(
            Method::GET,
            &uri(&alice.profile, "followers"),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(followers["items"].as_array().unwrap().len(), 1);

    let follow_id = created["id"].as_str().unwrap();
    let (status, _) = h
        .call(
            Method::DELETE,
            &uri(&bob.profile, &format!("follows/{follow_id}")),
            Some(&bob.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        h.count("SELECT count(*) FROM profile_delivery_jobs").await,
        0
    );
    let _ = (&alice.account, &bob.account);
}

impl Harness {
    /// An actor document that carries the display data (`preferredUsername`, `name`, `icon`).
    async fn mount_person(&self, actor_path: &str, username: &str, name: &str) -> String {
        let id = format!("{}{actor_path}", self.peer.uri());
        Mock::given(method("GET"))
            .and(path(actor_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": id,
                "type": "Person",
                "inbox": format!("{}/inbox", self.peer.uri()),
                "preferredUsername": username,
                "name": name,
                "icon": {"type": "Image", "url": format!("https://cdn.example/{username}.png")},
            })))
            .mount(&self.peer)
            .await;
        id
    }

    async fn actor_gets(&self, actor_path: &str) -> usize {
        self.peer
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|request| request.method.as_str() == "GET" && request.url.path() == actor_path)
            .count()
    }

    /// Reads the list until the first item's `target_actor.status` is `status` (the fetch runs in
    /// the background after a response), or fails after a few seconds.
    async fn list_until(&self, user: &User, tail: &str, index: usize, status: &str) -> Value {
        for _ in 0..100 {
            let (code, body) = self
                .call(
                    Method::GET,
                    &uri(&user.profile, tail),
                    Some(&user.token),
                    None,
                )
                .await;
            assert_eq!(code, StatusCode::OK, "{body}");
            if body["items"][index]["target_actor"]["status"] == status {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the target_actor status never became {status}");
    }
}

fn keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    keys
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn mute_and_block_lists_describe_remote_targets_after_the_background_fetch() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_person("/users/bob", "bob", "Bob Builder").await;
    let carol = h.mount_person("/users/carol", "carol", "Carol").await;

    // Create: the existing fields are intact and target_actor is added, still without data.
    let (status, mute) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mute}");
    assert_eq!(
        keys(&mute),
        [
            "created_at",
            "id",
            "kind",
            "profile_id",
            "target",
            "target_actor"
        ]
    );
    assert_eq!(mute["kind"], "mute");
    assert_eq!(mute["profile_id"], alice.profile.nanoid().as_ref().as_str());
    assert_eq!(mute["target"], bob);
    assert_eq!(
        mute["target_actor"],
        json!({
            "kind": "remote", "actor_url": bob, "profile_id": null, "status": "pending",
            "acct": null, "preferred_username": null, "display_name": null, "icon_url": null,
        })
    );

    // The list: the background fetch started by the create (or by this read) fills the cache and a
    // later read returns the data.
    let list = h.list_until(&alice, "mutes", 0, "resolved").await;
    assert_eq!(keys(&list), ["items", "next_cursor"]);
    assert_eq!(list["next_cursor"], Value::Null);
    let item = &list["items"][0];
    assert_eq!(
        keys(item),
        [
            "created_at",
            "id",
            "kind",
            "profile_id",
            "target",
            "target_actor"
        ]
    );
    assert_eq!(item["id"], mute["id"]);
    assert_eq!(item["created_at"], mute["created_at"]);
    assert_eq!(item["target"], bob);
    let host = h.peer.address().to_string();
    assert_eq!(
        item["target_actor"],
        json!({
            "kind": "remote", "actor_url": bob, "profile_id": null, "status": "resolved",
            "acct": format!("bob@{host}"), "preferred_username": "bob",
            "display_name": "Bob Builder", "icon_url": "https://cdn.example/bob.png",
        })
    );

    // Reading again never fetches again while the data is fresh.
    let fetched = h.actor_gets("/users/bob").await;
    for _ in 0..3 {
        h.call(
            Method::GET,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            None,
        )
        .await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.actor_gets("/users/bob").await, fetched);

    // The block list is described the same way (the block create path also resolves the inbox).
    let (status, block) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "blocks"),
            Some(&alice.token),
            Some(json!({"target": carol})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{block}");
    assert_eq!(block["kind"], "block");
    assert_eq!(block["target_actor"]["kind"], "remote");
    let list = h.list_until(&alice, "blocks", 0, "resolved").await;
    assert_eq!(list["items"][0]["target"], carol);
    assert_eq!(list["items"][0]["target_actor"]["display_name"], "Carol");
    assert_eq!(
        list["items"][0]["target_actor"]["acct"],
        format!("carol@{host}")
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn an_unreachable_target_falls_back_to_unavailable_and_the_list_still_works() {
    let h = Harness::new().await;
    let alice = h.user().await;
    // No actor document is mounted: the peer answers 404.
    let ghost = format!("{}/users/ghost", h.peer.uri());
    let (status, mute) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            Some(json!({"target": ghost})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mute}");
    let list = h.list_until(&alice, "mutes", 0, "unavailable").await;
    assert_eq!(
        list["items"][0]["target_actor"],
        json!({
            "kind": "remote", "actor_url": ghost, "profile_id": null, "status": "unavailable",
            "acct": null, "preferred_username": null, "display_name": null, "icon_url": null,
        })
    );
    assert_eq!(list["items"][0]["target"], ghost);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn local_targets_are_described_in_the_same_shape_and_lists_stay_owner_only() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.user().await;
    let mallory = h.user().await;
    let bob_nanoid = bob.profile.nanoid().as_ref().to_string();
    let (status, created) = h
        .call(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            Some(json!({"target": bob_nanoid})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let target_actor = &created["target_actor"];
    assert_eq!(target_actor["kind"], "local");
    assert_eq!(target_actor["profile_id"], bob_nanoid);
    assert_eq!(target_actor["status"], "resolved");
    assert_eq!(target_actor["actor_url"], created["target"]);
    // The default test Profile has a display name but no username or icon: resolved, the missing parts are null.
    assert_eq!(target_actor["acct"], Value::Null);
    assert_eq!(target_actor["preferred_username"], Value::Null);
    assert_eq!(
        target_actor["display_name"],
        kernel::test_utils::DEFAULT_DISPLAY_NAME
    );
    assert_eq!(target_actor["icon_url"], Value::Null);

    let (status, list) = h
        .call(
            Method::GET,
            &uri(&alice.profile, "mutes"),
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["items"][0]["target_actor"], *target_actor);

    for tail in ["mutes", "blocks"] {
        let (status, _) = h
            .call(Method::GET, &uri(&alice.profile, tail), None, None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{tail}");
        let (status, body) = h
            .call(
                Method::GET,
                &uri(&alice.profile, tail),
                Some(&mallory.token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{tail}");
        assert!(body.get("items").is_none(), "{tail}: nothing leaks");
        let (status, own) = h
            .call(
                Method::GET,
                &uri(&mallory.profile, tail),
                Some(&mallory.token),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            own["items"],
            json!([]),
            "{tail}: Alice's settings do not leak"
        );
    }
    let (status, _) = h
        .call(
            Method::GET,
            "/api/v1/profiles/no-such-profile/mutes",
            Some(&alice.token),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

impl Harness {
    /// 応答 (ヘッダ) だけを受け取り、本体はまだ取り出さない。本体を取り出し終える (`finish`)・破棄するまで、
    /// バックグラウンドの取得は始まらない (ソケットへの書き込み完了は保証の対象外)。
    async fn call_deferred(
        &self,
        http_method: Method,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> axum::response::Response {
        let builder = Request::builder()
            .method(http_method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"));
        let request = match body {
            Some(body) => builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_string())),
            None => builder.body(Body::empty()),
        }
        .expect("valid request");
        self.router.clone().oneshot(request).await.unwrap()
    }

    async fn wait_for_actor_gets(&self, actor_path: &str, expected: usize) {
        for _ in 0..200 {
            if self.actor_gets(actor_path).await >= expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "{actor_path} was fetched {} times, expected {expected}",
            self.actor_gets(actor_path).await
        );
    }
}

async fn finish(response: axum::response::Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_background_fetch_starts_only_after_the_response_body_has_been_taken() {
    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_person("/users/bob", "bob", "Bob").await;

    // 作成: 応答を受け取った後も、本体を取り出し終えるまで peer への接続は 0 件。
    let response = h
        .call_deferred(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            &alice.token,
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        h.actor_gets("/users/bob").await,
        0,
        "no peer connection before the response body has been taken"
    );
    let (_, created) = finish(response).await;
    assert_eq!(created["target_actor"]["status"], "pending");
    h.wait_for_actor_gets("/users/bob", 1).await;
    h.list_until(&alice, "mutes", 0, "resolved").await;

    // 一覧: 期限切れにして再取得を要求させる。同様に応答の完了前は接続しない。
    sqlx::query(
        "UPDATE profile_remote_actor_cache SET next_refresh_at = now() - interval '1 minute'",
    )
    .execute(&h.iso.pool)
    .await
    .unwrap();
    let fetched = h.actor_gets("/users/bob").await;
    let response = h
        .call_deferred(
            Method::GET,
            &uri(&alice.profile, "mutes"),
            &alice.token,
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        h.actor_gets("/users/bob").await,
        fetched,
        "the list never starts the fetch before its response body has been taken"
    );
    let (_, list) = finish(response).await;
    // 古い (期限切れの) データはそのまま返り、取得は本体を取り出し終えた後に走る。
    assert_eq!(list["items"][0]["target_actor"]["status"], "resolved");
    h.wait_for_actor_gets("/users/bob", fetched + 1).await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn a_partly_taken_body_does_not_start_the_fetch_until_it_is_dropped() {
    use http_body_util::BodyExt;

    let h = Harness::new().await;
    let alice = h.user().await;
    let bob = h.mount_person("/users/bob", "bob", "Bob").await;
    let response = h
        .call_deferred(
            Method::POST,
            &uri(&alice.profile, "mutes"),
            &alice.token,
            Some(json!({"target": bob})),
        )
        .await;
    assert_eq!(response.status(), StatusCode::CREATED);
    // The only data frame is taken and held: the body has not returned None and is not dropped.
    let mut body = response.into_body();
    let frame = body.frame().await.expect("a data frame").unwrap();
    assert!(frame.is_data());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        h.actor_gets("/users/bob").await,
        0,
        "taking the last data frame does not start the fetch"
    );
    drop(body);
    h.wait_for_actor_gets("/users/bob", 1).await;
}

/// E1-V P-3 (S1 measurement, base `8a3e4dd`): how long the product-default delivery worker takes to
/// send 200 `Accept` jobs inserted by one transaction to a peer that answers 202. Defaults are the
/// product's: poll interval 2 s (`PROFILE_DELIVERY_POLL_INTERVAL_MS` unset), 10 jobs per cycle
/// (`ProfileDeliveryPolicy::default()`). Start = the database clock read right after the commit of
/// the insert; end = the peer's receipt of the 200th request, cross-checked against the maximum
/// `delivered_at`. Run explicitly: `cargo test -p server --lib p3_ -- --ignored --nocapture`.
#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "E1-V P-3 measurement (about 40 s); run explicitly"]
async fn p3_default_delivery_of_200_accept_jobs() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    const JOBS: usize = 200;
    let h = Harness::new().await;
    let account = h.seed_account(AccountKind::Personal).await;
    let profile = h.seed_profile(&account).await;
    {
        let deps = h.module.clone();
        let profile_id = profile.id().clone();
        let nanoid = profile.nanoid().clone();
        h.module
            .transaction_manager()
            .transaction(move |executor| {
                Box::pin(async move {
                    deps.create_profile_signing_key(
                        executor,
                        profile_id,
                        &nanoid,
                        SigningAlgorithm::Rsa3072,
                    )
                    .await
                    .map(|_| ())
                })
            })
            .await
            .unwrap();
    }

    let received = Arc::new(AtomicUsize::new(0));
    let first_at = Arc::new(Mutex::new(None::<SystemTime>));
    let last_at = Arc::new(Mutex::new(None::<SystemTime>));
    {
        let (received, first_at, last_at) = (received.clone(), first_at.clone(), last_at.clone());
        Mock::given(method("POST"))
            .and(path("/inbox"))
            .respond_with(move |_: &wiremock::Request| {
                let now = SystemTime::now();
                let n = received.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    *first_at.lock().unwrap() = Some(now);
                }
                if n == JOBS {
                    *last_at.lock().unwrap() = Some(now);
                }
                ResponseTemplate::new(202)
            })
            .mount(&h.peer)
            .await;
    }

    // The worker is already running (as in production) when the jobs are committed; one second
    // into the 2 s cycle, so the first poll after the commit is not artificially aligned.
    let (shutdown, handle) = spawn_profile_delivery_worker(
        Arc::new(h.module.clone()),
        ProfileDeliveryPolicy::default(),
        Duration::from_millis(2000),
    );
    tokio::time::sleep(Duration::from_millis(1000)).await;

    let inbox = format!("{}/inbox", h.peer.uri());
    let mut tx = h.iso.pool.begin().await.unwrap();
    for i in 0..JOBS {
        let activity_id = format!("https://emumet.test/activities/p3-{i}");
        let payload = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "id": activity_id,
            "type": "Accept",
            "actor": "https://emumet.test/users/p3",
            "object": {"type": "Follow", "id": format!("https://remote.test/follows/{i}")},
        })
        .to_string();
        sqlx::query(
            "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, \
             target_inbox, payload, state, next_attempt_at, created_at, updated_at) \
             VALUES ($1, $2, 'Accept', $3, $4, $5, 'pending', now(), now(), now())",
        )
        .bind(kernel::generate_id())
        .bind(*profile.id().as_ref())
        .bind(activity_id)
        .bind(&inbox)
        .bind(payload)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    let started_epoch: f64 =
        sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::float8")
            .fetch_one(&h.iso.pool)
            .await
            .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    while received.load(Ordering::SeqCst) < JOBS && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let delivered_epoch: Option<f64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM max(delivered_at))::float8 FROM profile_delivery_jobs",
    )
    .fetch_one(&h.iso.pool)
    .await
    .unwrap();
    shutdown.trigger();
    tokio::time::timeout(Duration::from_secs(10), handle)
        .await
        .expect("the worker stops after shutdown")
        .unwrap();

    let epoch = |t: SystemTime| t.duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    let total = received.load(Ordering::SeqCst);
    let delivered_rows = h
        .count("SELECT count(*) FROM profile_delivery_jobs WHERE state = 'delivered'")
        .await;
    let first = first_at.lock().unwrap().map(epoch);
    let last = last_at.lock().unwrap().map(epoch);
    println!(
        "PROOF P-3 jobs={JOBS} received={total} delivered_rows={delivered_rows} \
         start_db_epoch={started_epoch:.3} first_rx_s={:.3} last_rx_s={:.3} \
         max_delivered_at_s={:.3} jobs_per_s={:.3}",
        first.map_or(f64::NAN, |t| t - started_epoch),
        last.map_or(f64::NAN, |t| t - started_epoch),
        delivered_epoch.map_or(f64::NAN, |t| t - started_epoch),
        last.map_or(f64::NAN, |t| JOBS as f64 / (t - started_epoch)),
    );
    assert_eq!(total, JOBS, "every job reached the peer");
    assert_eq!(delivered_rows, JOBS as i64);
    let elapsed = last.expect("the 200th request was received") - started_epoch;
    assert!(
        elapsed <= 300.0,
        "P-3 bound is 5 minutes, took {elapsed:.1}s"
    );
}
