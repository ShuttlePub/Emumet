//! The login judgement of `GET /oauth2/login` against real Kratos and Hydra (E5, EA-8): no access
//! token is involved, and the refusal reaches the OAuth2 client.

use super::db::Db;
use super::emumet::{Config, Emumet};
use super::ory::{authorize, create_identity, kratos_login, BrowserFlow};
use super::stack::*;
use super::world::LOGIN_PORT;
use serde_json::json;
use std::collections::HashMap;
use url::Url;

fn query(url: &Url) -> HashMap<String, String> {
    url.query_pairs().into_owned().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn ea8_a_recovery_code_identity_needs_its_second_step_to_log_in() {
    std::env::set_current_dir(env!("CARGO_MANIFEST_DIR")).unwrap();
    wait_ory().await;
    let db = Db::create().await;
    let mut config = Config::new(&db.url());
    config.sender = false;
    config.port = Some(LOGIN_PORT);
    let _server = Emumet::start(&config).await;
    let email = format!("ea8-{}@example.test", uuid::Uuid::new_v4().simple());
    create_identity(&email).await;

    // Recovery codes are the only second step of this identity.
    let session = kratos_login(&email).await;
    let mut settings = BrowserFlow::start(&session, "settings", "").await;
    let generated = settings
        .submit(json!({"method": "lookup_secret", "lookup_secret_regenerate": true}))
        .await;
    let code = generated["ui"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|node| node["attributes"]["id"] == "lookup_secret_codes")
        .and_then(|node| node["attributes"]["text"]["context"]["secrets"][0]["text"].as_str())
        .expect("recovery codes")
        .to_string();
    settings
        .submit(json!({"method": "lookup_secret", "lookup_secret_confirm": true}))
        .await;

    let session = kratos_login(&email).await;
    let refused = authorize(&session).await;
    let answer = query(&refused);
    assert_eq!(
        answer.get("error").map(String::as_str),
        Some("second_step_required"),
        "{refused}"
    );
    assert_eq!(answer.get("state").map(String::as_str), Some("t1-state"));
    assert!(!answer.contains_key("code"), "{refused}");

    let mut second = BrowserFlow::start(&session, "login", "?aal=aal2").await;
    second
        .submit(json!({"method": "lookup_secret", "lookup_secret": code}))
        .await;
    let accepted = authorize(&second.session).await;
    assert!(query(&accepted).contains_key("code"), "{accepted}");
}
