//! Real Kratos + Hydra authentication (browser login flow -> Hydra authorization code -> JWT).
use super::stack::*;
use reqwest::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use url::Url;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/callback";
const CLIENT_ID: &str = "t1-e2e-client";
const CLIENT_SECRET: &str = "t1-e2e-secret";
pub const PASSWORD: &str = "T1-e2e-Password-9137!";

#[derive(Clone)]
pub struct User {
    pub email: String,
    pub jwt: String,
}

pub fn jwt_subject(jwt: &str) -> String {
    let payload = jwt.split('.').nth(1).expect("jwt payload");
    let bytes =
        base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["sub"].as_str().unwrap().to_string()
}

pub fn email(label: &str) -> String {
    format!("{label}-{}@t1-e2e.example", uuid::Uuid::new_v4().simple())
}

/// Creates the identity with the Kratos admin API (the registration flow is a separate, already
/// covered concern) and then authenticates it through the real browser login + Hydra flow.
pub async fn login_new_user(label: &str) -> User {
    let email = email(label);
    create_identity(&email).await;
    let jwt = get_jwt(&email).await;
    User { email, jwt }
}

pub async fn create_identity(email: &str) {
    let response = Client::new()
        .post(format!("{KRATOS_ADMIN}/admin/identities"))
        .json(&json!({
            "schema_id": "default",
            "traits": {"email": email},
            "credentials": {"password": {"config": {"password": PASSWORD}}}
        }))
        .send()
        .await
        .expect("Kratos admin unreachable");
    assert!(
        response.status() == StatusCode::CREATED,
        "identity creation failed: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
}

pub async fn get_jwt(email: &str) -> String {
    ensure_client().await;
    let session = kratos_login(email).await;
    let code = hydra_flow(&session).await;
    exchange(&code).await
}

async fn ensure_client() {
    let response = Client::new()
        .post(format!("{HYDRA_ADMIN}/admin/clients"))
        .json(&json!({
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "redirect_uris": [REDIRECT_URI],
            "scope": "openid offline",
            "token_endpoint_auth_method": "client_secret_basic",
            "audience": ["account"],
            "skip_consent": true
        }))
        .send()
        .await
        .expect("Hydra admin unreachable");
    assert!(
        matches!(
            response.status(),
            StatusCode::CREATED | StatusCode::CONFLICT
        ),
        "Hydra client creation failed: {}",
        response.status()
    );
}

async fn kratos_login(email: &str) -> String {
    let client = Client::new();
    let init = client
        .get(format!("{KRATOS_PUBLIC}/self-service/login/browser"))
        .header("accept", "application/json")
        .send()
        .await
        .expect("Kratos login flow init failed");
    let csrf_cookie = init
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("csrf_token"))
        .map(|c| c.split(';').next().unwrap().to_string())
        .expect("no csrf cookie");
    let flow: serde_json::Value = init.json().await.unwrap();
    let id = flow["id"].as_str().expect("flow id");
    let csrf = flow["ui"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|n| {
            (n["attributes"]["name"] == "csrf_token")
                .then(|| n["attributes"]["value"].as_str().unwrap().to_string())
        })
        .expect("csrf node");
    let login = client
        .post(format!("{KRATOS_PUBLIC}/self-service/login?flow={id}"))
        .header("accept", "application/json")
        .header("cookie", &csrf_cookie)
        .json(
            &json!({"method":"password","identifier":email,"password":PASSWORD,"csrf_token":csrf}),
        )
        .send()
        .await
        .expect("Kratos login failed");
    assert!(
        login.status().is_success(),
        "Kratos login status {}",
        login.status()
    );
    login
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.starts_with("ory_kratos_session=").then(|| {
                c.split(';')
                    .next()
                    .unwrap()
                    .trim_start_matches("ory_kratos_session=")
                    .to_string()
            })
        })
        .expect("no Kratos session cookie")
}

async fn hydra_flow(session: &str) -> String {
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut next = format!(
        "{HYDRA_PUBLIC}/oauth2/auth?client_id={CLIENT_ID}&response_type=code&scope=openid&redirect_uri={REDIRECT_URI}&audience=account&state=t1-state"
    );
    let mut seen = HashSet::new();
    let mut jar: HashMap<String, Vec<String>> = HashMap::new();
    for _ in 0..12 {
        let url = Url::parse(&next).unwrap();
        if url.port() == Some(9999) {
            return url
                .query_pairs()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.to_string())
                .unwrap_or_else(|| panic!("no authorization code in {url}"));
        }
        assert!(seen.insert(next.clone()), "redirect loop at {next}");
        let host = format!(
            "{}:{}",
            url.host_str().unwrap(),
            url.port_or_known_default().unwrap()
        );
        let mut cookies = jar.get(&host).cloned().unwrap_or_default();
        if host == LOGIN_ADDR {
            cookies.push(format!("ory_kratos_session={session}"));
        }
        let mut request = client.get(&next);
        if !cookies.is_empty() {
            request = request.header(COOKIE, cookies.join("; "));
        }
        let response = request.send().await.expect("oauth2 hop failed");
        for set in response.headers().get_all(SET_COOKIE).iter() {
            if let Ok(value) = set.to_str() {
                let pair = value.split(';').next().unwrap().to_string();
                let name = pair.split('=').next().unwrap().to_string();
                let cookies = jar.entry(host.clone()).or_default();
                cookies.retain(|c| !c.starts_with(&format!("{name}=")));
                cookies.push(pair);
            }
        }
        assert!(
            response.status().is_redirection(),
            "oauth2 hop status {}",
            response.status()
        );
        let location = response
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        next = if location.starts_with("http") {
            location
        } else {
            url.join(&location).unwrap().to_string()
        };
    }
    panic!("oauth2 flow exceeded hop limit");
}

async fn exchange(code: &str) -> String {
    let basic = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        format!("{CLIENT_ID}:{CLIENT_SECRET}"),
    );
    let response: serde_json::Value = Client::new()
        .post(format!("{HYDRA_PUBLIC}/oauth2/token"))
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
        ])
        .send()
        .await
        .unwrap()
        .error_for_status()
        .expect("Hydra token exchange failed")
        .json()
        .await
        .unwrap();
    response["access_token"]
        .as_str()
        .expect("access_token")
        .to_string()
}

/// The signing audience the Emumet under test advertises; a link consent has to request it.
const SIGN_AUDIENCE: &str = "https://emumet.e2e.example/internal/emumet/sign";
const LINK_SCOPE: &str = "openid offline_access emumet:sign emumet:receive.inbox emumet:forward.outbox emumet:receive.inbox.private";

type Jar = HashMap<String, Vec<String>>;

fn no_redirect() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

/// Follows redirects by hand (with a per-host cookie jar and the Kratos session on the Emumet
/// login/consent host) until `stop` accepts a URL; returns that URL without requesting it.
async fn walk(session: &str, start: &str, jar: &mut Jar, stop: impl Fn(&Url) -> bool) -> Url {
    let client = no_redirect();
    let mut next = start.to_string();
    for _ in 0..12 {
        let url = Url::parse(&next).unwrap();
        if stop(&url) {
            return url;
        }
        let host = format!(
            "{}:{}",
            url.host_str().unwrap(),
            url.port_or_known_default().unwrap()
        );
        let mut cookies = jar.get(&host).cloned().unwrap_or_default();
        if host == LOGIN_ADDR {
            cookies.push(format!("ory_kratos_session={session}"));
        }
        let mut request = client.get(&next);
        if !cookies.is_empty() {
            request = request.header(COOKIE, cookies.join("; "));
        }
        let response = request.send().await.expect("oauth2 hop failed");
        for set in response.headers().get_all(SET_COOKIE).iter() {
            if let Ok(value) = set.to_str() {
                let pair = value.split(';').next().unwrap().to_string();
                let name = pair.split('=').next().unwrap().to_string();
                let cookies = jar.entry(host.clone()).or_default();
                cookies.retain(|c| !c.starts_with(&format!("{name}=")));
                cookies.push(pair);
            }
        }
        assert!(
            response.status().is_redirection(),
            "oauth2 hop {next}: status {}",
            response.status()
        );
        let location = response
            .headers()
            .get(LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        next = url.join(&location).unwrap().to_string();
    }
    panic!("oauth2 flow exceeded hop limit");
}

/// Registers (idempotently) the link client of one home origin at the real Hydra.
async fn link_client(origin: &str) -> String {
    let id = format!(
        "t1-link-{}",
        origin.trim_start_matches("https://").replace('.', "-")
    );
    let response = Client::new()
        .post(format!("{HYDRA_ADMIN}/admin/clients"))
        .json(&json!({
            "client_id": id,
            "client_name": format!("T1 home {origin}"),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": [REDIRECT_URI],
            "scope": LINK_SCOPE,
            "token_endpoint_auth_method": "none",
            "audience": [SIGN_AUDIENCE],
            "metadata": {"origin": origin}
        }))
        .send()
        .await
        .expect("Hydra admin unreachable");
    assert!(
        matches!(
            response.status(),
            StatusCode::CREATED | StatusCode::CONFLICT
        ),
        "Hydra link client creation failed: {}",
        response.status()
    );
    id
}

fn claims_of(jwt: &str) -> serde_json::Value {
    let payload = jwt.split('.').nth(1).expect("jwt payload");
    serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
            .unwrap(),
    )
    .unwrap()
}

/// One real link consent of `email` for `profile` (a Profile nanoid) and the client of `origin`,
/// as the BFF does it: authorization request at Hydra, login with the Kratos session, GET the
/// consent screen, POST the selection, then the code exchange.
///
/// Returns `(status, body)`. A Profile that is not offered as selectable answers `403`
/// `not_selectable` without any POST. A completed consent answers `200` with the consent result
/// and the access token claims under `claims`.
pub async fn consent_link(
    emumet: &str,
    email: &str,
    profile: &str,
    origin: &str,
) -> (u16, serde_json::Value) {
    let client_id = link_client(origin).await;
    let session = kratos_login(email).await;
    let mut jar = Jar::new();
    let start = format!(
        "{HYDRA_PUBLIC}/oauth2/auth?client_id={client_id}&response_type=code&scope={}&redirect_uri={REDIRECT_URI}&audience={SIGN_AUDIENCE}&state=t1-link-state",
        LINK_SCOPE.replace(' ', "%20")
    );
    let consent = walk(&session, &start, &mut jar, |u| {
        u.port() == Some(18080) && u.path() == "/oauth2/consent"
    })
    .await;
    let challenge = consent
        .query_pairs()
        .find(|(k, _)| k == "consent_challenge")
        .map(|(_, v)| v.to_string())
        .expect("consent challenge");
    let cookie = format!("ory_kratos_session={session}");
    let http = Client::new();
    let screen = http
        .get(format!(
            "{emumet}/oauth2/consent?consent_challenge={challenge}"
        ))
        .header(COOKIE, &cookie)
        .send()
        .await
        .expect("consent GET");
    assert_eq!(screen.status(), 200, "consent screen");
    let screen: serde_json::Value = screen.json().await.unwrap();
    assert_eq!(screen["type"], "show_link_consent", "{screen}");
    let chosen = screen["groups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["profiles"].as_array().unwrap().iter())
        .find(|p| p["profile_id"] == profile && p["selectable"] == true);
    let Some(chosen) = chosen else {
        return (403, json!({"code": "not_selectable"}));
    };
    let response = http
        .post(format!("{emumet}/oauth2/consent/link"))
        .header(COOKIE, &cookie)
        .json(&json!({
            "consent_challenge": challenge,
            "submission_id": format!("t1-submission-{}", uuid::Uuid::new_v4().simple()),
            "profile_id": profile,
            "selection_token": chosen["selection_token"],
            "include_private": true,
        }))
        .send()
        .await
        .expect("consent POST");
    let status = response.status().as_u16();
    let mut body: serde_json::Value = response.json().await.unwrap_or_default();
    if status != 200 {
        return (status, body);
    }
    let redirect_to = body["redirect_to"]
        .as_str()
        .expect("redirect_to")
        .to_string();
    let done = walk(&session, &redirect_to, &mut jar, |u| u.port() == Some(9999)).await;
    let code = done
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| panic!("no authorization code in {done}"));
    let token: serde_json::Value = http
        .post(format!("{HYDRA_PUBLIC}/oauth2/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", client_id.as_str()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let access = token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access token: {token}"));
    assert!(
        token["refresh_token"].is_string(),
        "refresh token is issued: {token}"
    );
    body["claims"] = claims_of(access);
    (200, body)
}
