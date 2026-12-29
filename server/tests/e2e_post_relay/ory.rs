//! Real Kratos + Hydra authentication (browser login flow with the mailed code -> Hydra
//! authorization code -> JWT).
use super::mail_code;
use super::stack::*;
use reqwest::header::{AUTHORIZATION, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use url::Url;

const REDIRECT_URI: &str = "http://127.0.0.1:9999/callback";
const CLIENT_ID: &str = "t1-e2e-client";
const CLIENT_SECRET: &str = "t1-e2e-secret";
/// Subject of the built-in login code mail of Kratos.
const LOGIN_SUBJECT: &str = "Login to your account";

/// One login per address at a time, so that the one new mail belongs to this login.
static LOGINS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(Default::default);
static CODES: LazyLock<Mutex<HashMap<String, Vec<String>>>> = LazyLock::new(Default::default);

/// Every code this process has logged `email` in with.
pub fn login_codes(email: &str) -> Vec<String> {
    CODES
        .lock()
        .unwrap()
        .get(&email.to_ascii_lowercase())
        .cloned()
        .unwrap_or_default()
}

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
            "verifiable_addresses": [{
                "value": email, "verified": true, "via": "email", "status": "completed"
            }]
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

/// A code login of `email`; returns the value of the identity session cookie.
pub async fn kratos_login(email: &str) -> String {
    let address = email.to_ascii_lowercase();
    let lock = LOGINS
        .lock()
        .unwrap()
        .entry(address.clone())
        .or_default()
        .clone();
    let _one = lock.lock().await;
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
    let submit = |body: serde_json::Value| {
        client
            .post(format!("{KRATOS_PUBLIC}/self-service/login?flow={id}"))
            .header("accept", "application/json")
            .header("cookie", &csrf_cookie)
            .json(&body)
            .send()
    };
    let known: HashSet<String> = mail_code::mailpit_messages(MAILPIT)
        .await
        .into_iter()
        .map(|mail| mail.id)
        .collect();
    let sent = submit(json!({"method":"code","identifier":email,"csrf_token":csrf}))
        .await
        .expect("Kratos code request failed");
    let status = sent.status();
    let answer: serde_json::Value = sent.json().await.unwrap();
    assert_eq!(answer["state"], "sent_email", "{status}: {answer}");
    let code = mail_code::wait_code(
        || mail_code::mailpit_messages(MAILPIT),
        email,
        &[LOGIN_SUBJECT],
        &known,
        Duration::from_secs(30),
    )
    .await
    .unwrap_or_else(|error| panic!("{error:?} for {email}"));
    CODES
        .lock()
        .unwrap()
        .entry(address)
        .or_default()
        .push(code.clone());
    let login = submit(json!({"method":"code","identifier":email,"code":code,"csrf_token":csrf}))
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

/// Where an authorization request of this identity session ends at the client, with either an
/// authorization code or the error of the login.
pub async fn authorize(session: &str) -> Url {
    ensure_client().await;
    let start = format!(
        "{HYDRA_PUBLIC}/oauth2/auth?client_id={CLIENT_ID}&response_type=code&scope=openid&redirect_uri={REDIRECT_URI}&audience=account&state=t1-state"
    );
    walk(session, &start, &mut Jar::new(), |url| {
        url.port() == Some(9999)
    })
    .await
}

/// A Kratos browser flow of an identity session.
pub struct BrowserFlow {
    kind: &'static str,
    id: String,
    csrf_cookie: String,
    csrf: String,
    /// The session cookie value, replaced when Kratos issues another one.
    pub session: String,
}

fn set_cookie(response: &reqwest::Response, prefix: &str) -> Option<String> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with(prefix))
        .map(|c| c.split(';').next().unwrap().to_string())
}

impl BrowserFlow {
    pub async fn start(session: &str, kind: &'static str, query: &str) -> Self {
        let init = Client::new()
            .get(format!(
                "{KRATOS_PUBLIC}/self-service/{kind}/browser{query}"
            ))
            .header("accept", "application/json")
            .header(COOKIE, format!("ory_kratos_session={session}"))
            .send()
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK, "{kind}{query}");
        let csrf_cookie = set_cookie(&init, "csrf_token").expect("no csrf cookie");
        let flow: serde_json::Value = init.json().await.unwrap();
        let csrf = flow["ui"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["attributes"]["name"] == "csrf_token")
            .and_then(|n| n["attributes"]["value"].as_str())
            .expect("csrf node")
            .to_string();
        Self {
            kind,
            id: flow["id"].as_str().expect("flow id").to_string(),
            csrf_cookie,
            csrf,
            session: session.to_string(),
        }
    }

    pub async fn submit(&mut self, mut body: serde_json::Value) -> serde_json::Value {
        body["csrf_token"] = json!(self.csrf);
        let response = Client::new()
            .post(format!(
                "{KRATOS_PUBLIC}/self-service/{}?flow={}",
                self.kind, self.id
            ))
            .header("accept", "application/json")
            .header(
                COOKIE,
                format!("{}; ory_kratos_session={}", self.csrf_cookie, self.session),
            )
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        if let Some(cookie) = set_cookie(&response, "ory_kratos_session=") {
            self.session = cookie.trim_start_matches("ory_kratos_session=").to_string();
        }
        let answer: serde_json::Value = response.json().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}: {answer}", self.kind);
        answer
    }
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

/// The tokens of one completed link consent (or of a refresh).
#[derive(Clone, Debug)]
pub struct LinkTokens {
    pub access: String,
    pub refresh: String,
    pub claims: serde_json::Value,
}

impl LinkTokens {
    pub fn grant_id(&self) -> String {
        self.claims["ext"]["grant_id"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
    pub fn link_id(&self) -> String {
        self.claims["ext"]["link_id"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

/// One real consent flow as the BFF drives it: the authorization request at Hydra, login with
/// the Kratos session of `email`, up to the consent challenge. The steps after that (GET the
/// screen, POST a selection, follow `redirect_to`, exchange the code) are separate calls so that
/// a test can stop, fail or repeat any of them.
pub struct LinkFlow {
    pub session: String,
    pub client_id: String,
    pub challenge: String,
    jar: Jar,
    /// The PKCE verifier of the authorization request, when it carried a challenge.
    pub verifier: Option<String>,
    /// The `state` of the last authorization response `finish` followed.
    pub returned_state: Option<String>,
}

fn is_consent_hop(u: &Url) -> bool {
    u.port() == Some(18080) && u.path() == "/oauth2/consent"
}

fn consent_challenge_of(consent: &Url) -> String {
    consent
        .query_pairs()
        .find(|(k, _)| k == "consent_challenge")
        .map(|(_, v)| v.to_string())
        .expect("consent challenge")
}

impl LinkFlow {
    pub async fn start(email: &str, origin: &str) -> Self {
        Self::start_with(email, origin, LINK_SCOPE).await
    }

    pub async fn start_with(email: &str, origin: &str, scope: &str) -> Self {
        let client_id = link_client(origin).await;
        let session = kratos_login(email).await;
        let mut jar = Jar::new();
        let start = format!(
            "{HYDRA_PUBLIC}/oauth2/auth?client_id={client_id}&response_type=code&scope={}&redirect_uri={REDIRECT_URI}&audience={SIGN_AUDIENCE}&state=t1-link-state",
            scope.replace(' ', "%20")
        );
        let consent = walk(&session, &start, &mut jar, is_consent_hop).await;
        Self {
            session,
            client_id,
            challenge: consent_challenge_of(&consent),
            jar,
            verifier: None,
            returned_state: None,
        }
    }

    /// An authorization request with PKCE (S256), a unique `state` and a `nonce`, as a real client
    /// sends it. Returns the flow and the `state` it used.
    pub async fn start_pkce(email: &str, origin: &str) -> (Self, String) {
        use sha2::{Digest, Sha256};
        let engine = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let unique = uuid::Uuid::new_v4().simple().to_string();
        let verifier = format!("{unique}{unique}-verifier");
        let challenge = base64::Engine::encode(engine, Sha256::digest(verifier.as_bytes()));
        let state = format!("t1-switch-state-{unique}");
        let client_id = link_client(origin).await;
        let session = kratos_login(email).await;
        let mut jar = Jar::new();
        let start = format!(
            "{HYDRA_PUBLIC}/oauth2/auth?client_id={client_id}&response_type=code&scope={}&redirect_uri={REDIRECT_URI}&audience={SIGN_AUDIENCE}&state={state}&nonce=t1-switch-nonce-{unique}&code_challenge={challenge}&code_challenge_method=S256",
            LINK_SCOPE.replace(' ', "%20")
        );
        let consent = walk(&session, &start, &mut jar, is_consent_hop).await;
        (
            Self {
                session,
                client_id,
                challenge: consent_challenge_of(&consent),
                jar,
                verifier: Some(verifier),
                returned_state: None,
            },
            state,
        )
    }

    /// The browser now has the Kratos session of `email` (the Hydra login session stays).
    pub async fn switch_kratos_session(&mut self, email: &str) {
        self.session = kratos_login(email).await;
    }

    /// Follows `url` with this flow's cookies up to the consent hop; the flow continues with the
    /// challenge found there. Returns that challenge.
    pub async fn follow_to_consent(&mut self, url: &str) -> String {
        let consent = walk(&self.session, url, &mut self.jar, is_consent_hop).await;
        self.challenge = consent_challenge_of(&consent);
        self.challenge.clone()
    }

    /// POST of a JSON body to `path` at `emumet` with this flow's Kratos session.
    pub async fn post_to(
        &self,
        emumet: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> (u16, serde_json::Value) {
        let response = Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap()
            .post(format!("{emumet}{path}"))
            .header(COOKIE, self.cookie())
            .json(body)
            .send()
            .await
            .expect("consent POST");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or_default())
    }

    pub fn cookie(&self) -> String {
        format!("ory_kratos_session={}", self.session)
    }

    /// GET of the consent screen at the Emumet under `emumet`.
    pub async fn get(&self, emumet: &str) -> (u16, serde_json::Value) {
        let response = Client::new()
            .get(format!(
                "{emumet}/oauth2/consent?consent_challenge={}",
                self.challenge
            ))
            .header(COOKIE, self.cookie())
            .send()
            .await
            .expect("consent GET");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or_default())
    }

    /// The selectable choice of `profile` on a `show_link_consent` screen.
    pub fn choice(screen: &serde_json::Value, profile: &str) -> Option<serde_json::Value> {
        screen["groups"]
            .as_array()?
            .iter()
            .flat_map(|g| g["profiles"].as_array().into_iter().flatten())
            .find(|p| p["profile_id"] == profile && p["selectable"] == true)
            .cloned()
    }

    pub fn selection(
        &self,
        choice: &serde_json::Value,
        submission: &str,
        include_private: bool,
    ) -> serde_json::Value {
        json!({
            "consent_challenge": self.challenge,
            "submission_id": submission,
            "profile_id": choice["profile_id"],
            "selection_token": choice["selection_token"],
            "include_private": include_private,
        })
    }

    pub async fn post(&self, emumet: &str, body: &serde_json::Value) -> (u16, serde_json::Value) {
        let response = Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap()
            .post(format!("{emumet}/oauth2/consent/link"))
            .header(COOKIE, self.cookie())
            .json(body)
            .send()
            .await
            .expect("consent POST");
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or_default())
    }

    /// Follows Hydra's `redirect_to` to the authorization code and exchanges it.
    pub async fn finish(&mut self, redirect_to: &str) -> LinkTokens {
        let done = walk(&self.session, redirect_to, &mut self.jar, |u| {
            u.port() == Some(9999)
        })
        .await;
        let code = done
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(|| panic!("no authorization code in {done}"));
        self.returned_state = done
            .query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.to_string());
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", self.client_id.as_str()),
        ];
        if let Some(verifier) = self.verifier.as_deref() {
            form.push(("code_verifier", verifier));
        }
        let token: serde_json::Value = Client::new()
            .post(format!("{HYDRA_PUBLIC}/oauth2/token"))
            .form(&form)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        tokens_of(&token)
    }
}

fn tokens_of(token: &serde_json::Value) -> LinkTokens {
    let access = token["access_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no access token: {token}"));
    let refresh = token["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("refresh token is issued: {token}"));
    LinkTokens {
        access: access.to_string(),
        refresh: refresh.to_string(),
        claims: claims_of(access),
    }
}

/// The refresh grant of a link client (public client, no secret). `Err` carries Hydra's answer.
pub async fn refresh(
    client_id: &str,
    refresh_token: &str,
) -> Result<LinkTokens, (u16, serde_json::Value)> {
    let response = Client::new()
        .post(format!("{HYDRA_PUBLIC}/oauth2/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ])
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    if status == 200 {
        Ok(tokens_of(&body))
    } else {
        Err((status, body))
    }
}

/// The Hydra client id registered for the link client of `origin` (idempotent).
pub async fn client_id_of(origin: &str) -> String {
    link_client(origin).await
}

/// One real link consent of `email` for `profile` (a Profile nanoid) and the client of `origin`,
/// as the BFF does it: authorization request at Hydra, login with the Kratos session, GET the
/// consent screen, POST the selection, then the code exchange.
///
/// Returns `(status, body)`. A Profile that is not offered as selectable answers `403`
/// `not_selectable` without any POST. A completed consent answers `200` with the consent result
/// and the access token claims under `claims` (and `refresh_token`, `client_id`).
pub async fn consent_link(
    emumet: &str,
    email: &str,
    profile: &str,
    origin: &str,
) -> (u16, serde_json::Value) {
    let mut flow = LinkFlow::start(email, origin).await;
    let (status, screen) = flow.get(emumet).await;
    assert_eq!(status, 200, "consent screen: {screen}");
    assert_eq!(screen["type"], "show_link_consent", "{screen}");
    let Some(choice) = LinkFlow::choice(&screen, profile) else {
        return (403, json!({"code": "not_selectable"}));
    };
    let submission = format!("t1-submission-{}", uuid::Uuid::new_v4().simple());
    let (status, mut body) = flow
        .post(emumet, &flow.selection(&choice, &submission, true))
        .await;
    if status != 200 {
        return (status, body);
    }
    let redirect_to = body["redirect_to"]
        .as_str()
        .expect("redirect_to")
        .to_string();
    let tokens = flow.finish(&redirect_to).await;
    body["claims"] = tokens.claims.clone();
    body["refresh_token"] = json!(tokens.refresh);
    body["client_id"] = json!(flow.client_id);
    (200, body)
}

/// What Hydra's admin API says about a consent challenge (its subject, client and recorded
/// authorization request).
pub async fn hydra_consent_request(challenge: &str) -> serde_json::Value {
    Client::new()
        .get(format!(
            "{HYDRA_ADMIN}/admin/oauth2/auth/requests/consent?consent_challenge={challenge}"
        ))
        .send()
        .await
        .expect("Hydra admin unreachable")
        .error_for_status()
        .expect("Hydra consent request")
        .json()
        .await
        .unwrap()
}
