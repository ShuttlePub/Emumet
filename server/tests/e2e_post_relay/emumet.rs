//! The source-built Emumet process under test, its HTTP API and the signed remote peer.
use super::stack::*;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

pub const MASTER_PASSWORD: &[u8] = b"t1-e2e-only-master-password";

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn working_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let password = dir.path().join("master-key-password");
    std::fs::write(&password, MASTER_PASSWORD).unwrap();
    std::fs::set_permissions(password, std::fs::Permissions::from_mode(0o600)).unwrap();
    dir
}

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub sender: bool,
    pub inbox: bool,
    /// Loopback HTTP peers allowed ONLY by the test-mode build (EMUMET_TEST_RELAY_ORIGINS).
    pub test_origins: Vec<String>,
    /// Exact HTTPS origins of POST_RELAY_ALLOWED_ORIGINS (the production allowlist).
    pub allowed_origins: Vec<String>,
    /// Real Ory (default) or a custom URL for every Ory dependency.
    pub ory: Option<String>,
    /// Overrides only the Hydra admin URL (a fault-injecting proxy in front of the real Hydra).
    pub hydra_admin: Option<String>,
    pub port: Option<u16>,
    pub worker_id: u32,
    pub jwks_timeout_ms: u32,
    pub extra: Vec<(String, String)>,
}

impl Config {
    pub fn new(database_url: &str) -> Self {
        Self {
            database_url: database_url.into(),
            sender: true,
            inbox: true,
            test_origins: vec![],
            allowed_origins: vec![],
            ory: None,
            hydra_admin: None,
            port: None,
            worker_id: 1,
            jwks_timeout_ms: 5000,
            extra: vec![],
        }
    }
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.extra.push((key.into(), value.into()));
        self
    }
}

pub struct Emumet {
    pub child: Child,
    pub base: String,
    pub address: String,
    pub log: std::path::PathBuf,
    pub dir: std::path::PathBuf,
    _keep: Option<tempfile::TempDir>,
}

impl Emumet {
    pub async fn start(config: &Config) -> Self {
        let dir = working_dir();
        let mut server = Self::start_in(config, dir.path()).await;
        server._keep = Some(dir);
        server
    }
    pub async fn start_in(config: &Config, dir: &std::path::Path) -> Self {
        let port = config.port.unwrap_or_else(free_port);
        let address = format!("127.0.0.1:{port}");
        let log = dir.join(format!(
            "server-{port}-{}.log",
            uuid::Uuid::new_v4().simple()
        ));
        let output = std::fs::File::create(&log).unwrap();
        let (hydra_issuer, hydra_admin, kratos, kratos_admin, keto_r, keto_w) = match &config.ory {
            Some(u) => (
                u.clone(),
                u.clone(),
                u.clone(),
                u.clone(),
                u.clone(),
                u.clone(),
            ),
            None => (
                format!("{HYDRA_PUBLIC}/"),
                HYDRA_ADMIN.to_string(),
                KRATOS_PUBLIC.to_string(),
                KRATOS_ADMIN.to_string(),
                KETO_READ.to_string(),
                KETO_WRITE.to_string(),
            ),
        };
        let mut command = Command::new(env!("CARGO_BIN_EXE_server"));
        command
            .current_dir(dir)
            .kill_on_drop(true)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env(
                "LD_LIBRARY_PATH",
                std::env::var("LD_LIBRARY_PATH").unwrap_or_default(),
            )
            .env("DATABASE_URL", &config.database_url)
            .env("PUBLIC_BASE_URL", PUBLIC)
            .env("HTTP_LISTEN_ADDR", &address)
            .env("HYDRA_ISSUER_URL", hydra_issuer)
            .env(
                "HYDRA_ADMIN_URL",
                config.hydra_admin.clone().unwrap_or(hydra_admin),
            )
            .env("KRATOS_PUBLIC_URL", kratos)
            .env("KRATOS_ADMIN_URL", kratos_admin)
            .env("KETO_READ_URL", keto_r)
            .env("KETO_WRITE_URL", keto_w)
            .env("EXPECTED_AUDIENCE", "account")
            .env("WORKER_ID", config.worker_id.to_string())
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("EMUMET_FILE_LOG_ENABLED", "false")
            .env("EMUMET_TEST_MODE_TOKEN", "t1-e2e-test-token")
            .env("AP_TEST_ALLOWED_FETCH_HOSTS", "127.0.0.1")
            .env(
                "EMUMET_TEST_RELAY_ORIGINS",
                serde_json::to_string(&config.test_origins).unwrap(),
            )
            .env(
                "POST_RELAY_ALLOWED_ORIGINS",
                serde_json::to_string(&config.allowed_origins).unwrap(),
            )
            .env("POST_RELAY_SENDER_ENABLED", config.sender.to_string())
            .env("POST_RELAY_INBOX_ENABLED", config.inbox.to_string())
            .env("JWKS_TIMEOUT_MS", config.jwks_timeout_ms.to_string())
            .env("SERVER_SHUTDOWN_TIMEOUT_SECS", "5")
            // Registration is not tested here: no enforcement canary target, so that no canary is
            // sent to whatever answers at the default Kratos address.
            .env("REGISTRATION_ENFORCEMENT_PROBE_TARGETS", "[]")
            .env("CORS_ALLOWED_ORIGINS", "*")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output);
        for (k, v) in &config.extra {
            command.env(k, v);
        }
        let child = command.spawn().expect("spawn server");
        let mut server = Self {
            child,
            base: format!("http://{address}"),
            address,
            log,
            dir: dir.to_path_buf(),
            _keep: None,
        };
        let c = client();
        let started = Instant::now();
        loop {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "server exited early: {}",
                server.logs()
            );
            if c.get(format!("{}/healthz", server.base))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                // The JWKS cache warms up once after the listener is bound; the first request waits
                // for that to end (the first test of the suite got a 401 "no JWKS key found" for a
                // fresh token when its request raced the warm-up).
                let warm = Instant::now();
                while warm.elapsed() < Duration::from_secs(20)
                    && !server.logs().contains("JWKS refresh")
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                return server;
            }
            assert!(
                started.elapsed() < Duration::from_secs(180),
                "server start bound exceeded: {}",
                server.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    pub fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
    pub fn pid(&self) -> u32 {
        self.child.id().expect("running")
    }
    pub fn signal(&self, signal: &str) {
        assert!(std::process::Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(self.pid().to_string())
            .status()
            .unwrap()
            .success());
    }
    pub async fn term(&mut self) {
        self.signal("TERM");
        let status = tokio::time::timeout(Duration::from_secs(20), self.child.wait())
            .await
            .expect("SIGTERM exit bound")
            .unwrap();
        assert!(status.success(), "{}", self.logs());
    }
    pub async fn kill(&mut self) {
        self.child.kill().await.unwrap();
        let _ = self.child.wait().await;
    }
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    // ---- authenticated API -------------------------------------------------------------
    pub async fn api(
        &self,
        method: &str,
        path: &str,
        jwt: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        self.api_org(method, path, jwt, None, body).await
    }
    /// Same, acting for an organization (X-Organization-Id carries the organization account nanoid).
    pub async fn api_org(
        &self,
        method: &str,
        path: &str,
        jwt: &str,
        org: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let method = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut request = client()
            .request(method.clone(), self.url(path))
            .bearer_auth(jwt);
        if method == reqwest::Method::POST && path == "/api/v1/accounts" {
            // Setup includes real RSA key generation in a debug build. It is not a relay
            // latency assertion: allow the slow CI runner more than the ordinary 20 s bound.
            request = request.timeout(Duration::from_secs(90));
        }
        if let Some(org) = org {
            request = request.header("X-Organization-Id", org);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        (
            status,
            serde_json::from_str(&text).unwrap_or(Value::String(text)),
        )
    }
    /// Returns (account_nanoid, profile_nanoid).
    pub async fn create_account(&self, jwt: &str, username: &str) -> (String, String) {
        let (status, body) = self
            .api("POST", "/api/v1/accounts", jwt, Some(json!({"name": format!("T1 {username}"), "is_bot": false, "profile_username": username})))
            .await;
        // The warnings of the authentication middleware say why a request was refused (no token, key
        // or claim is in them), so a 401 is explained without the whole server log.
        let refused = self
            .logs()
            .lines()
            .filter(|line| {
                line.contains("auth_middleware")
                    || line.contains("JWKS")
                    || line.contains("Independent HTTP")
            })
            .take(12)
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(status, 201, "account creation: {body}\n{refused}");
        (
            body["id"].as_str().unwrap().into(),
            body["profile_id"].as_str().unwrap().into(),
        )
    }
    /// Creates a link the way a connecting service does: a real Hydra authorization with the link
    /// scopes, the consent screen and selection of this server, then the code exchange.
    /// `200` carries `id` (the link id from the access token claims) and the token `claims`;
    /// a Profile this user may not select answers `403`.
    pub async fn register_link(&self, email: &str, profile: &str, origin: &str) -> (u16, Value) {
        let (status, mut body) = super::ory::consent_link(&self.base, email, profile, origin).await;
        if status == 200 {
            body["id"] = body["claims"]["ext"]["link_id"].clone();
        }
        (status, body)
    }
    pub async fn unlink(&self, jwt: &str, profile: &str, link: &str) -> (u16, Value) {
        self.api(
            "DELETE",
            &format!("/api/v1/profiles/{profile}/links/{link}"),
            jwt,
            None,
        )
        .await
    }
    pub async fn links(&self, jwt: &str, profile: &str) -> Value {
        self.api(
            "GET",
            &format!("/api/v1/profiles/{profile}/links"),
            jwt,
            None,
        )
        .await
        .1
    }
}

// ---- the remote ActivityPub peer that signs inbound requests ---------------------------------
pub struct RemotePeer {
    pub server: MockServer,
    pub actor: String,
    pub key_id: String,
    private_pem: Vec<u8>,
}

pub struct Inbound<'a> {
    pub body: Vec<u8>,
    pub content_type: &'a str,
    /// Extra headers included in the signature (e.g. big ones to overflow the evidence budget).
    pub signed_headers: Vec<(String, String)>,
    /// Extra, unsigned headers (e.g. Cookie / Authorization: must never be stored).
    pub plain_headers: Vec<(String, String)>,
}

impl<'a> Inbound<'a> {
    pub fn new(body: impl Into<Vec<u8>>) -> Self {
        Self {
            body: body.into(),
            content_type: "application/activity+json",
            signed_headers: vec![],
            plain_headers: vec![],
        }
    }
}

impl RemotePeer {
    pub async fn start() -> Self {
        use driver::crypto::RsaRawGenerator;
        use kernel::interfaces::crypto::RawKeyGenerator;
        let keys = RsaRawGenerator.generate_raw().unwrap();
        let server = MockServer::start().await;
        let actor = format!("{}/actor", server.uri());
        let key_id = format!("{actor}#key");
        Mock::given(path("/actor"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": actor, "type": "Person", "inbox": format!("{}/inbox", server.uri()),
                "publicKey": {"id": key_id, "owner": actor, "publicKeyPem": keys.public_key_pem}
            })))
            .mount(&server)
            .await;
        Self {
            server,
            actor,
            key_id,
            private_pem: keys.private_key_pem.to_vec(),
        }
    }
    pub fn activity_id(&self) -> String {
        format!("{}/activities/{}", self.server.uri(), uuid::Uuid::new_v4())
    }
    pub fn activity(&self, kind: &str, object: Value) -> Value {
        json!({"type": kind, "id": self.activity_id(), "actor": self.actor, "object": object})
    }
    pub fn note(&self, text: &str) -> Value {
        self.activity("Create", json!({"type": "Note", "content": text}))
    }
    pub async fn post(
        &self,
        server: &Emumet,
        profile_nanoid: &str,
        inbound: Inbound<'_>,
    ) -> reqwest::Response {
        self.post_at(&server.base, profile_nanoid, inbound).await
    }
    pub async fn prepare(&self, profile_nanoid: &str, inbound: Inbound<'_>) -> Prepared {
        use driver::http_signing::HttpSignerImpl;
        use kernel::interfaces::crypto::SigningAlgorithm;
        use kernel::interfaces::http_signing::{HttpSigner, HttpSigningRequest};
        use sha2::Digest;
        let target = format!("/ap/profiles/{profile_nanoid}/inbox");
        let digest = format!(
            "SHA-256={}",
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                sha2::Sha256::digest(&inbound.body)
            )
        );
        let mut headers = std::collections::HashMap::from([
            ("host".to_string(), "emumet.e2e.example".to_string()),
            (
                "date".to_string(),
                httpdate::fmt_http_date(std::time::SystemTime::now()),
            ),
            ("digest".to_string(), digest),
        ]);
        for (k, v) in &inbound.signed_headers {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        let extra_names: Vec<String> = inbound
            .signed_headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        let cavage_headers = if extra_names.is_empty() {
            HttpSignerImpl
                .sign(
                    &HttpSigningRequest {
                        method: "POST".into(),
                        url: format!("{PUBLIC}{target}"),
                        headers: headers.clone(),
                        body: Some(inbound.body.clone()),
                    },
                    &self.private_pem,
                    &self.key_id,
                    &SigningAlgorithm::Rsa3072,
                )
                .await
                .unwrap()
                .cavage_headers
        } else {
            // The shipped signer only covers (request-target) host date digest; extra covered
            // headers (to overflow the evidence budget) need a hand-built Cavage signature.
            use rsa::pkcs1::DecodeRsaPrivateKey;
            use rsa::pkcs8::DecodePrivateKey;
            use rsa::signature::{SignatureEncoding, Signer};
            let pem = String::from_utf8(self.private_pem.clone()).unwrap();
            let key = rsa::RsaPrivateKey::from_pkcs8_pem(&pem)
                .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(&pem))
                .unwrap();
            let mut names = vec![
                "(request-target)".to_string(),
                "host".into(),
                "date".into(),
                "digest".into(),
            ];
            names.extend(extra_names.clone());
            let lines: Vec<String> = names
                .iter()
                .map(|n| {
                    if n == "(request-target)" {
                        format!("(request-target): post {target}")
                    } else {
                        format!("{n}: {}", headers[n])
                    }
                })
                .collect();
            let signature = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(key)
                .sign(lines.join("\n").as_bytes());
            let header = format!(
                "keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"{}\",signature=\"{}\"",
                self.key_id,
                names.join(" "),
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    signature.to_bytes()
                )
            );
            std::collections::HashMap::from([("signature".to_string(), header)])
        };
        let mut all: Vec<(String, String)> = headers.into_iter().chain(cavage_headers).collect();
        all.extend(inbound.plain_headers.clone());
        Prepared {
            target,
            content_type: inbound.content_type.to_string(),
            body: inbound.body.clone(),
            headers: all,
        }
    }
    pub async fn post_at(
        &self,
        base: &str,
        profile_nanoid: &str,
        inbound: Inbound<'_>,
    ) -> reqwest::Response {
        let prepared = self.prepare(profile_nanoid, inbound).await;
        send_prepared(base, &prepared).await
    }
    pub async fn deliver_json(
        &self,
        server: &Emumet,
        profile_nanoid: &str,
        activity: &Value,
    ) -> reqwest::Response {
        self.post(
            server,
            profile_nanoid,
            Inbound::new(serde_json::to_vec(activity).unwrap()),
        )
        .await
    }
}

/// A fully signed inbound request that can be replayed many times (RSA signing in a debug build is
/// far slower than the server, so bursts replay a few distinct signed requests).
#[derive(Clone)]
pub struct Prepared {
    pub target: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

pub async fn send_prepared(base: &str, p: &Prepared) -> reqwest::Response {
    let mut request = client()
        .post(format!("{base}{}", p.target))
        .header("content-type", &p.content_type)
        .body(p.body.clone());
    for (k, v) in &p.headers {
        request = request.header(k, v);
    }
    request.send().await.expect("inbox request failed")
}
