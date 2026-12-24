//! MP-1 (E1-V 4): two real server processes on one database. P keeps its signing cache warm; Q
//! rotates. What P signs with follows the database at once: the new key after an immediate rotation,
//! a refusal while the owner is locked (its jobs are not claimed), and a refusal after Q found the
//! ciphertext corrupt. The entrance is the test-mode I-3 (`/__test__/keys/...`).
//!
//! Each process has its own port, working directory (own `master-key-password`) and `WORKER_ID`.
//! The database is an isolated one: registering master key versions never touches a shared one.
#![cfg(all(unix, feature = "test-mode"))]

use driver::database::isolated_db::IsolatedDatabase;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::read_model::{
    AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
};
use kernel::prelude::entity::AccountId;
use kernel::test_utils::{AccountBuilder, ProfileBuilder};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

const TOKEN: &str = "mp1-process-test-token";
const PASSWORD: &[u8] = b"mp1-process-test-only-password";
const PUBLIC: &str = "https://emumet.example";

fn database_url(db: &IsolatedDatabase) -> String {
    let mut url =
        url::Url::parse(&std::env::var("DATABASE_URL").expect("MP-1 needs DATABASE_URL")).unwrap();
    url.set_path(db.pool.connect_options().get_database().unwrap());
    url.to_string()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap()
}

struct Process {
    child: Child,
    base: String,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Process {
    async fn start(db: &IsolatedDatabase, worker_id: u32, ory: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let password = dir.path().join("master-key-password");
        std::fs::write(&password, PASSWORD).unwrap();
        std::fs::set_permissions(password, std::fs::Permissions::from_mode(0o600)).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let address = format!("127.0.0.1:{port}");
        let log = dir.path().join(format!("server-{port}.log"));
        let output = std::fs::File::create(&log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_server"))
            .current_dir(dir.path())
            .kill_on_drop(true)
            .env("DATABASE_URL", database_url(db))
            .env("PUBLIC_BASE_URL", PUBLIC)
            .env("HTTP_LISTEN_ADDR", &address)
            .env("HYDRA_ISSUER_URL", ory)
            .env("HYDRA_ADMIN_URL", ory)
            .env("KRATOS_PUBLIC_URL", ory)
            .env("KETO_READ_URL", ory)
            .env("KETO_WRITE_URL", ory)
            .env("WORKER_ID", worker_id.to_string())
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("EMUMET_FILE_LOG_ENABLED", "false")
            .env("EMUMET_TEST_MODE_TOKEN", TOKEN)
            .env("POST_RELAY_ALLOWED_ORIGINS", "[]")
            .env("POST_RELAY_SENDER_ENABLED", "false")
            .env("POST_RELAY_INBOX_ENABLED", "false")
            .env("PROFILE_DELIVERY_POLL_INTERVAL_MS", "300")
            .env("JWKS_TIMEOUT_MS", "2000")
            .env("SERVER_SHUTDOWN_TIMEOUT_SECS", "3")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(output.try_clone().unwrap())
            .stderr(output)
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            base: format!("http://{address}"),
            log,
            _dir: dir,
        };
        let http = client();
        let started = Instant::now();
        loop {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "server exited early"
            );
            if http
                .get(format!("{}/healthz", server.base))
                .send()
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                return server;
            }
            assert!(
                started.elapsed() < Duration::from_secs(180),
                "server start bound exceeded"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        let mut request = client()
            .request(method, format!("{}{path}", self.base))
            .header("x-emumet-test-token", TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        assert!(
            response.status().is_success(),
            "{path}: {} {}",
            response.status(),
            self.logs()
        );
        response.json().await.unwrap()
    }

    async fn sign(&self, owner: &str) -> Value {
        self.call(
            reqwest::Method::POST,
            "/__test__/keys/sign",
            Some(json!({ "owner": owner })),
        )
        .await
    }

    /// preview then start with the digest, as a confirmation does.
    async fn rotate(&self, target: &str, mode: &str) -> i64 {
        let preview = self
            .call(
                reqwest::Method::POST,
                "/__test__/keys/preview",
                Some(json!({ "target": target, "mode": mode })),
            )
            .await;
        let started = self
            .call(
                reqwest::Method::POST,
                "/__test__/keys/start",
                Some(json!({
                    "target": target,
                    "mode": mode,
                    "planned_opaque": preview["planned_opaque"],
                    "expected_digest": preview["digest"],
                    "reason": "mp-1",
                })),
            )
            .await;
        assert_eq!(started["outcome"], "started", "{started}");
        started["operation_id"].as_i64().unwrap()
    }

    async fn result(&self, operation: i64) -> Value {
        self.call(
            reqwest::Method::GET,
            &format!("/__test__/keys/result/{operation}"),
            None,
        )
        .await
    }

    async fn wait_for<F: Fn(&Value) -> bool>(&self, operation: i64, what: &str, done: F) -> Value {
        let started = Instant::now();
        loop {
            let result = self.result(operation).await;
            if done(&result) {
                return result;
            }
            assert!(
                started.elapsed() < Duration::from_secs(90),
                "the operation did not reach `{what}`: {}",
                result["state"]
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

async fn seed_profile(db: &IsolatedDatabase, username: &str) -> i64 {
    kernel::ensure_generator_initialized();
    let mut conn = db.database.connection().await.unwrap();
    let account_id = AccountId::default();
    let account = AccountBuilder::new()
        .id(account_id.clone())
        .name(format!("mp1-{}", account_id.as_ref()))
        .build();
    db.database
        .account_read_model()
        .create(&mut conn, &account)
        .await
        .unwrap();
    let profile = ProfileBuilder::new().account_id(account_id).build();
    db.database
        .profile_read_model()
        .create_initial_personal_account_profile(&mut conn, &profile)
        .await
        .unwrap();
    let id = *profile.id().as_ref();
    sqlx::query("UPDATE profiles SET username = $2 WHERE id = $1")
        .bind(id)
        .bind(username)
        .execute(&db.pool)
        .await
        .unwrap();
    id
}

async fn active_key_uri(db: &IsolatedDatabase, profile: i64) -> String {
    sqlx::query_scalar(
        "SELECT key_id_uri FROM profile_signing_keys WHERE profile_id = $1 \
         AND activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
    )
    .bind(profile)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn add_job(db: &IsolatedDatabase, profile: i64, tag: &str) -> i64 {
    let id = kernel::generate_id();
    sqlx::query(
        "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, \
           target_inbox, payload, state, attempt_count, next_attempt_at, created_at, updated_at) \
         VALUES ($1, $2, 'Follow', $3, 'https://127.0.0.1:9/inbox', '{}', 'pending', 0, \
                 emumet_key_clock(), emumet_key_clock(), emumet_key_clock())",
    )
    .bind(id)
    .bind(profile)
    .bind(format!("{PUBLIC}/mp1/{tag}/{id}"))
    .execute(&db.pool)
    .await
    .unwrap();
    id
}

async fn job_state(db: &IsolatedDatabase, id: i64) -> (String, i32) {
    sqlx::query_as("SELECT state, attempt_count FROM profile_delivery_jobs WHERE id = $1")
        .bind(id)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn shift_clock(db: &IsolatedDatabase, seconds: i64) {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION emumet_key_clock() RETURNS TIMESTAMPTZ LANGUAGE sql VOLATILE \
         AS $$ SELECT clock_timestamp() + interval '{seconds} seconds' $$"
    ))
    .execute(&db.pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn mp1_a_warm_process_follows_another_process_rotation_lock_and_mark() {
    let db = IsolatedDatabase::create().await;
    let locked = seed_profile(&db, "mp1_locked").await;
    let other = seed_profile(&db, "mp1_other").await;
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ory = format!("http://{}", refused.local_addr().unwrap());
    drop(refused);

    let p = Process::start(&db, 21, &ory).await;
    let q = Process::start(&db, 22, &ory).await;
    let owner = format!("profile:{locked}");

    // P's cache is warm with the first key.
    let first = p.sign(&owner).await;
    assert_eq!(first["result"], "signed", "{first}");
    let k0 = first["key_id"].as_str().unwrap().to_string();
    assert_eq!(k0, active_key_uri(&db, locked).await);

    // (a) an immediate rotation by Q: P signs with the new key only, from its next request on.
    let operation = q.rotate(&owner, "immediate").await;
    q.wait_for(operation, "completed", |r| r["state"] == "completed")
        .await;
    let after = p.sign(&owner).await;
    assert_eq!(after["result"], "signed", "{after}");
    let k1 = after["key_id"].as_str().unwrap().to_string();
    assert_ne!(k1, k0);
    assert_eq!(k1, active_key_uri(&db, locked).await);

    // (b) a normal rotation by Q locks the owner: P refuses to sign and its delivery does not claim
    // the owner's job. A job of another owner is claimed and sent in the meantime.
    let operation = q.rotate(&owner, "normal").await;
    q.wait_for(operation, "locked", |r| !r["locked_at"].is_null())
        .await;
    let locked_job = add_job(&db, locked, "locked").await;
    let other_job = add_job(&db, other, "other").await;
    let while_locked = p.sign(&owner).await;
    assert_eq!(while_locked["result"], "locked", "{while_locked}");
    let started = Instant::now();
    loop {
        let (state, attempts) = job_state(&db, other_job).await;
        if state != "pending" || attempts > 0 {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the job of the other owner was never claimed"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        job_state(&db, locked_job).await,
        ("pending".to_string(), 0),
        "no worker may claim a job of the locked owner"
    );
    // Gone before the unlock: a delivery worker that signed with the new key would warm Q's cache,
    // and (c) needs Q cold for it.
    sqlx::query("DELETE FROM profile_delivery_jobs WHERE id = $1")
        .bind(locked_job)
        .execute(&db.pool)
        .await
        .unwrap();
    // The wait before the switch is moved past in the database clock.
    shift_clock(&db, 3 * 60).await;
    q.wait_for(operation, "completed", |r| r["state"] == "completed")
        .await;
    let switched = p.sign(&owner).await;
    assert_eq!(switched["result"], "signed", "{switched}");
    let k2 = switched["key_id"].as_str().unwrap().to_string();
    assert_ne!(k2, k1);
    assert_eq!(k2, active_key_uri(&db, locked).await);

    // (c) the ciphertext of the active key is corrupted. Q (cold for this key) finds that it does
    // not authenticate and marks it; P (warm) is refused at once, whatever its cache holds.
    let mut connection = db.pool.acquire().await.unwrap();
    sqlx::query("ALTER TABLE profile_signing_keys DISABLE TRIGGER USER")
        .execute(&mut *connection)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE profile_signing_keys SET encrypted_private_key = \
           jsonb_set(encrypted_private_key, '{ciphertext}', '\"AAAA\"') \
         WHERE profile_id = $1 AND activated_at IS NOT NULL AND retired_at IS NULL \
           AND revoked_at IS NULL",
    )
    .bind(locked)
    .execute(&mut *connection)
    .await
    .unwrap();
    sqlx::query("ALTER TABLE profile_signing_keys ENABLE TRIGGER USER")
        .execute(&mut *connection)
        .await
        .unwrap();
    drop(connection);
    let cold = q.sign(&owner).await;
    assert_eq!(cold["result"], "undecryptable", "{cold}");
    let warm = p.sign(&owner).await;
    assert_eq!(warm["result"], "undecryptable", "{warm}");
    let reason: Option<String> = sqlx::query_scalar(
        "SELECT undecryptable_reason FROM profile_signing_keys WHERE profile_id = $1 \
         AND activated_at IS NOT NULL AND retired_at IS NULL AND revoked_at IS NULL",
    )
    .bind(locked)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(reason.as_deref(), Some("aead"));
    // The other owner is unaffected in both processes.
    let unaffected = p.sign(&format!("profile:{other}")).await;
    assert_eq!(unaffected["result"], "signed", "{unaffected}");
}
