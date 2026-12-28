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

fn write_secret(path: &std::path::Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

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
    _dir: tempfile::TempDir,
}

impl Process {
    async fn start(db: &IsolatedDatabase, worker_id: u32, ory: &str) -> Self {
        Self::start_with(db, worker_id, ory, None).await
    }

    /// A process whose `master-key-password.next` already holds `next` (when given).
    async fn start_with(
        db: &IsolatedDatabase,
        worker_id: u32,
        ory: &str,
        next: Option<&[u8]>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        write_secret(&dir.path().join("master-key-password"), PASSWORD);
        if let Some(next) = next {
            write_secret(&dir.path().join("master-key-password.next"), next);
        }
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

    /// Puts the next password in this process's slot (it is noticed by the next observation).
    fn place_next(&self, next: &[u8]) {
        write_secret(&self._dir.path().join("master-key-password.next"), next);
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        self.call_with_timeout(method, path, body, Duration::from_secs(20))
            .await
    }

    async fn call_with_timeout(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Value {
        let mut request = client()
            .request(method, format!("{}{path}", self.base))
            .timeout(timeout)
            .header("x-emumet-test-token", TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        assert!(
            response.status().is_success(),
            "HTTP request failed with status {}",
            response.status()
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

const NEXT_PASSWORD: &[u8] = b"mp2-process-test-only-next-password";

impl Process {
    /// I-5: preview, then start with the digest, as the confirmation of C-21 does.
    async fn reencrypt(&self, password: &[u8]) -> Value {
        let password = String::from_utf8(password.to_vec()).unwrap();
        let preview = self
            .call_with_timeout(
                reqwest::Method::POST,
                "/__test__/keys/reencrypt/preview",
                Some(json!({ "password": password })),
                Duration::from_secs(60),
            )
            .await;
        assert_eq!(preview["outcome"], "preview", "{preview}");
        assert!(
            !preview.to_string().contains(&password),
            "the password must not come back"
        );
        self.call_with_timeout(
            reqwest::Method::POST,
            "/__test__/keys/reencrypt/start",
            Some(json!({
                "password": password,
                "expected_digest": preview["digest"],
                "reason": "mp-2",
            })),
            Duration::from_secs(60),
        )
        .await
    }
}

async fn rows_under(db: &IsolatedDatabase, version: i64) -> i64 {
    sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM profile_signing_keys WHERE pw_version = $1 \
                  AND encrypted_private_key IS NOT NULL) \
              + (SELECT count(*) FROM instance_signing_keys WHERE pw_version = $1 \
                  AND encrypted_private_key IS NOT NULL)",
    )
    .bind(version)
    .fetch_one(&db.pool)
    .await
    .unwrap()
}

async fn operation_row(db: &IsolatedDatabase, operation: i64) -> (String, Option<String>, i64) {
    sqlx::query_as("SELECT state, interrupt_reason, lease_epoch FROM key_operations WHERE id = $1")
        .bind(operation)
        .fetch_one(&db.pool)
        .await
        .unwrap()
}

async fn wait_operation<F: Fn(&(String, Option<String>, i64)) -> bool>(
    db: &IsolatedDatabase,
    operation: i64,
    what: &str,
    bound: Duration,
    done: F,
) -> (String, Option<String>, i64) {
    let started = Instant::now();
    loop {
        let row = operation_row(db, operation).await;
        if done(&row) {
            return row;
        }
        assert!(
            started.elapsed() < bound,
            "the operation did not reach `{what}`: {row:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test]
async fn mp2_the_re_encryption_is_not_done_while_a_live_process_cannot_see_the_new_password() {
    let db = IsolatedDatabase::create().await;
    let profiles = [
        seed_profile(&db, "mp2_a").await,
        seed_profile(&db, "mp2_b").await,
    ];
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ory = format!("http://{}", refused.local_addr().unwrap());
    drop(refused);

    // P reads the current password and the next one, Q only the current one.
    let p = Process::start_with(&db, 31, &ory, Some(NEXT_PASSWORD)).await;
    let q = Process::start(&db, 32, &ory).await;
    let total = rows_under(&db, 1).await;
    assert_eq!(
        total,
        profiles.len() as i64 + 1,
        "two Profile keys and the instance key"
    );

    let started = p.reencrypt(NEXT_PASSWORD).await;
    assert_eq!(started["outcome"], "started", "{started}");
    let operation = started["operation_id"].as_i64().unwrap();
    // The conversion needs only P. The operation then stays open, because Q is alive and cannot
    // see the new version.
    // (It is interrupted for an instant before P has observed the new version, with no process as
    // the cause; the state to wait for is the one where every row is converted and Q is the cause.)
    let waited = Instant::now();
    loop {
        let row = operation_row(&db, operation).await;
        let causes: Value =
            sqlx::query_scalar("SELECT interrupt_causes FROM key_operations WHERE id = $1")
                .bind(operation)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        if rows_under(&db, 1).await == 0
            && row.0 == "interrupted"
            && row.1.as_deref() == Some("next_missing")
            && causes.as_array().is_some_and(|causes| causes.len() == 1)
        {
            break;
        }
        assert!(
            waited.elapsed() < Duration::from_secs(90),
            "never waiting for Q with every row converted: {row:?} {causes}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(rows_under(&db, 2).await, total);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_ne!(
        operation_row(&db, operation).await.0,
        "completed",
        "Q is alive and cannot see the new version"
    );

    // Q is given the next password: it notices the file at its next observation and the
    // operation completes by itself.
    q.place_next(NEXT_PASSWORD);
    wait_operation(
        &db,
        operation,
        "completed",
        Duration::from_secs(120),
        |row| row.0 == "completed",
    )
    .await;
    // Both processes sign with every key under the new version.
    for process in [&p, &q] {
        for profile in profiles {
            let signed = process.sign(&format!("profile:{profile}")).await;
            assert_eq!(signed["result"], "signed", "{signed}");
        }
        assert_eq!(process.sign("instance").await["result"], "signed");
    }
}

#[tokio::test]
async fn mp2_a_runner_that_was_killed_is_replaced_and_the_restarted_process_does_not_write() {
    let db = IsolatedDatabase::create().await;
    let mut profiles = Vec::new();
    for index in 0..8 {
        profiles.push(seed_profile(&db, &format!("mp2_k{index}")).await);
    }
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ory = format!("http://{}", refused.local_addr().unwrap());
    drop(refused);

    let mut p = Process::start_with(&db, 41, &ory, Some(NEXT_PASSWORD)).await;
    let q = Process::start_with(&db, 42, &ory, Some(NEXT_PASSWORD)).await;
    let total = rows_under(&db, 1).await;
    let started = p.reencrypt(NEXT_PASSWORD).await;
    assert_eq!(started["outcome"], "started", "{started}");
    let operation = started["operation_id"].as_i64().unwrap();
    // As soon as the first row has been converted the runner is killed (SIGKILL: no lease is given
    // back). Which process runs the operation is decided by the lease, so the one that happens to
    // hold it may be Q; the other process then carries the operation to its end all the same.
    let killed = Instant::now();
    loop {
        if rows_under(&db, 2).await > 0 || operation_row(&db, operation).await.0 == "completed" {
            break;
        }
        assert!(
            killed.elapsed() < Duration::from_secs(60),
            "no row converted"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    p.child.kill().await.unwrap();
    let converted_at_kill = rows_under(&db, 2).await;
    let finished = wait_operation(
        &db,
        operation,
        "completed",
        Duration::from_secs(300),
        |row| row.0 == "completed",
    )
    .await;
    assert_eq!(rows_under(&db, 1).await, 0);
    assert_eq!(rows_under(&db, 2).await, total);
    assert!(converted_at_kill <= total);

    // The restarted process starts with a new start id: it can sign with every key, and it takes
    // nothing of the finished operation (its lease epoch does not move).
    let restarted = Process::start_with(&db, 41, &ory, Some(NEXT_PASSWORD)).await;
    for profile in profiles {
        let signed = restarted.sign(&format!("profile:{profile}")).await;
        assert_eq!(signed["result"], "signed", "{signed}");
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(operation_row(&db, operation).await, finished);
    assert_eq!(rows_under(&db, 2).await, total);
    drop(q);
}

impl Process {
    async fn bulk_preview(&self, mode: &str) -> Value {
        self.call(
            reqwest::Method::POST,
            "/__test__/keys/bulk/preview",
            Some(json!({ "mode": mode })),
        )
        .await
    }

    async fn bulk_start(&self, mode: &str, digest: &Value) -> Value {
        self.call(
            reqwest::Method::POST,
            "/__test__/keys/bulk/start",
            Some(json!({ "mode": mode, "expected_digest": digest, "reason": "i-6" })),
        )
        .await
    }
}

/// I-6 (E1-V 3): the entrance of the bulk rotation is closed without the token, shows the
/// confirmation of every Profile key and the instance key, refuses a stale digest and runs the
/// rotation that the digest described. Progress and the result are the entrances of I-3.
#[tokio::test]
async fn i6_the_bulk_entrance_needs_the_token_and_runs_the_previewed_rotation() {
    let db = IsolatedDatabase::create().await;
    let profiles = [
        seed_profile(&db, "i6_first").await,
        seed_profile(&db, "i6_second").await,
        seed_profile(&db, "i6_third").await,
    ];
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ory = format!("http://{}", refused.local_addr().unwrap());
    drop(refused);
    let process = Process::start(&db, 31, &ory).await;

    for path in ["/__test__/keys/bulk/preview", "/__test__/keys/bulk/start"] {
        let without = client()
            .post(format!("{}{path}", process.base))
            .json(&json!({ "mode": "immediate" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            without.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "{path}"
        );
        let wrong = client()
            .post(format!("{}{path}", process.base))
            .header("x-emumet-test-token", "not-the-token")
            .json(&json!({ "mode": "immediate" }))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED, "{path}");
    }
    let bad_mode = client()
        .post(format!("{}/__test__/keys/bulk/preview", process.base))
        .header("x-emumet-test-token", TOKEN)
        .json(&json!({ "mode": "sometime" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_mode.status(), reqwest::StatusCode::BAD_REQUEST);

    let mut before = Vec::new();
    for profile in profiles {
        before.push(active_key_uri(&db, profile).await);
    }
    let preview = process.bulk_preview("immediate").await;
    assert_eq!(preview["profiles"], 3, "{preview}");
    assert_eq!(preview["instance"], 1, "{preview}");
    assert_eq!(preview["skipped_marked"], 0, "{preview}");
    assert_eq!(preview["batches"], 1, "{preview}");
    assert_eq!(preview["mode"], "immediate", "{preview}");
    assert_eq!(preview["max_wait_minutes"], 0, "{preview}");

    let stale = process
        .bulk_start("immediate", &json!("0".repeat(64)))
        .await;
    assert_eq!(stale["outcome"], "state_changed", "{stale}");
    let wrong_mode = process.bulk_start("normal", &preview["digest"]).await;
    assert_eq!(wrong_mode["outcome"], "state_changed", "{wrong_mode}");

    let started = process.bulk_start("immediate", &preview["digest"]).await;
    assert_eq!(started["outcome"], "started", "{started}");
    let operation = started["operation_id"].as_i64().unwrap();
    process
        .wait_for(operation, "completed", |r| r["state"] == "completed")
        .await;
    for (profile, old) in profiles.iter().zip(&before) {
        let now = active_key_uri(&db, *profile).await;
        assert_ne!(&now, old, "the key of profile {profile} was not rotated");
        let signed = process.sign(&format!("profile:{profile}")).await;
        assert_eq!(signed["result"], "signed", "{signed}");
        assert_eq!(signed["key_id"], json!(now));
    }
    let used = process.bulk_start("immediate", &preview["digest"]).await;
    assert_eq!(
        used["outcome"], "state_changed",
        "a digest is used up by the rotation it described: {used}"
    );
}
