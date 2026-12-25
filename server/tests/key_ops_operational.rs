//! M-b (E1-V 5): the operational measurement of a bulk rotation. It is run and recorded; its numbers
//! never change E, U, the default or any decided value (D148), and the test fails only when the
//! measurement could not be carried out (a fixture or product error), never for a slow number.
//!
//! One test-mode server process (the release build, so the numbers mean something) runs on an isolated
//! database with 120 Profiles (batches of 50, 50 and 20). Each Profile has four followers R1 to R4 (a
//! delivered Follow job and an accepted follow, so that its Update goes to four inboxes), served by one
//! mock inside this test. A steady load of `Accept` jobs (always to R0, always answered 202) is inserted
//! at r = 0.25 x J (J = 5.0 jobs/s measured by P-3, floored to 0.1/s, at most 2/s) and sent by the product's
//! delivery worker with its default timing. First the load alone runs (the control), then the bulk rotation
//! runs under the same load, then the load runs on until every Profile has a delivery after its switch.
//!
//! The mock answers by set: R4 refuses (503) the Profiles of batch 2, R3 answers the Updates of the
//! Profiles of batch 3 with 401 twice per activity id and then 202, R2 does not answer in time for 5
//! Profiles of batch 1, every other answer is 202. The sets are taken from the operation's own records
//! right after the start, never assumed.
//!
//! What is written (typed values only: numbers, the enumerated names below and `{actor}#key-{opaque}` ids
//! are never printed; no secret exists in it) is `$M_B_OUT/m-b.json`. Run alone:
//! `M_B_OUT=<dir> cargo test --release -p server --features test-mode --test key_ops_operational -- --ignored --exact m_b_a_bulk_rotation_under_a_steady_delivery_load --nocapture`
//! Parameters (for a short trial; the measurement uses the defaults): `M_B_PROFILES` (120),
//! `M_B_MODE` (`normal`), `M_B_CONTROL_SECS` (600), `M_B_POST_SECS` (600), `M_B_BULK_MAX_SECS` (10800),
//! `M_B_TIMEOUT_REPLY_SECS` (40: longer than the 30 s send timeout of the product).
#![cfg(all(unix, feature = "test-mode"))]

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::Router;
use driver::database::isolated_db::IsolatedDatabase;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::read_model::{
    AccountReadModel, DependOnAccountReadModel, DependOnProfileReadModel, ProfileReadModel,
};
use kernel::prelude::entity::AccountId;
use kernel::test_utils::{AccountBuilder, ProfileBuilder};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::{Child, Command};

const TOKEN: &str = "m-b-process-test-token";
const PASSWORD: &[u8] = b"m-b-process-test-only-password";
const PUBLIC: &str = "https://emumet.example";
/// J of P-3: jobs per second of the product's default delivery (S1 measurement, 200 jobs in 39.955 s).
const J_PER_SECOND: f64 = 5.006;

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

fn env_number<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn write_secret(path: &std::path::Path, content: &[u8]) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn database_url(db: &IsolatedDatabase) -> String {
    let mut url =
        url::Url::parse(&std::env::var("DATABASE_URL").expect("M-b needs DATABASE_URL")).unwrap();
    url.set_path(db.pool.connect_options().get_database().unwrap());
    url.to_string()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap()
}

// ----- the mock of the recipients ---------------------------------------------------------------

#[derive(Clone, Debug)]
struct Received {
    at: f64,
    recipient: u8,
    sender: Option<i64>,
    kind: String,
    id: String,
    status: u16,
}

#[derive(Default)]
struct Classes {
    s503: Vec<i64>,
    s401: Vec<i64>,
    s_timeout: Vec<i64>,
}

struct Mock {
    received: Mutex<Vec<Received>>,
    attempts: Mutex<HashMap<String, u32>>,
    classes: Mutex<Option<Classes>>,
    senders: HashMap<String, i64>,
    unresolved: Mutex<u64>,
    reply_after: Duration,
}

impl Mock {
    fn sender_of(&self, actor: &str) -> Option<i64> {
        let last = actor.trim_end_matches('/').rsplit('/').next()?;
        self.senders
            .get(last)
            .copied()
            .or_else(|| last.parse().ok())
    }
}

async fn inbox(
    State(mock): State<Arc<Mock>>,
    Path(recipient): Path<String>,
    _headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let at = now();
    let recipient_index: u8 = recipient.trim_start_matches('r').parse().unwrap_or(9);
    let document: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let kind = document["type"].as_str().unwrap_or("").to_string();
    let id = document["id"].as_str().unwrap_or("").to_string();
    let sender = document["actor"].as_str().and_then(|a| mock.sender_of(a));
    if sender.is_none() {
        *mock.unresolved.lock().unwrap() += 1;
    }
    let mut status = StatusCode::ACCEPTED;
    if recipient_index != 0 {
        // The sets are known a moment after the start; a delivery of the rotation cannot be earlier
        // than its own records, so wait for them (up to 2 minutes) instead of guessing.
        for _ in 0..1200 {
            if mock.classes.lock().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let verdict = {
            let guard = mock.classes.lock().unwrap();
            guard.as_ref().and_then(|classes| {
                sender.map(|s| {
                    (
                        classes.s503.contains(&s),
                        classes.s401.contains(&s),
                        classes.s_timeout.contains(&s),
                    )
                })
            })
        };
        let (s503, s401, s_timeout) = verdict.unwrap_or((false, false, false));
        match recipient_index {
            4 if s503 => status = StatusCode::SERVICE_UNAVAILABLE,
            3 if s401 && kind == "Update" => {
                let mut attempts = mock.attempts.lock().unwrap();
                let seen = attempts.entry(id.clone()).or_insert(0);
                *seen += 1;
                if *seen <= 2 {
                    status = StatusCode::UNAUTHORIZED;
                }
            }
            2 if s_timeout => tokio::time::sleep(mock.reply_after).await,
            _ => {}
        }
    }
    mock.received.lock().unwrap().push(Received {
        at,
        recipient: recipient_index,
        sender,
        kind,
        id,
        status: status.as_u16(),
    });
    status
}

// ----- the server process -----------------------------------------------------------------------

struct Process {
    child: Child,
    base: String,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Process {
    async fn start(db: &IsolatedDatabase, ory: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        write_secret(&dir.path().join("master-key-password"), PASSWORD);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let address = format!("127.0.0.1:{port}");
        let log = dir.path().join(format!("server-{port}.log"));
        let output = std::fs::File::create(&log).unwrap();
        // The delivery worker runs with the product's defaults (no PROFILE_DELIVERY_POLL_INTERVAL_MS).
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
            .env("WORKER_ID", "61")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("EMUMET_FILE_LOG_ENABLED", "false")
            .env("EMUMET_TEST_MODE_TOKEN", TOKEN)
            .env("AP_TEST_ALLOWED_FETCH_HOSTS", "127.0.0.1")
            .env("POST_RELAY_ALLOWED_ORIGINS", "[]")
            .env("POST_RELAY_SENDER_ENABLED", "false")
            .env("POST_RELAY_INBOX_ENABLED", "false")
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
                started.elapsed() < Duration::from_secs(300),
                "server start bound exceeded"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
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
            "{path}: {}",
            response.status()
        );
        response.json().await.unwrap()
    }

    /// VmHWM and VmRSS of the server process, in kB.
    fn memory(&self) -> Option<(u64, u64)> {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.child.id()?)).ok()?;
        let read = |name: &str| {
            status
                .lines()
                .find(|line| line.starts_with(name))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u64>().ok())
        };
        Some((read("VmHWM:")?, read("VmRSS:")?))
    }

    /// The capacity decision of the start-up log (numbers and enumerated names only).
    fn capacity_lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .filter(|line| {
                line.contains("key operation capacity decided")
                    || line.contains("resource_shortage")
            })
            .map(|line| {
                let mut plain = String::new();
                let mut chars = line.chars();
                while let Some(c) = chars.next() {
                    if c == '\u{1b}' {
                        // The colour sequence of the log: ESC [ ... a letter.
                        for next in chars.by_ref() {
                            if next.is_ascii_alphabetic() {
                                break;
                            }
                        }
                    } else if !c.is_control() {
                        plain.push(c);
                    }
                }
                plain.chars().take(400).collect()
            })
            .collect()
    }
}

// ----- the database ------------------------------------------------------------------------------

async fn seed_profile(db: &IsolatedDatabase, username: &str) -> i64 {
    kernel::ensure_generator_initialized();
    let mut conn = db.database.connection().await.unwrap();
    let account_id = AccountId::default();
    let account = AccountBuilder::new()
        .id(account_id.clone())
        .name(format!("mb-{}", account_id.as_ref()))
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

/// An accepted follow of a remote actor of this Profile, with the inbox of its delivered Follow job
/// (the destination of the Update of a rotation).
async fn follow_remote(db: &IsolatedDatabase, profile: i64, recipient: u8, port: u16) {
    let follow_id = kernel::generate_id();
    sqlx::query(
        "INSERT INTO profile_follows (id, nanoid, follower_profile_id, followee_actor_url, \
           activity_id, state, accepted_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'accepted', now(), now(), now())",
    )
    .bind(follow_id)
    .bind(format!("f{follow_id}"))
    .bind(profile)
    .bind(format!(
        "http://127.0.0.1:{port}/r{recipient}/actor/{profile}"
    ))
    .bind(format!("{PUBLIC}/follow/{follow_id}"))
    .execute(&db.pool)
    .await
    .unwrap();
    let job_id = kernel::generate_id();
    sqlx::query(
        "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, \
           target_inbox, payload, follow_id, state, attempt_count, next_attempt_at, created_at, \
           updated_at, delivered_at) \
         VALUES ($1, $2, 'Follow', $3, $4, '{}', $5, 'delivered', 1, now(), now(), now(), now())",
    )
    .bind(job_id)
    .bind(profile)
    .bind(format!("{PUBLIC}/a/{job_id}"))
    .bind(format!("http://127.0.0.1:{port}/r{recipient}/inbox"))
    .bind(follow_id)
    .execute(&db.pool)
    .await
    .unwrap();
}

// ----- the statistics ----------------------------------------------------------------------------

fn percentile(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((sorted.len() as f64) * p).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

fn summary(mut values: Vec<f64>) -> Value {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    json!({
        "count": values.len(),
        "p50": percentile(&values, 0.5),
        "p95": percentile(&values, 0.95),
        "max": values.last().copied(),
    })
}

#[derive(Clone, Debug)]
struct BatchRow {
    seq: i32,
    locked_at: Option<f64>,
    switched_at: Option<f64>,
}

async fn batch_rows(db: &IsolatedDatabase, operation: i64) -> Vec<BatchRow> {
    let rows: Vec<(i32, Option<f64>, Option<f64>)> = sqlx::query_as(
        "SELECT seq, extract(epoch FROM locked_at)::float8, extract(epoch FROM switched_at)::float8 \
         FROM key_rotation_batches WHERE operation_id = $1 ORDER BY seq",
    )
    .bind(operation)
    .fetch_all(&db.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(seq, locked_at, switched_at)| BatchRow {
            seq,
            locked_at,
            switched_at,
        })
        .collect()
}

/// (profile id, batch seq) of every Profile unit of the operation, from its own records.
async fn unit_batches(db: &IsolatedDatabase, operation: i64) -> Vec<(i64, i32)> {
    sqlx::query_as(
        "SELECT u.owner_id, b.seq FROM key_rotation_units u \
         JOIN key_rotation_batches b ON b.id = u.batch_id \
         WHERE u.operation_id = $1 AND u.owner_kind = 'profile' ORDER BY u.owner_id",
    )
    .bind(operation)
    .fetch_all(&db.pool)
    .await
    .unwrap()
}

// ----- the measurement ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "M-b: an operational measurement of about 90 minutes; run alone, see the header"]
async fn m_b_a_bulk_rotation_under_a_steady_delivery_load() {
    let out_dir = std::env::var("M_B_OUT").expect("M_B_OUT names the directory of m-b.json");
    let profile_count: usize = env_number("M_B_PROFILES", 120);
    let mode = std::env::var("M_B_MODE").unwrap_or_else(|_| "normal".to_string());
    assert!(mode == "normal" || mode == "immediate", "M_B_MODE");
    let control_secs: u64 = env_number("M_B_CONTROL_SECS", 600);
    let post_secs: u64 = env_number("M_B_POST_SECS", 600);
    let bulk_max_secs: u64 = env_number("M_B_BULK_MAX_SECS", 10_800);
    let reply_after = Duration::from_secs(env_number("M_B_TIMEOUT_REPLY_SECS", 40));
    // r = 0.25 x J, floored to 0.1 jobs/s, at most 2 jobs/s.
    let rate = ((0.25 * J_PER_SECOND * 10.0).floor() / 10.0).min(2.0);

    let db = IsolatedDatabase::create().await;
    let mut profiles = Vec::new();
    let mut senders = HashMap::new();
    for index in 0..profile_count {
        let username = format!("mb{index:03}");
        let id = seed_profile(&db, &username).await;
        senders.insert(username, id);
        senders.insert(id.to_string(), id);
        let nanoid: String = sqlx::query_scalar("SELECT nanoid FROM profiles WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        senders.insert(nanoid, id);
        profiles.push(id);
    }
    let mock = Arc::new(Mock {
        received: Mutex::new(Vec::new()),
        attempts: Mutex::new(HashMap::new()),
        classes: Mutex::new(None),
        senders,
        unresolved: Mutex::new(0),
        reply_after,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/{recipient}/inbox", post(inbox))
        .with_state(mock.clone());
    let mock_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    for profile in &profiles {
        for recipient in 1..=4u8 {
            follow_remote(&db, *profile, recipient, port).await;
        }
    }
    let refused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ory = format!("http://{}", refused.local_addr().unwrap());
    drop(refused);
    let server = Process::start(&db, &ory).await;

    // Every Profile signs once, so that its key is warm in the cache before the control starts.
    for profile in &profiles {
        let signed = server
            .call(
                reqwest::Method::POST,
                "/__test__/keys/sign",
                Some(json!({ "owner": format!("profile:{profile}") })),
            )
            .await;
        assert_eq!(signed["result"], "signed", "{signed}");
    }

    // The steady load: the k-th job belongs to Profile (k mod n), one activity id each.
    let stop = Arc::new(AtomicBool::new(false));
    let inserted: Arc<Mutex<HashMap<String, (f64, i64)>>> = Arc::new(Mutex::new(HashMap::new()));
    let load_db = db.pool.clone();
    let load = {
        let stop = stop.clone();
        let inserted = inserted.clone();
        let profiles = profiles.clone();
        let db = IsolatedHandle { pool: load_db };
        tokio::spawn(async move {
            let started = Instant::now();
            let mut k: u64 = 0;
            while !stop.load(Ordering::Relaxed) {
                let due = started + Duration::from_secs_f64(k as f64 / rate);
                tokio::time::sleep_until(tokio::time::Instant::from_std(due)).await;
                let profile = profiles[(k as usize) % profiles.len()];
                let activity = format!("{PUBLIC}/mb/accept/{k}/{profile}");
                inserted
                    .lock()
                    .unwrap()
                    .insert(activity.clone(), (now(), profile));
                db.insert_accept(profile, &activity, port).await;
                k += 1;
            }
        })
    };

    let mut rss_max_kb = 0u64;
    let mut sample = |server: &Process| {
        if let Some((_, rss)) = server.memory() {
            rss_max_kb = rss_max_kb.max(rss);
        }
    };

    // The control: the same load alone.
    let control_from = now();
    let until = Instant::now() + Duration::from_secs(control_secs);
    while Instant::now() < until {
        tokio::time::sleep(Duration::from_secs(5)).await;
        sample(&server);
    }
    let control_to = now();

    // The bulk rotation, started as a confirmation does (preview, then start with its digest).
    let preview = server
        .call(
            reqwest::Method::POST,
            "/__test__/keys/bulk/preview",
            Some(json!({ "mode": mode })),
        )
        .await;
    let started = server
        .call(
            reqwest::Method::POST,
            "/__test__/keys/bulk/start",
            Some(json!({
                "mode": mode,
                "expected_digest": preview["digest"],
                "reason": "m-b",
            })),
        )
        .await;
    assert_eq!(started["outcome"], "started", "{started}");
    let operation = started["operation_id"].as_i64().unwrap();
    let bulk_from = now();

    // The sets of the mock, from the operation's own records.
    let assigned = {
        let begun = Instant::now();
        loop {
            let rows = unit_batches(&db, operation).await;
            if rows.len() >= profile_count || begun.elapsed() > Duration::from_secs(120) {
                break rows;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    assert!(
        !assigned.is_empty(),
        "the operation recorded no unit: the measurement is invalid"
    );
    let members = |seq: i32| -> Vec<i64> {
        assigned
            .iter()
            .filter(|(_, s)| *s == seq)
            .map(|(p, _)| *p)
            .collect()
    };
    let classes = Classes {
        s503: members(2),
        s401: members(3),
        s_timeout: members(1).into_iter().take(5).collect(),
    };
    let class_sizes = (
        classes.s503.len(),
        classes.s401.len(),
        classes.s_timeout.len(),
    );
    *mock.classes.lock().unwrap() = Some(classes);

    // The bulk rotation until it completes (the load keeps running).
    let finished = Instant::now();
    let result = loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        sample(&server);
        let result = server
            .call(
                reqwest::Method::GET,
                &format!("/__test__/keys/result/{operation}"),
                None,
            )
            .await;
        if result["state"] == "completed" {
            break result;
        }
        assert!(
            finished.elapsed() < Duration::from_secs(bulk_max_secs),
            "the bulk rotation did not complete within the bound: {}",
            result["state"]
        );
    };
    let bulk_to = now();

    // After it: the load runs on until every Profile has a delivery after its switch (at most post_secs).
    let batches = batch_rows(&db, operation).await;
    let batch_of: HashMap<i64, i32> = assigned.iter().copied().collect();
    let switched_of = |profile: i64| -> Option<f64> {
        let seq = batch_of.get(&profile)?;
        batches.iter().find(|b| b.seq == *seq)?.switched_at
    };
    let waited = Instant::now();
    loop {
        sample(&server);
        let missing = profiles
            .iter()
            .filter(|profile| {
                let Some(switched) = switched_of(**profile) else {
                    return false;
                };
                !mock.received.lock().unwrap().iter().any(|r| {
                    r.recipient == 0
                        && r.sender == Some(**profile)
                        && r.status == 202
                        && inserted
                            .lock()
                            .unwrap()
                            .get(&r.id)
                            .is_some_and(|(at, _)| *at >= switched)
                })
            })
            .count();
        if missing == 0 || waited.elapsed() > Duration::from_secs(post_secs) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    let post_to = now();
    stop.store(true, Ordering::Relaxed);
    load.await.unwrap();
    // A moment for what was already sent.
    tokio::time::sleep(Duration::from_secs(10)).await;
    sample(&server);

    // ----- the report ----------------------------------------------------------------------------
    let received = mock.received.lock().unwrap().clone();
    let inserted = inserted.lock().unwrap().clone();
    let locked_interval = |profile: i64| -> Option<(f64, f64)> {
        let seq = batch_of.get(&profile)?;
        let row = batches.iter().find(|b| b.seq == *seq)?;
        Some((row.locked_at?, row.switched_at?))
    };
    // Ordinary deliveries (Accept to R0): delay from insertion to receipt, by the period of insertion.
    let mut control = Vec::new();
    let mut bulk_unlocked = Vec::new();
    let mut bulk_locked = Vec::new();
    let mut after = Vec::new();
    for r in received
        .iter()
        .filter(|r| r.recipient == 0 && r.kind == "Accept")
    {
        let Some((at, profile)) = inserted.get(&r.id) else {
            continue;
        };
        let delay = r.at - at;
        if *at < control_from {
            continue;
        } else if *at < control_to {
            control.push(delay);
        } else if *at < bulk_to {
            match locked_interval(*profile) {
                Some((from, to)) if *at >= from && *at < to => bulk_locked.push(delay),
                _ => bulk_unlocked.push(delay),
            }
        } else if *at < post_to {
            after.push(delay);
        }
    }
    // The stop of the delivery of each Profile: its last receipt before the lock and its first one
    // after the switch (receipts at R0; a Profile without one is counted, never read as 0 seconds).
    let mut stops = Vec::new();
    let (mut without_before, mut without_after) = (0u32, 0u32);
    for profile in &profiles {
        let Some((from, to)) = locked_interval(*profile) else {
            continue;
        };
        let mine = |r: &&Received| {
            r.recipient == 0 && r.sender == Some(*profile) && r.status == 202 && r.kind == "Accept"
        };
        let before = received
            .iter()
            .filter(mine)
            .filter(|r| r.at < from)
            .map(|r| r.at)
            .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))));
        let first_after = received
            .iter()
            .filter(mine)
            .filter(|r| r.at >= to)
            .map(|r| r.at)
            .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.min(v))));
        match (before, first_after) {
            (Some(b), Some(a)) => stops.push(a - b),
            (None, _) => without_before += 1,
            (_, None) => without_after += 1,
        }
    }
    let mut by_recipient: BTreeMap<String, u64> = BTreeMap::new();
    for r in &received {
        *by_recipient
            .entry(format!("r{}:{}", r.recipient, r.status))
            .or_default() += 1;
    }
    let (hwm_kb, rss_kb) = server.memory().unwrap_or((0, 0));
    let instance_switched: Option<f64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM switched_at)::float8 FROM key_rotation_units \
         WHERE operation_id = $1 AND owner_kind = 'instance'",
    )
    .bind(operation)
    .fetch_optional(&db.pool)
    .await
    .unwrap()
    .flatten();
    let last_profile_switch = batches
        .iter()
        .filter_map(|b| b.switched_at)
        .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |m| m.max(v))));
    let batch_report: Vec<Value> = batches
        .iter()
        .map(|b| {
            json!({
                "seq": b.seq,
                "units": assigned.iter().filter(|(_, s)| *s == b.seq).count(),
                "locked_s_from_start": b.locked_at.map(|t| t - bulk_from),
                "switched_s_from_start": b.switched_at.map(|t| t - bulk_from),
                "lock_duration_s": b.locked_at.zip(b.switched_at).map(|(a, c)| c - a),
            })
        })
        .collect();
    let report = json!({
        "version": 1,
        "parameters": {
            "profiles": profile_count, "mode": mode, "rate_per_s": rate,
            "j_per_s": J_PER_SECOND, "control_s": control_secs, "post_s": post_secs,
            "timeout_reply_s": reply_after.as_secs(), "recipients": 5,
            "class_sizes": { "s503": class_sizes.0, "s401": class_sizes.1, "s_timeout": class_sizes.2 },
        },
        "capacity_log": server.capacity_lines(),
        "memory": { "vm_hwm_kb": hwm_kb, "vm_rss_kb": rss_kb, "rss_max_sampled_kb": rss_max_kb },
        "bulk": {
            "operation_id": operation,
            "duration_s": bulk_to - bulk_from,
            "state": result["state"],
            "completion": result["completion"],
            "progress": result["bulk"],
            "instance_switched_s_from_start": instance_switched.map(|t| t - bulk_from),
            "last_profile_switched_s_from_start": last_profile_switch.map(|t| t - bulk_from),
            "batches": batch_report,
        },
        "delivery_delay_s": {
            "control": summary(control),
            "during_bulk_not_locked": summary(bulk_unlocked),
            "during_bulk_locked": summary(bulk_locked),
            "after_bulk": summary(after),
        },
        "delivery_stop_s": {
            "profiles_measured": stops.len(),
            "stop": summary(stops),
            "without_receipt_before_lock": without_before,
            "without_receipt_after_switch": without_after,
        },
        "mock": {
            "received_by_recipient_and_status": by_recipient,
            "unresolved_senders": *mock.unresolved.lock().unwrap(),
        },
    });
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(
        std::path::Path::new(&out_dir).join("m-b.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();
    mock_task.abort();
    // A measurement that has no value is not a recorded measurement.
    assert_eq!(result["state"], "completed");
    assert!(!report["delivery_delay_s"]["control"]["count"].is_null());
}

/// The load task owns a pool only (the isolated database itself stays with the test).
struct IsolatedHandle {
    pool: sqlx::PgPool,
}

impl IsolatedHandle {
    async fn insert_accept(&self, profile: i64, activity_id: &str, port: u16) {
        let id = kernel::generate_id();
        let payload = json!({
            "@context": "https://www.w3.org/ns/activitystreams",
            "type": "Accept",
            "id": activity_id,
            "actor": format!("{PUBLIC}/ap/profiles/{profile}"),
            "object": format!("http://127.0.0.1:{port}/r0/follow/{id}"),
        });
        sqlx::query(
            "INSERT INTO profile_delivery_jobs (id, sender_profile_id, activity_type, activity_id, \
               target_inbox, payload, state, attempt_count, next_attempt_at, created_at, updated_at) \
             VALUES ($1, $2, 'Accept', $3, $4, $5, 'pending', 0, clock_timestamp(), \
                     clock_timestamp(), clock_timestamp())",
        )
        .bind(id)
        .bind(profile)
        .bind(activity_id)
        .bind(format!("http://127.0.0.1:{port}/r0/inbox"))
        .bind(payload)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}
