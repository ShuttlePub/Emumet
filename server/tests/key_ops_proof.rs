//! S1 proofs P-1, P-2 and P-5 of the key lifecycle (E1-V 2.1, E1-0 10).
//!
//! The schema is a *prototype* created inside each test under a throw-away `proof_*` schema; it is
//! deliberately not a migration. It reproduces only what the proofs need: the write gate
//! (`master_key_state` and the `FOR SHARE` trigger, lock ⑤), the owner state (③), the key rows (④),
//! the operations (②) and the delivery jobs (⑦). Every case runs 20 times; two connections are
//! stepped with `support/barrier.rs` and every expected wait is confirmed with
//! `pg_blocking_pids`. A wait that cannot be observed is retried (at most 3 attempts per run) and
//! then fails the case.
//!
//! Isolation level: READ COMMITTED (the server default; asserted by `isolation_level_is_recorded`).
#[path = "support/barrier.rs"]
mod barrier;

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use barrier::{backend_pid, connect, observe_blocked_by, BarrierError, Steps};
use sqlx::{Executor, PgConnection, Row};

const ITERATIONS: usize = 20;
const MAX_ATTEMPTS: usize = 3;
const STALE_WRITE_VERSION: &str = "EKW01";

fn database_url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL")
}

/// One throw-away schema with the prototype tables. Dropped with the test database run (the
/// schema name is random); `cleanup` is called at the end of every case.
struct Proof {
    url: String,
    schema: String,
    observer: PgConnection,
}

impl Proof {
    async fn new() -> Self {
        let url = database_url();
        let schema = format!("proof_{}", uuid_like());
        let mut admin = connect(&url).await;
        admin
            .execute(format!("CREATE SCHEMA {schema}").as_str())
            .await
            .unwrap();
        let ddl = format!(
            "SET search_path TO {schema};
CREATE TABLE master_key_state (
  id int PRIMARY KEY CHECK (id = 1),
  write_version bigint NOT NULL,
  gen bigint NOT NULL DEFAULT 0);
INSERT INTO master_key_state VALUES (1, 1, 0);
CREATE TABLE key_operations (id bigint PRIMARY KEY, state text NOT NULL);
CREATE TABLE key_owner_state (
  owner text PRIMARY KEY,
  gen bigint NOT NULL DEFAULT 0,
  lock_op_id bigint,
  locked_at timestamptz);
CREATE TABLE keys (
  id bigserial PRIMARY KEY,
  owner text NOT NULL DEFAULT 'owner-1',
  scheme text NOT NULL DEFAULT 'rsa3072',
  state text NOT NULL DEFAULT 'active',
  ciphertext bytea,
  pw_version bigint,
  revision bigint NOT NULL DEFAULT 1,
  undecryptable_at timestamptz,
  undecryptable_reason text,
  erased_at timestamptz);
CREATE TABLE delivery_jobs (
  id bigserial PRIMARY KEY,
  owner text NOT NULL,
  kind text NOT NULL,
  state text NOT NULL,
  lease_token text,
  attempt_count int NOT NULL DEFAULT 0,
  lease_expires_at timestamptz,
  key_id bigint,
  key_revision bigint,
  op_id bigint,
  owner_gen bigint,
  wait_deadline timestamptz);
CREATE FUNCTION write_gate() RETURNS trigger LANGUAGE plpgsql SET search_path = {schema} AS $$
DECLARE wv bigint;
BEGIN
  IF NEW.ciphertext IS NULL THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE'
     AND NEW.ciphertext IS NOT DISTINCT FROM OLD.ciphertext
     AND NEW.pw_version IS NOT DISTINCT FROM OLD.pw_version THEN
    RETURN NEW;
  END IF;
  SELECT write_version INTO wv FROM master_key_state WHERE id = 1 FOR SHARE;
  IF NEW.pw_version IS DISTINCT FROM wv THEN
    RAISE EXCEPTION 'stale write version' USING ERRCODE = '{STALE_WRITE_VERSION}';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER key_20_write_gate BEFORE INSERT OR UPDATE OF ciphertext, pw_version ON keys
  FOR EACH ROW EXECUTE FUNCTION write_gate();"
        );
        admin.execute(ddl.as_str()).await.unwrap();
        let observer = Self::open(&url, &schema).await;
        Self {
            url,
            schema,
            observer,
        }
    }

    async fn open(url: &str, schema: &str) -> PgConnection {
        let mut conn = connect(url).await;
        conn.execute(format!("SET search_path TO {schema}").as_str())
            .await
            .unwrap();
        conn
    }

    async fn conn(&self) -> PgConnection {
        Self::open(&self.url, &self.schema).await
    }

    async fn reset(&mut self, write_version: i64) {
        self.observer
            .execute(
                "TRUNCATE keys, key_owner_state, key_operations, delivery_jobs RESTART IDENTITY",
            )
            .await
            .unwrap();
        sqlx::query("UPDATE master_key_state SET write_version = $1, gen = 0")
            .bind(write_version)
            .execute(&mut self.observer)
            .await
            .unwrap();
    }

    async fn cleanup(mut self) {
        let schema = self.schema.clone();
        self.observer
            .execute(format!("DROP SCHEMA {schema} CASCADE").as_str())
            .await
            .unwrap();
    }
}

fn uuid_like() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{nanos:x}_{}", std::process::id())
}

fn sqlstate(error: &sqlx::Error) -> Option<String> {
    match error {
        sqlx::Error::Database(db) => db.code().map(|c| c.to_string()),
        _ => None,
    }
}

async fn insert_key(conn: &mut PgConnection, pw_version: i64) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO keys (ciphertext, pw_version) VALUES ($1, $2) RETURNING id")
        .bind(vec![1u8, 2, 3])
        .bind(pw_version)
        .fetch_one(conn)
        .await
}

/// The state digest of a re-encryption preview: the rows that would remain once `target` is the
/// write version (ciphertext present and `pw_version <> target`).
async fn remaining_digest(conn: &mut PgConnection, target: i64) -> String {
    let row = sqlx::query(
        "SELECT count(*)::bigint AS n,
                coalesce(md5(string_agg(id::text || ':' || revision::text, ',' ORDER BY id)), '') AS h
           FROM keys WHERE ciphertext IS NOT NULL AND pw_version IS DISTINCT FROM $1",
    )
    .bind(target)
    .fetch_one(conn)
    .await
    .unwrap();
    format!("{}:{}", row.get::<i64, _>("n"), row.get::<String, _>("h"))
}

async fn write_version(conn: &mut PgConnection) -> i64 {
    sqlx::query_scalar("SELECT write_version FROM master_key_state WHERE id = 1")
        .fetch_one(conn)
        .await
        .unwrap()
}

#[derive(Default)]
struct Stats {
    runs: usize,
    waits_observed: usize,
    retries: usize,
}

impl Stats {
    fn report(&self, case: &str) {
        println!(
            "PROOF {case} runs={} waits_observed={} retries={} isolation=read-committed",
            self.runs, self.waits_observed, self.retries
        );
    }
}

/// Runs a scenario `ITERATIONS` times. A scenario that returns `Err` could not observe the wait it
/// expects; it is retried up to `MAX_ATTEMPTS` times and then fails the case. Assertion failures
/// inside the scenario panic immediately.
type ScenarioFuture<'a> = std::pin::Pin<Box<dyn Future<Output = Result<usize, BarrierError>> + 'a>>;

async fn run_case<F>(case: &str, proof: &mut Proof, scenario: F) -> Stats
where
    F: for<'a> Fn(&'a mut Proof) -> ScenarioFuture<'a>,
{
    let mut stats = Stats::default();
    for run in 0..ITERATIONS {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match scenario(proof).await {
                Ok(waits) => {
                    stats.runs += 1;
                    stats.waits_observed += waits;
                    break;
                }
                Err(error) if attempt < MAX_ATTEMPTS => {
                    stats.retries += 1;
                    eprintln!("{case} run {run}: wait not observed ({error}), retrying");
                }
                Err(error) => panic!(
                    "{case} run {run}: no wait observed after {MAX_ATTEMPTS} attempts ({error})"
                ),
            }
        }
    }
    stats.report(case);
    stats
}

/// Spawns `statement` on `conn` and hands back the connection and its result when it finishes.
fn spawn_statement<T, Fut>(
    conn: PgConnection,
    statement: impl FnOnce(PgConnection) -> Fut + Send + 'static,
) -> (tokio::task::JoinHandle<(PgConnection, T)>, Arc<AtomicBool>)
where
    T: Send + 'static,
    Fut: Future<Output = (PgConnection, T)> + Send + 'static,
{
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    let handle = tokio::spawn(async move {
        let result = statement(conn).await;
        flag.store(true, Ordering::SeqCst);
        result
    });
    (handle, done)
}

async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(barrier::STEP_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("{what} stalled (possible deadlock)"))
}

// ---------------------------------------------------------------------------------------------
// P-1
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveEnd {
    Commit,
    Rollback,
}

/// P-1a. A saves at V (trigger takes ⑤ FOR SHARE); B's start tx takes ⑤ FOR UPDATE and must wait.
async fn p1a(proof: &mut Proof, end: SaveEnd) -> Result<usize, BarrierError> {
    proof.reset(1).await;
    for _ in 0..3 {
        insert_key(&mut proof.observer, 1).await.unwrap();
    }
    let preview = remaining_digest(&mut proof.observer, 2).await;

    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    let (pid_a, pid_b) = (backend_pid(&mut a).await, backend_pid(&mut b).await);
    let steps = Steps::new();

    a.execute("BEGIN").await.unwrap();
    insert_key(&mut a, 1).await.unwrap();
    steps.reach("a-saved");

    steps.wait("a-saved").await?;
    b.execute("BEGIN").await.unwrap();
    let (b_task, b_done) = spawn_statement(b, |mut b| async move {
        let r = sqlx::query("SELECT write_version FROM master_key_state WHERE id = 1 FOR UPDATE")
            .fetch_one(&mut b)
            .await
            .map(|_| ());
        (b, r)
    });
    observe_blocked_by(&mut proof.observer, pid_b, pid_a, {
        let done = b_done.clone();
        move || done.load(Ordering::SeqCst)
    })
    .await?;
    assert!(
        !b_done.load(Ordering::SeqCst),
        "B must still be waiting while A holds ⑤ FOR SHARE"
    );

    match end {
        SaveEnd::Commit => a.execute("COMMIT").await.unwrap(),
        SaveEnd::Rollback => a.execute("ROLLBACK").await.unwrap(),
    };
    let (mut b, locked) = within("B start tx", b_task).await.unwrap();
    locked.unwrap();

    let recount = remaining_digest(&mut b, 2).await;
    match end {
        SaveEnd::Commit => {
            assert_ne!(recount, preview, "committed save must change the digest");
            b.execute("ROLLBACK").await.unwrap();
            assert_eq!(write_version(&mut proof.observer).await, 1, "StateChanged");
        }
        SaveEnd::Rollback => {
            assert_eq!(
                recount, preview,
                "rolled back save must not change the digest"
            );
            sqlx::query("UPDATE master_key_state SET write_version = 2, gen = gen + 1")
                .execute(&mut b)
                .await
                .unwrap();
            b.execute("COMMIT").await.unwrap();
            assert_eq!(write_version(&mut proof.observer).await, 2, "started");
        }
    }
    Ok(1)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1a_save_before_start_commit_changes_digest() {
    let mut proof = Proof::new().await;
    let stats = run_case("P-1a(commit)", &mut proof, |p| {
        Box::pin(p1a(p, SaveEnd::Commit))
    })
    .await;
    assert_eq!(stats.runs, ITERATIONS);
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1a_save_before_start_rollback_allows_start() {
    let mut proof = Proof::new().await;
    let stats = run_case("P-1a(rollback)", &mut proof, |p| {
        Box::pin(p1a(p, SaveEnd::Rollback))
    })
    .await;
    assert_eq!(stats.runs, ITERATIONS);
    proof.cleanup().await;
}

/// P-1b. A opened its tx and read V; B commits W; A's INSERT at V is rejected (`EKW01`) and the
/// whole tx is retried at W.
async fn p1b(proof: &mut Proof) -> Result<usize, BarrierError> {
    proof.reset(1).await;
    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    a.execute("BEGIN").await.unwrap();
    let read = write_version(&mut a).await;
    assert_eq!(read, 1);

    sqlx::query("UPDATE master_key_state SET write_version = 2, gen = gen + 1")
        .execute(&mut b)
        .await
        .unwrap();

    let rejected = insert_key(&mut a, read).await.unwrap_err();
    assert_eq!(sqlstate(&rejected).as_deref(), Some(STALE_WRITE_VERSION));
    a.execute("ROLLBACK").await.unwrap();

    a.execute("BEGIN").await.unwrap();
    let w = write_version(&mut a).await;
    assert_eq!(w, 2);
    insert_key(&mut a, w).await.unwrap();
    a.execute("COMMIT").await.unwrap();
    Ok(0)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1b_stale_write_version_is_rejected_then_retried() {
    let mut proof = Proof::new().await;
    run_case("P-1b", &mut proof, |p| Box::pin(p1b(p))).await;
    proof.cleanup().await;
}

#[derive(Clone, Copy, Debug)]
enum Order {
    SaveFirst,
    CompleteFirst,
}

/// P-1c. `write_version = W`, nothing remains. A's save at W and B's completion tx (② then ⑤ FOR
/// UPDATE) run in both orders: no deadlock, A's row is not counted as remaining.
async fn p1c(proof: &mut Proof, order: Order) -> Result<usize, BarrierError> {
    proof.reset(2).await;
    proof
        .observer
        .execute("INSERT INTO key_operations VALUES (1, 'running')")
        .await
        .unwrap();
    insert_key(&mut proof.observer, 2).await.unwrap();

    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    let (pid_a, pid_b) = (backend_pid(&mut a).await, backend_pid(&mut b).await);

    async fn complete_after_lock(b: &mut PgConnection) -> i64 {
        let remaining: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM keys WHERE ciphertext IS NOT NULL AND pw_version IS DISTINCT FROM 2",
        )
        .fetch_one(&mut *b)
        .await
        .unwrap();
        if remaining == 0 {
            sqlx::query("UPDATE key_operations SET state = 'completed' WHERE id = 1")
                .execute(&mut *b)
                .await
                .unwrap();
        }
        remaining
    }

    match order {
        Order::SaveFirst => {
            a.execute("BEGIN").await.unwrap();
            insert_key(&mut a, 2).await.unwrap();
            b.execute("BEGIN").await.unwrap();
            b.execute("SELECT id FROM key_operations WHERE id = 1 FOR UPDATE")
                .await
                .unwrap();
            let (task, done) = spawn_statement(b, |mut b| async move {
                let r = sqlx::query("SELECT write_version FROM master_key_state FOR UPDATE")
                    .fetch_one(&mut b)
                    .await
                    .map(|_| ());
                (b, r)
            });
            observe_blocked_by(&mut proof.observer, pid_b, pid_a, {
                let done = done.clone();
                move || done.load(Ordering::SeqCst)
            })
            .await?;
            a.execute("COMMIT").await.unwrap();
            let (mut b, locked) = within("B completion", task).await.unwrap();
            locked.unwrap();
            assert_eq!(
                complete_after_lock(&mut b).await,
                0,
                "A's row is not remaining"
            );
            b.execute("COMMIT").await.unwrap();
        }
        Order::CompleteFirst => {
            b.execute("BEGIN").await.unwrap();
            b.execute("SELECT id FROM key_operations WHERE id = 1 FOR UPDATE")
                .await
                .unwrap();
            b.execute("SELECT write_version FROM master_key_state FOR UPDATE")
                .await
                .unwrap();
            a.execute("BEGIN").await.unwrap();
            let (task, done) = spawn_statement(a, |mut a| async move {
                let r = insert_key(&mut a, 2).await.map(|_| ());
                (a, r)
            });
            observe_blocked_by(&mut proof.observer, pid_a, pid_b, {
                let done = done.clone();
                move || done.load(Ordering::SeqCst)
            })
            .await?;
            assert_eq!(complete_after_lock(&mut b).await, 0);
            b.execute("COMMIT").await.unwrap();
            let (mut a, saved) = within("A save", task).await.unwrap();
            saved.expect("save at W must succeed after the completion committed");
            a.execute("COMMIT").await.unwrap();
        }
    }
    let state: String = sqlx::query_scalar("SELECT state FROM key_operations WHERE id = 1")
        .fetch_one(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(state, "completed");

    // A save at the stale version V is rejected whatever the order.
    let stale = insert_key(&mut proof.observer, 1).await.unwrap_err();
    assert_eq!(sqlstate(&stale).as_deref(), Some(STALE_WRITE_VERSION));
    Ok(1)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1c_completion_and_save_without_deadlock_save_first() {
    let mut proof = Proof::new().await;
    run_case("P-1c(save-first)", &mut proof, |p| {
        Box::pin(p1c(p, Order::SaveFirst))
    })
    .await;
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1c_completion_and_save_without_deadlock_complete_first() {
    let mut proof = Proof::new().await;
    run_case("P-1c(complete-first)", &mut proof, |p| {
        Box::pin(p1c(p, Order::CompleteFirst))
    })
    .await;
    proof.cleanup().await;
}

/// P-1d. preview, then A's save commits, then B's start: the recount differs (`StateChanged`).
async fn p1d(proof: &mut Proof) -> Result<usize, BarrierError> {
    proof.reset(1).await;
    for _ in 0..2 {
        insert_key(&mut proof.observer, 1).await.unwrap();
    }
    let preview = remaining_digest(&mut proof.observer, 2).await;
    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    insert_key(&mut a, 1).await.unwrap();

    b.execute("BEGIN").await.unwrap();
    b.execute("SELECT write_version FROM master_key_state FOR UPDATE")
        .await
        .unwrap();
    let recount = remaining_digest(&mut b, 2).await;
    assert_ne!(recount, preview, "StateChanged");
    b.execute("ROLLBACK").await.unwrap();
    assert_eq!(write_version(&mut proof.observer).await, 1);
    Ok(0)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1d_save_after_preview_is_state_changed() {
    let mut proof = Proof::new().await;
    run_case("P-1d", &mut proof, |p| Box::pin(p1d(p))).await;
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn isolation_level_is_recorded() {
    let proof = Proof::new().await;
    let mut conn = proof.conn().await;
    let level: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    println!("PROOF isolation={level}");
    assert_eq!(level, "read committed");
    proof.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// P-2: permission serialised by ③ (key_owner_state)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denied {
    Deadline,
    KeyChanged,
    KeyUndecryptable,
    Locked,
    LeaseLost,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Permit {
    Allowed,
    Denied(Denied),
}

/// The permission tx of the prototype. ③ is taken FOR SHARE first, then the key row and the job
/// are checked by the following statements (④, ⑦). The tx ends with COMMIT whatever the verdict.
async fn authorize(conn: &mut PgConnection, job_id: i64, degraded: bool) -> Permit {
    let job = sqlx::query(
        "SELECT owner, kind, lease_token, attempt_count, key_id, key_revision, op_id, owner_gen, wait_deadline
           FROM delivery_jobs WHERE id = $1",
    )
    .bind(job_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let owner: String = job.get("owner");
    let kind: String = job.get("kind");
    conn.execute("BEGIN").await.unwrap();
    if degraded {
        conn.execute("COMMIT").await.unwrap();
        return Permit::Denied(Denied::Degraded);
    }
    let owner_row =
        sqlx::query("SELECT gen, lock_op_id FROM key_owner_state WHERE owner = $1 FOR SHARE")
            .bind(&owner)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    let gen: i64 = owner_row.get("gen");
    let lock_op: Option<i64> = owner_row.get("lock_op_id");
    let verdict = authorize_after_lock(conn, job_id, &job, &kind, gen, lock_op).await;
    conn.execute("COMMIT").await.unwrap();
    verdict
}

async fn authorize_after_lock(
    conn: &mut PgConnection,
    job_id: i64,
    job: &sqlx::postgres::PgRow,
    kind: &str,
    gen: i64,
    lock_op: Option<i64>,
) -> Permit {
    let key_id: i64 = job.get("key_id");
    let key_revision: i64 = job.get("key_revision");
    let key = sqlx::query(
        "SELECT state, revision, undecryptable_at IS NOT NULL AS marked FROM keys WHERE id = $1 FOR SHARE",
    )
    .bind(key_id)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let marked: bool = key.get("marked");
    if marked {
        return Permit::Denied(Denied::KeyUndecryptable);
    }
    let state: String = key.get("state");
    let revision: i64 = key.get("revision");
    if state != "active" || revision != key_revision {
        return Permit::Denied(Denied::KeyChanged);
    }
    match kind {
        "normal" => {
            if lock_op.is_some() {
                return Permit::Denied(Denied::Locked);
            }
        }
        "update_old_key" => {
            let op: i64 = job.get("op_id");
            let owner_gen: i64 = job.get("owner_gen");
            if lock_op != Some(op) || gen != owner_gen {
                return Permit::Denied(Denied::Locked);
            }
            let expired: bool = sqlx::query_scalar(
                "SELECT clock_timestamp() >= wait_deadline FROM delivery_jobs WHERE id = $1",
            )
            .bind(job_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
            if expired {
                return Permit::Denied(Denied::Deadline);
            }
        }
        other => panic!("unknown job kind {other}"),
    }
    let lease = sqlx::query(
        "SELECT state = 'in_flight' AND lease_token = $2 AND attempt_count = $3
                AND lease_expires_at > clock_timestamp() AS ok
           FROM delivery_jobs WHERE id = $1 FOR UPDATE",
    )
    .bind(job_id)
    .bind("lease-1")
    .bind(1i32)
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    let ok: bool = lease.get("ok");
    if !ok {
        return Permit::Denied(Denied::LeaseLost);
    }
    Permit::Allowed
}

async fn seed_owner(proof: &mut Proof, lock_op: Option<i64>) -> (i64, i64) {
    proof.reset(1).await;
    sqlx::query("INSERT INTO key_owner_state (owner, gen, lock_op_id) VALUES ('owner-1', 5, $1)")
        .bind(lock_op)
        .execute(&mut proof.observer)
        .await
        .unwrap();
    let k1 = insert_key(&mut proof.observer, 1).await.unwrap();
    (k1, 1)
}

async fn seed_job(
    proof: &mut Proof,
    kind: &str,
    key: (i64, i64),
    op: Option<i64>,
    owner_gen: Option<i64>,
    deadline_seconds: f64,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO delivery_jobs
           (owner, kind, state, lease_token, attempt_count, lease_expires_at, key_id, key_revision,
            op_id, owner_gen, wait_deadline)
         VALUES ('owner-1', $1, 'in_flight', 'lease-1', 1, clock_timestamp() + interval '60 seconds',
                 $2, $3, $4, $5, clock_timestamp() + make_interval(secs => $6))
         RETURNING id",
    )
    .bind(kind)
    .bind(key.0)
    .bind(key.1)
    .bind(op)
    .bind(owner_gen)
    .bind(deadline_seconds)
    .fetch_one(&mut proof.observer)
    .await
    .unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Switch {
    Immediate,
    AeadMark,
}

/// P-2a / P-2b. A signed with K1 (revision r) and stopped; B decides under ③ FOR UPDATE; A's
/// permission tx must refuse so the stale signature is not sent.
async fn p2_ab(proof: &mut Proof, switch: Switch) -> Result<usize, BarrierError> {
    let (k1, r) = seed_owner(proof, None).await;
    let job = seed_job(proof, "normal", (k1, r), None, None, 60.0).await;
    let steps = Steps::new();
    let mut a = proof.conn().await;
    let mut b = proof.conn().await;

    // A: signed, then stops at the barrier.
    steps.reach("a-signed");
    // B: runs while A is stopped.
    steps.wait("a-signed").await?;
    b.execute("BEGIN").await.unwrap();
    b.execute("SELECT gen FROM key_owner_state WHERE owner = 'owner-1' FOR UPDATE")
        .await
        .unwrap();
    match switch {
        Switch::Immediate => {
            sqlx::query(
                "UPDATE keys SET state = 'revoked', revision = revision + 1, erased_at = now(), ciphertext = NULL WHERE id = $1",
            )
            .bind(k1)
            .execute(&mut b)
            .await
            .unwrap();
            let k2: i64 = insert_key(&mut b, 1).await.unwrap();
            assert_ne!(k1, k2);
        }
        Switch::AeadMark => {
            sqlx::query(
                "UPDATE keys SET undecryptable_at = now(), undecryptable_reason = 'aead', revision = revision + 1 WHERE id = $1",
            )
            .bind(k1)
            .execute(&mut b)
            .await
            .unwrap();
        }
    }
    sqlx::query("UPDATE key_owner_state SET gen = gen + 1 WHERE owner = 'owner-1'")
        .execute(&mut b)
        .await
        .unwrap();
    b.execute("COMMIT").await.unwrap();
    steps.reach("b-committed");

    steps.wait("b-committed").await?;
    let verdict = authorize(&mut a, job, false).await;
    let expected = match switch {
        Switch::Immediate => Denied::KeyChanged,
        Switch::AeadMark => Denied::KeyUndecryptable,
    };
    assert_eq!(verdict, Permit::Denied(expected));
    Ok(0)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2a_immediate_switch_refuses_the_stale_signature() {
    let mut proof = Proof::new().await;
    run_case("P-2a", &mut proof, |p| {
        Box::pin(p2_ab(p, Switch::Immediate))
    })
    .await;
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2b_aead_mark_refuses_the_stale_signature() {
    let mut proof = Proof::new().await;
    run_case("P-2b", &mut proof, |p| Box::pin(p2_ab(p, Switch::AeadMark))).await;
    proof.cleanup().await;
}

/// P-2c. Update J (old key fixed), every condition but the time satisfied; the deadline is 2 s.
/// B holds ③ FOR UPDATE without changing anything and rolls back after `hold`.
async fn p2c(proof: &mut Proof, hold: Duration, expected: Permit) -> Result<usize, BarrierError> {
    let (k1, r) = seed_owner(proof, Some(7)).await;
    let job = seed_job(proof, "update_old_key", (k1, r), Some(7), Some(5), 2.0).await;
    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    let (pid_a, pid_b) = (backend_pid(&mut a).await, backend_pid(&mut b).await);

    b.execute("BEGIN").await.unwrap();
    b.execute("SELECT gen FROM key_owner_state WHERE owner = 'owner-1' FOR UPDATE")
        .await
        .unwrap();
    let held_since = tokio::time::Instant::now();

    let (task, done) = spawn_statement(a, move |mut a| async move {
        let verdict = authorize(&mut a, job, false).await;
        (a, verdict)
    });
    observe_blocked_by(&mut proof.observer, pid_a, pid_b, {
        let done = done.clone();
        move || done.load(Ordering::SeqCst)
    })
    .await?;
    tokio::time::sleep_until(held_since + hold).await;
    b.execute("ROLLBACK").await.unwrap();

    let (_a, verdict) = within("A permission", task).await.unwrap();
    assert_eq!(verdict, expected);
    Ok(1)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2c_wait_past_the_deadline_is_refused_for_the_deadline_only() {
    let mut proof = Proof::new().await;
    run_case("P-2c(i,3s)", &mut proof, |p| {
        Box::pin(p2c(
            p,
            Duration::from_secs(3),
            Permit::Denied(Denied::Deadline),
        ))
    })
    .await;
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2c_wait_inside_the_deadline_is_allowed() {
    let mut proof = Proof::new().await;
    run_case("P-2c(ii,0.5s)", &mut proof, |p| {
        Box::pin(p2c(p, Duration::from_millis(500), Permit::Allowed))
    })
    .await;
    proof.cleanup().await;
}

const CLAIM_SQL: &str = "
UPDATE delivery_jobs SET state = 'in_flight', lease_token = 'lease-1', attempt_count = attempt_count + 1,
       lease_expires_at = clock_timestamp() + interval '60 seconds'
 WHERE id = (SELECT j.id FROM delivery_jobs j
              WHERE j.state = 'pending' AND j.kind = 'normal'
                AND NOT EXISTS (SELECT 1 FROM key_owner_state s WHERE s.owner = j.owner AND s.lock_op_id IS NOT NULL)
              ORDER BY j.id LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING id";

const RETURN_UNCOUNTED_SQL: &str = "
UPDATE delivery_jobs SET state = 'pending', lease_token = NULL, attempt_count = attempt_count - 1
 WHERE id = $1 AND lease_token = 'lease-1'";

/// P-2d. A job of a locked owner is not claimed; a job claimed just before the lock becomes true
/// is given back by the permission tx without consuming an attempt.
async fn p2d(proof: &mut Proof) -> Result<usize, BarrierError> {
    // (1) locked owner: not claimed, an unlocked owner's job still is.
    let (k1, r) = seed_owner(proof, Some(7)).await;
    sqlx::query("INSERT INTO key_owner_state (owner, gen) VALUES ('owner-2', 0)")
        .execute(&mut proof.observer)
        .await
        .unwrap();
    let locked_job = seed_job(proof, "normal", (k1, r), None, None, 60.0).await;
    sqlx::query("UPDATE delivery_jobs SET state = 'pending', lease_token = NULL, attempt_count = 0 WHERE id = $1")
        .bind(locked_job)
        .execute(&mut proof.observer)
        .await
        .unwrap();
    let claimed: Option<i64> = sqlx::query_scalar(CLAIM_SQL)
        .fetch_optional(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(claimed, None, "job of a locked owner must not be claimed");
    let other_job: i64 = sqlx::query_scalar(
        "INSERT INTO delivery_jobs (owner, kind, state, key_id, key_revision)
         VALUES ('owner-2', 'normal', 'pending', $1, $2) RETURNING id",
    )
    .bind(k1)
    .bind(r)
    .fetch_one(&mut proof.observer)
    .await
    .unwrap();
    let claimed: Option<i64> = sqlx::query_scalar(CLAIM_SQL)
        .fetch_optional(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(
        claimed,
        Some(other_job),
        "a non-target job is still claimed"
    );

    // (2) claimed first, lock established afterwards.
    let (k1, r) = seed_owner(proof, None).await;
    let job: i64 = sqlx::query_scalar(
        "INSERT INTO delivery_jobs (owner, kind, state, key_id, key_revision)
         VALUES ('owner-1', 'normal', 'pending', $1, $2) RETURNING id",
    )
    .bind(k1)
    .bind(r)
    .fetch_one(&mut proof.observer)
    .await
    .unwrap();
    let claimed: Option<i64> = sqlx::query_scalar(CLAIM_SQL)
        .fetch_optional(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(claimed, Some(job));
    let mut b = proof.conn().await;
    b.execute("BEGIN").await.unwrap();
    b.execute("SELECT gen FROM key_owner_state WHERE owner = 'owner-1' FOR UPDATE")
        .await
        .unwrap();
    sqlx::query("UPDATE key_owner_state SET gen = gen + 1, lock_op_id = 9 WHERE owner = 'owner-1'")
        .execute(&mut b)
        .await
        .unwrap();
    b.execute("COMMIT").await.unwrap();

    let mut a = proof.conn().await;
    let verdict = authorize(&mut a, job, false).await;
    assert_eq!(verdict, Permit::Denied(Denied::Locked));
    sqlx::query(RETURN_UNCOUNTED_SQL)
        .bind(job)
        .execute(&mut a)
        .await
        .unwrap();
    let row = sqlx::query("SELECT state, attempt_count FROM delivery_jobs WHERE id = $1")
        .bind(job)
        .fetch_one(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(row.get::<String, _>("state"), "pending");
    assert_eq!(
        row.get::<i32, _>("attempt_count"),
        0,
        "attempt not consumed"
    );
    Ok(0)
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2d_locked_owner_jobs_are_not_claimed_and_not_counted() {
    let mut proof = Proof::new().await;
    run_case("P-2d", &mut proof, |p| Box::pin(p2d(p))).await;
    proof.cleanup().await;
}

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_verdicts_name_lease_and_degraded_reasons() {
    let mut proof = Proof::new().await;
    let (k1, r) = seed_owner(&mut proof, None).await;
    let job = seed_job(&mut proof, "normal", (k1, r), None, None, 60.0).await;
    let mut a = proof.conn().await;
    assert_eq!(authorize(&mut a, job, false).await, Permit::Allowed);
    assert_eq!(
        authorize(&mut a, job, true).await,
        Permit::Denied(Denied::Degraded)
    );
    sqlx::query("UPDATE delivery_jobs SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1")
        .bind(job)
        .execute(&mut a)
        .await
        .unwrap();
    assert_eq!(
        authorize(&mut a, job, false).await,
        Permit::Denied(Denied::LeaseLost)
    );
    proof.cleanup().await;
}

// ---------------------------------------------------------------------------------------------
// P-5: CAS write-back
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interference {
    Erased,
    Reencrypted,
    Marked,
    RevisionOnly,
}

#[derive(Debug, PartialEq, Eq)]
enum Classified {
    Drop,
    Done,
    WaitRebuild,
    Retry,
}

const CAS_SQL: &str = "UPDATE keys SET ciphertext = $1, pw_version = $2
  WHERE id = $3 AND revision = $4 AND pw_version = $5 AND ciphertext IS NOT NULL AND undecryptable_at IS NULL";

async fn classify(conn: &mut PgConnection, id: i64, w: i64) -> Classified {
    let row = sqlx::query(
        "SELECT ciphertext IS NULL AS erased, pw_version, undecryptable_at IS NOT NULL AS marked FROM keys WHERE id = $1",
    )
    .bind(id)
    .fetch_one(conn)
    .await
    .unwrap();
    if row.get::<bool, _>("erased") {
        Classified::Drop
    } else if row.get::<Option<i64>, _>("pw_version") == Some(w) {
        Classified::Done
    } else if row.get::<bool, _>("marked") {
        Classified::WaitRebuild
    } else {
        Classified::Retry
    }
}

/// A reads the row (revision r, version V); B commits `interference`; A's CAS must affect 0 rows
/// and the re-read classifies the row.
async fn p5(proof: &mut Proof, interference: Interference) -> Result<usize, BarrierError> {
    proof.reset(1).await;
    let id: i64 =
        sqlx::query_scalar("INSERT INTO keys (ciphertext, pw_version) VALUES ($1, 1) RETURNING id")
            .bind(vec![9u8])
            .fetch_one(&mut proof.observer)
            .await
            .unwrap();
    set_write_version(&mut proof.observer, 2).await;
    let mut a = proof.conn().await;
    let mut b = proof.conn().await;
    let (revision, from): (i64, i64) = {
        let row = sqlx::query("SELECT revision, pw_version FROM keys WHERE id = $1")
            .bind(id)
            .fetch_one(&mut a)
            .await
            .unwrap();
        (row.get("revision"), row.get("pw_version"))
    };

    match interference {
        Interference::Erased => {
            sqlx::query("UPDATE keys SET ciphertext = NULL, erased_at = now(), state = 'retired', revision = revision + 1 WHERE id = $1")
                .bind(id).execute(&mut b).await.unwrap();
        }
        Interference::Reencrypted => {
            sqlx::query("UPDATE keys SET ciphertext = $2, pw_version = 2 WHERE id = $1")
                .bind(id)
                .bind(vec![7u8])
                .execute(&mut b)
                .await
                .unwrap();
        }
        Interference::Marked => {
            sqlx::query("UPDATE keys SET undecryptable_at = now(), undecryptable_reason = 'aead', revision = revision + 1 WHERE id = $1")
                .bind(id).execute(&mut b).await.unwrap();
        }
        Interference::RevisionOnly => {
            sqlx::query("UPDATE keys SET revision = revision + 1 WHERE id = $1")
                .bind(id)
                .execute(&mut b)
                .await
                .unwrap();
        }
    }
    let affected = sqlx::query(CAS_SQL)
        .bind(vec![5u8])
        .bind(2i64)
        .bind(id)
        .bind(revision)
        .bind(from)
        .execute(&mut a)
        .await;
    let affected = match affected {
        Ok(done) => done.rows_affected(),
        // A tx-level rejection by the gate would also be a refusal, but the version is current
        // here so the CAS itself is the thing under test.
        Err(error) => panic!("CAS failed unexpectedly: {error}"),
    };
    assert_eq!(affected, 0, "{interference:?}: CAS must not write");
    let expected = match interference {
        Interference::Erased => Classified::Drop,
        Interference::Reencrypted => Classified::Done,
        Interference::Marked => Classified::WaitRebuild,
        Interference::RevisionOnly => Classified::Retry,
    };
    assert_eq!(classify(&mut a, id, 2).await, expected);
    if interference == Interference::RevisionOnly {
        // The retry reads the new revision and succeeds.
        let row = sqlx::query("SELECT revision FROM keys WHERE id = $1")
            .bind(id)
            .fetch_one(&mut a)
            .await
            .unwrap();
        let current: i64 = row.get("revision");
        let retried = sqlx::query(CAS_SQL)
            .bind(vec![5u8])
            .bind(2i64)
            .bind(id)
            .bind(current)
            .bind(from)
            .execute(&mut a)
            .await
            .unwrap();
        assert_eq!(retried.rows_affected(), 1);
    }
    Ok(0)
}

macro_rules! p5_case {
    ($name:ident, $label:literal, $interference:expr) => {
        #[test_with::env(DATABASE_URL)]
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            let mut proof = Proof::new().await;
            run_case($label, &mut proof, |p| Box::pin(p5(p, $interference))).await;
            proof.cleanup().await;
        }
    };
}

p5_case!(
    p5_erased_ciphertext_is_dropped,
    "P-5(erased)",
    Interference::Erased
);
p5_case!(
    p5_reencrypted_row_is_done,
    "P-5(pw_version)",
    Interference::Reencrypted
);
p5_case!(
    p5_marked_row_waits_for_rebuild,
    "P-5(mark)",
    Interference::Marked
);
p5_case!(
    p5_revision_only_is_retried,
    "P-5(revision)",
    Interference::RevisionOnly
);

#[test_with::env(DATABASE_URL)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p5_untouched_row_is_written_by_the_cas() {
    let mut proof = Proof::new().await;
    proof.reset(1).await;
    let id: i64 =
        sqlx::query_scalar("INSERT INTO keys (ciphertext, pw_version) VALUES ($1, 1) RETURNING id")
            .bind(vec![9u8])
            .fetch_one(&mut proof.observer)
            .await
            .unwrap();
    set_write_version(&mut proof.observer, 2).await;
    let done = sqlx::query(CAS_SQL)
        .bind(vec![5u8])
        .bind(2i64)
        .bind(id)
        .bind(1i64)
        .bind(1i64)
        .execute(&mut proof.observer)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1);
    // A write at a stale version is refused by the gate even through the CAS.
    let stale = sqlx::query(CAS_SQL)
        .bind(vec![6u8])
        .bind(1i64)
        .bind(id)
        .bind(1i64)
        .bind(2i64)
        .execute(&mut proof.observer)
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&stale).as_deref(), Some(STALE_WRITE_VERSION));
    proof.cleanup().await;
}

async fn set_write_version(conn: &mut PgConnection, version: i64) {
    sqlx::query("UPDATE master_key_state SET write_version = $1, gen = gen + 1")
        .bind(version)
        .execute(conn)
        .await
        .unwrap();
}
