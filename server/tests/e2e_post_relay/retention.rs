//! Cases 21, 23, 25: shared quota / cross-process rate-limit races, retention boundaries with injected
//! time (72 h, 30 d), a full quarantine. Real processes and PostgreSQL; time is injected, never waited.
use super::alerts::{evaluate, firing};
use super::db::eventually;
use super::delivery::expedite;
use super::emumet::{send_prepared, Config, Emumet, Inbound};
use super::receiver::Behavior;
use super::world::*;
use std::time::{Duration, Instant};

pub async fn burst(
    w: &World,
    targets: &[(String, String)],
    per_target: usize,
) -> (usize, usize, usize, Duration) {
    let mut prepared = std::collections::HashMap::new();
    for (_, profile) in targets {
        if !prepared.contains_key(profile) {
            let mut v = vec![];
            for i in 0..6 {
                v.push(
                    w.peer
                        .prepare(
                            profile,
                            Inbound::new(
                                serde_json::to_vec(&w.peer.note(&format!("burst {i}"))).unwrap(),
                            ),
                        )
                        .await,
                );
            }
            prepared.insert(profile.clone(), v);
        }
    }
    let started = Instant::now();
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(48));
    let mut set = tokio::task::JoinSet::new();
    for i in 0..per_target {
        for (base, profile) in targets {
            let (base, p) = (base.clone(), prepared[profile][i % 6].clone());
            let gate = gate.clone();
            set.spawn(async move {
                let _permit = gate.acquire_owned().await.unwrap();
                let r = send_prepared(&base, &p).await;
                (
                    r.status().as_u16(),
                    r.headers().get("retry-after").is_some(),
                )
            });
        }
    }
    let (mut ok, mut limited, mut other) = (0, 0, 0);
    let mut unclassified: std::collections::BTreeMap<(u16, bool), usize> = Default::default();
    while let Some(r) = set.join_next().await {
        match r.unwrap() {
            (202, _) => ok += 1,
            (429, true) => limited += 1,
            (status, retry_after) => {
                other += 1;
                *unclassified.entry((status, retry_after)).or_default() += 1;
            }
        }
    }
    if other > 0 {
        eprintln!("unclassified responses (status, has Retry-After) -> count: {unclassified:?}");
    }
    (ok, limited, other, started.elapsed())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case21_two_processes_share_quota_rate_limit_and_reservations() {
    let w = World::setup().await;
    let mut second_config: Config = w.config.clone();
    second_config.port = None;
    second_config.worker_id = 2;
    let second = Emumet::start(&second_config).await;
    w.receiver.set_default(Behavior::Status(503));
    let a = w.linked("c21a", 0).await;
    let b = w.linked("c21b", 1).await;
    let targets = vec![
        (w.server.base.clone(), a.profile.clone()),
        (second.base.clone(), a.profile.clone()),
        (w.server.base.clone(), b.profile.clone()),
        (second.base.clone(), b.profile.clone()),
    ];
    // A debug-build server cannot be offered 200 req/s per Profile by a real-signature client, so the
    // Profile buckets are injected: 50 tokens left and a refill clock parked in the future (no refill).
    // Both processes then consume the SAME shared bucket; exactly 50 per Profile may be granted.
    for p in [&a, &b] {
        assert_eq!(
            w.peer
                .deliver_json(&w.server, &p.profile, &w.peer.note("warm up"))
                .await
                .status(),
            202
        );
        w.db.exec(&format!("UPDATE post_relay_profile_quota SET tokens=50, token_at=clock_timestamp()+interval '1 hour' WHERE profile_id={}", p.profile_id)).await;
    }
    let (ok, limited, other, elapsed) = burst(&w, &targets, 400).await;
    eprintln!(
        "T1_QUOTA_RACE accepted={ok} limited={limited} other={other} elapsed_ms={}",
        elapsed.as_millis()
    );
    assert_eq!(other, 0, "every answer is 202 or 429+Retry-After");
    assert_eq!(ok + limited, 1600);
    // Each Profile's bucket is shared by both processes: burst 200 + refill 200/s over the run.
    let _ = elapsed;
    assert_eq!(
        ok, 100,
        "exactly 50 tokens per Profile are shared by both processes"
    );
    assert_eq!(limited, 1500);
    eprintln!("T1_QUOTA_RACE limited_by_shared_bucket={limited}");
    let stored = w.db.count("post_relay_bodies").await as usize;
    assert_eq!(stored, ok + 2, "exactly the 202 answers are durable");
    for p in [&a, &b] {
        let n =
            w.db.i64(&format!(
                "SELECT count(*) FROM post_relay_bodies WHERE profile_id={}",
                p.profile_id
            ))
            .await;
        let q =
            w.db.i64(&format!(
                "SELECT body_count FROM post_relay_profile_quota WHERE profile_id={}",
                p.profile_id
            ))
            .await;
        assert_eq!(n, q, "Profile reservation equals reality");
    }
    assert_eq!(
        w.db.i64("SELECT body_count FROM post_relay_quota").await as usize,
        stored
    );
    let alerts = evaluate(&w.db).await;
    assert!(
        firing(&alerts, "reservation_mismatch").is_none()
            && firing(&alerts, "reservation_flag_inconsistent").is_none(),
        "{alerts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case23_72_hour_and_30_day_boundaries_with_injected_time() {
    let w = World::setup().await;
    let a = w.linked("c23", 0).await;
    let db = &w.db;

    // 72 h: a retrying job reaches its cutoff and ends at the CUTOFF, not at "now".
    w.receiver.set_default(Behavior::Status(503));
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &a.profile, &w.peer.note("auto cutoff"))
            .await
            .status(),
        202
    );
    eventually("first attempt", Duration::from_secs(30), || async {
        db.i64("SELECT coalesce(max(total_attempts),0)::bigint FROM post_relay_jobs")
            .await
            >= 1
    })
    .await;
    let shift = |hours: i64| {
        format!("UPDATE post_relay_bodies SET received_at = received_at - interval '{hours} hours', automatic_expires_at = automatic_expires_at - interval '{hours} hours'")
    };
    w.db.exec("ALTER TABLE post_relay_bodies DISABLE TRIGGER post_relay_immutable_body")
        .await;
    w.db.exec(&shift(71)).await;
    w.db.exec("ALTER TABLE post_relay_bodies ENABLE TRIGGER post_relay_immutable_body")
        .await;
    expedite(&w).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        w.db.count("post_relay_jobs").await,
        1,
        "71 h old: still retrying"
    );
    assert_eq!(w.db.count("post_relay_dead_letters").await, 0);
    let expiry_before: String =
        sqlx::query_scalar("SELECT automatic_expires_at::text FROM post_relay_bodies")
            .fetch_one(&w.db.iso.pool)
            .await
            .unwrap();
    w.db.exec("ALTER TABLE post_relay_bodies DISABLE TRIGGER post_relay_immutable_body")
        .await;
    w.db.exec(&shift(2)).await;
    w.db.exec("ALTER TABLE post_relay_bodies ENABLE TRIGGER post_relay_immutable_body")
        .await;
    eventually(
        "73 h old job is cut off into quarantine",
        Duration::from_secs(30),
        || async {
            db.count("post_relay_dead_letters").await == 1 && db.count("post_relay_jobs").await == 0
        },
    )
    .await;
    let (reason, terminal_equals_cutoff): (String, bool) = sqlx::query_as(
        "SELECT d.reason, d.terminal_at = b.automatic_expires_at FROM post_relay_dead_letters d JOIN post_relay_bodies b USING (receipt)",
    )
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(reason, "expired");
    assert!(
        terminal_equals_cutoff,
        "terminal time is the original 72 h cutoff, not the late processing time ({expiry_before})"
    );
    assert_eq!(w.db.count("post_relay_audits").await, 1);
    let audit_expiry_equals: bool = sqlx::query_scalar("SELECT a.expires_at = a.terminal_at + interval '720 hours' AND a.terminal_at = d.terminal_at FROM post_relay_audits a JOIN post_relay_dead_letters d USING (receipt)").fetch_one(&w.db.iso.pool).await.unwrap();
    assert!(audit_expiry_equals);
    let receipt: String = sqlx::query_scalar("SELECT receipt FROM post_relay_dead_letters")
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap();
    let _ = receipt;

    // 30 d: quarantine and the body-free audit stay until their original 30-day expiry, then go.
    let shift_terminal = |hours: i64| {
        format!("UPDATE post_relay_dead_letters SET terminal_at = terminal_at - interval '{hours} hours', expires_at = expires_at - interval '{hours} hours'")
    };
    let shift_audit = |hours: i64| {
        format!("UPDATE post_relay_audits SET terminal_at = terminal_at - interval '{hours} hours', expires_at = expires_at - interval '{hours} hours'")
    };
    let remaining: i64 = w.db.i64("SELECT extract(epoch FROM expires_at - clock_timestamp())::bigint FROM post_relay_dead_letters").await;
    assert!(
        remaining > 29 * 24 * 3600 && remaining <= 30 * 24 * 3600,
        "{remaining}"
    );
    // 29 days 22 hours after the cutoff: everything is still there.
    w.db.exec(&shift_terminal(718)).await;
    w.db.exec(&shift_audit(718)).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        (
            w.db.count("post_relay_bodies").await,
            w.db.count("post_relay_dead_letters").await,
            w.db.count("post_relay_audits").await
        ),
        (1, 1, 1)
    );
    // Past 30 days: body, quarantine and audit are purged by maintenance.
    w.db.exec(&shift_terminal(2)).await;
    w.db.exec(&shift_audit(2)).await;
    eventually("30-day expiry purges", Duration::from_secs(30), || async {
        db.count("post_relay_bodies").await == 0
            && db.count("post_relay_dead_letters").await == 0
            && db.count("post_relay_audits").await == 0
    })
    .await;
    assert!(w.db.i64("SELECT purged FROM post_relay_counters").await >= 1);
    let alerts = evaluate(&w.db).await;
    assert!(
        firing(&alerts, "purge_delay").is_none()
            && firing(&alerts, "reservation_mismatch").is_none(),
        "{alerts:?}"
    );
}

/// Case 25 puts this many bodies into quarantine by SQL; only the last slots go through real delivery.
const PREFILLED: i64 = 1950;
/// Receipt prefix of the pre-filled bodies (real receipts never carry it).
const PREFILL_PREFIX: &str = "c25-prefill-";

/// Writes `PREFILLED` bodies of `a` in the state a permanently failed real delivery leaves behind
/// (body, dead letter, audit; no job, no attempt) and moves every reservation with them, in ONE
/// transaction. `a` must not have any body yet.
async fn prefill_quarantine(w: &World, a: &Linked) {
    let mut tx = w.db.iso.pool.begin().await.unwrap();
    // Like the production writers: hold the global quota row, so no consistency check runs in between.
    sqlx::query("SELECT singleton FROM post_relay_quota WHERE singleton FOR UPDATE")
        .execute(&mut *tx)
        .await
        .unwrap();
    // The first admission of a Profile creates its quota row; same values as `admission_quota`.
    sqlx::query("WITH created AS (INSERT INTO post_relay_profile_quota(profile_id,owner_account_id,delivery_state,delivery_rows,delivery_bytes,unlinked_rows,token_at,touched_at) SELECT profile_id,owner_account_id,true,1,512,0,now(),now() FROM profile_links WHERE id=$1 ON CONFLICT (profile_id) DO NOTHING RETURNING 1) UPDATE post_relay_quota SET delivery_rows=delivery_rows+(SELECT count(*) FROM created), delivery_bytes=delivery_bytes+512*(SELECT count(*) FROM created) WHERE singleton")
        .bind(&a.link_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO post_relay_link_usage(link_id,profile_id) SELECT id,profile_id FROM profile_links WHERE id=$1 ON CONFLICT DO NOTHING")
        .bind(&a.link_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    // `note` has no public addressee, so the real admission stores it as private.
    sqlx::query("INSERT INTO post_relay_bodies(receipt,profile_id,link_id,generation,origin,received_at,automatic_expires_at,envelope,logical_bytes,audience_private) SELECT $2::text||n,l.profile_id,l.id,l.generation,l.origin,now(),now()+interval '72 hours',e.bytes,octet_length(e.bytes)+4096,true FROM profile_links l CROSS JOIN (SELECT convert_to(repeat('x',2048),'UTF8') AS bytes) e CROSS JOIN generate_series(1,$3::bigint) n WHERE l.id=$1")
        .bind(&a.link_id)
        .bind(PREFILL_PREFIX)
        .bind(PREFILLED)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO post_relay_dead_letters(receipt,terminal_at,expires_at,reason) SELECT receipt,now(),now()+interval '720 hours','permanent' FROM post_relay_bodies WHERE link_id=$1")
        .bind(&a.link_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO post_relay_audits(receipt,profile_id,link_id,reason,total_attempts,first_attempt_at,last_attempt_at,last_status,terminal_at,expires_at) SELECT b.receipt,b.profile_id,b.link_id,d.reason,1,d.terminal_at,d.terminal_at,400,d.terminal_at,d.expires_at FROM post_relay_bodies b JOIN post_relay_dead_letters d USING (receipt) WHERE b.link_id=$1")
        .bind(&a.link_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    const FILLED: &str = "WITH f AS (SELECT count(*) AS n, sum(logical_bytes)::bigint AS bytes FROM post_relay_bodies WHERE link_id=$1)";
    // A quarantined body keeps one delivery row of 1024 bytes (its audit).
    for update in [
        "UPDATE post_relay_profile_quota q SET body_count=q.body_count+f.n, body_bytes=q.body_bytes+f.bytes, delivery_rows=q.delivery_rows+f.n, delivery_bytes=q.delivery_bytes+1024*f.n FROM f, profile_links l WHERE l.id=$1 AND q.profile_id=l.profile_id",
        "UPDATE post_relay_quota q SET body_count=q.body_count+f.n, body_bytes=q.body_bytes+f.bytes, delivery_rows=q.delivery_rows+f.n, delivery_bytes=q.delivery_bytes+1024*f.n FROM f WHERE q.singleton",
        "UPDATE post_relay_link_usage u SET body_count=u.body_count+f.n, body_bytes=u.body_bytes+f.bytes FROM f WHERE u.link_id=$1",
        "UPDATE post_relay_counters c SET permanent=c.permanent+f.n FROM f WHERE c.singleton",
    ] {
        let done = sqlx::query(&format!("{FILLED} {update}"))
            .bind(&a.link_id)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1, "{update}");
    }
    tx.commit().await.unwrap();
}

/// `n` quarantined bodies of `a`, no job, and every reservation equal to reality.
async fn assert_quarantine_accounted(w: &World, a: &Linked, n: i64) {
    let db = &w.db;
    let p = a.profile_id;
    assert_eq!(
        (
            db.i64(&format!("SELECT count(*) FROM post_relay_bodies WHERE profile_id={p}")).await,
            db.i64(&format!("SELECT count(*) FROM post_relay_dead_letters d JOIN post_relay_bodies b USING (receipt) WHERE b.profile_id={p}")).await,
            db.i64(&format!("SELECT count(*) FROM post_relay_audits WHERE profile_id={p}")).await,
            db.count("post_relay_jobs").await,
        ),
        (n, n, n, 0),
        "bodies, dead letters, audits, jobs"
    );
    let (count, bytes): (i64, i64) = sqlx::query_as(
        "SELECT body_count, body_bytes FROM post_relay_profile_quota WHERE profile_id=$1",
    )
    .bind(p)
    .fetch_one(&db.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        (count, bytes),
        (
            n,
            db.i64(&format!(
                "SELECT sum(logical_bytes)::bigint FROM post_relay_bodies WHERE profile_id={p}"
            ))
            .await
        ),
        "Profile reservation equals reality"
    );
    assert_eq!(
        db.i64("SELECT body_count FROM post_relay_quota").await,
        db.count("post_relay_bodies").await,
        "global reservation equals reality"
    );
    let usage: (i64, i64) =
        sqlx::query_as("SELECT body_count, body_bytes FROM post_relay_link_usage WHERE link_id=$1")
            .bind(&a.link_id)
            .fetch_one(&db.iso.pool)
            .await
            .unwrap();
    let link_bodies: (i64, i64) = sqlx::query_as(
        "SELECT count(*), sum(logical_bytes)::bigint FROM post_relay_bodies WHERE link_id=$1",
    )
    .bind(&a.link_id)
    .fetch_one(&db.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        usage, link_bodies,
        "link usage equals the bodies of the link"
    );
    let alerts = evaluate(db).await;
    assert!(
        firing(&alerts, "reservation_mismatch").is_none()
            && firing(&alerts, "reservation_flag_inconsistent").is_none(),
        "{alerts:?}"
    );
}

/// Every receipt has its body, dead letter and audit, and they agree row by row; `real` of them come
/// from real deliveries.
async fn assert_quarantine_rows_correspond(w: &World, a: &Linked, real: i64) {
    let db = &w.db;
    assert_eq!(
        db.i64("SELECT count(*) FROM (\
            (SELECT receipt FROM post_relay_bodies EXCEPT SELECT receipt FROM post_relay_dead_letters) \
            UNION ALL (SELECT receipt FROM post_relay_dead_letters EXCEPT SELECT receipt FROM post_relay_bodies) \
            UNION ALL (SELECT receipt FROM post_relay_bodies EXCEPT SELECT receipt FROM post_relay_audits) \
            UNION ALL (SELECT receipt FROM post_relay_audits EXCEPT SELECT receipt FROM post_relay_bodies)) x")
        .await,
        0,
        "bodies, dead letters and audits have the same receipts"
    );
    let disagreeing: i64 = sqlx::query_scalar("SELECT count(*) FROM post_relay_bodies b JOIN post_relay_dead_letters d USING (receipt) JOIN post_relay_audits au USING (receipt) WHERE NOT (au.profile_id=b.profile_id AND au.link_id=b.link_id AND au.reason='permanent' AND d.reason='permanent' AND au.terminal_at=d.terminal_at AND au.expires_at=au.terminal_at+interval '720 hours' AND d.expires_at=d.terminal_at+interval '720 hours' AND b.link_id=$1 AND b.generation=(SELECT generation FROM profile_links WHERE id=$1) AND NOT EXISTS(SELECT 1 FROM post_relay_jobs j WHERE j.receipt=b.receipt))")
        .bind(&a.link_id)
        .fetch_one(&db.iso.pool)
        .await
        .unwrap();
    assert_eq!(disagreeing, 0, "rows of one receipt agree");
    let (prefilled, others): (i64, i64) = sqlx::query_as("SELECT count(*) FILTER (WHERE starts_with(receipt,$1)), count(*) FILTER (WHERE NOT starts_with(receipt,$1)) FROM post_relay_bodies")
        .bind(PREFILL_PREFIX)
        .fetch_one(&db.iso.pool)
        .await
        .unwrap();
    assert_eq!((prefilled, others), (PREFILLED, real), "pre-filled, real");
}

/// The columns a pre-filled and a really delivered quarantined body must share.
type RowShape = (String, String, String, i64, String, String, i64, String);

async fn quarantine_row_shape(w: &World, prefilled: bool) -> RowShape {
    sqlx::query_as("SELECT d.reason, (d.expires_at-d.terminal_at)::text, au.reason, au.total_attempts, (au.expires_at-au.terminal_at)::text, b.link_id, b.generation, b.origin::text FROM post_relay_bodies b JOIN post_relay_dead_letters d USING (receipt) JOIN post_relay_audits au USING (receipt) WHERE starts_with(b.receipt,$1)=$2 ORDER BY b.seq LIMIT 1")
        .bind(PREFILL_PREFIX)
        .bind(prefilled)
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case25_full_quarantine_rejects_new_admission_but_keeps_accepted_bodies() {
    let w = World::setup().await;
    let a = w.linked("c25a", 0).await;
    let other = w.linked("c25b", 1).await;
    w.receiver.set_default(Behavior::Status(400));
    // Fill one Profile's protected quarantine to its 2000-body limit: 1950 by SQL, the last 50 with
    // real permanent failures.
    prefill_quarantine(&w, &a).await;
    assert_quarantine_accounted(&w, &a, PREFILLED).await;
    assert_quarantine_rows_correspond(&w, &a, 0).await;
    let db = &w.db;
    // Race for the last 50 slots from two processes: the reservation is never over-granted.
    let mut second_config: Config = w.config.clone();
    second_config.port = None;
    second_config.worker_id = 2;
    let second = Emumet::start(&second_config).await;
    let race = vec![
        (w.server.base.clone(), a.profile.clone()),
        (second.base.clone(), a.profile.clone()),
    ];
    let (ok, limited, odd, _) = burst(&w, &race, 100).await;
    assert_eq!(odd, 0);
    assert_eq!(ok + limited, 200);
    assert!(
        (1..=50).contains(&ok),
        "only the 50 free slots may be granted, got {ok}"
    );
    eventually("the raced bodies are quarantined too", Duration::from_secs(180), || async {
        db.i64(&format!("SELECT count(*) FROM post_relay_dead_letters d JOIN post_relay_bodies b USING (receipt) WHERE b.profile_id={}", a.profile_id)).await == PREFILLED + ok as i64
    })
    .await;
    let filled = PREFILLED + ok as i64;
    let (n, q) = (
        w.db.i64(&format!(
            "SELECT count(*) FROM post_relay_bodies WHERE profile_id={}",
            a.profile_id
        ))
        .await,
        w.db.i64(&format!(
            "SELECT body_count FROM post_relay_profile_quota WHERE profile_id={}",
            a.profile_id
        ))
        .await,
    );
    assert_eq!((n, q), (filled, filled));
    if ok < 50 {
        let (more, _, _, _) = burst(&w, &race, 20).await;
        let _ = more;
    }
    while w
        .db
        .i64(&format!(
            "SELECT count(*) FROM post_relay_bodies WHERE profile_id={}",
            a.profile_id
        ))
        .await
        < 2000
    {
        let r = w
            .peer
            .deliver_json(&w.server, &a.profile, &w.peer.note("fill"))
            .await;
        if r.status() != 202 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    eventually("2000 are quarantined", Duration::from_secs(180), || async {
        db.count("post_relay_dead_letters").await == 2000
    })
    .await;
    assert_quarantine_accounted(&w, &a, 2000).await;
    assert_quarantine_rows_correspond(&w, &a, 2000 - PREFILLED).await;
    assert_eq!(
        quarantine_row_shape(&w, true).await,
        quarantine_row_shape(&w, false).await,
        "pre-filled rows have the shape of really delivered ones"
    );
    let r = w
        .peer
        .deliver_json(&w.server, &a.profile, &w.peer.note("one too many"))
        .await;
    assert_eq!(
        r.status(),
        429,
        "a full protected quarantine rejects new admission for that Profile"
    );
    assert!(r.headers().get("retry-after").is_some());
    let alerts = evaluate(&w.db).await;
    assert_eq!(
        firing(&alerts, "quota_profile_body_count").map(|x| x.severity),
        Some("critical".to_string())
    );
    // Nothing is discarded automatically, however long maintenance runs.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        w.db.i64(&format!(
            "SELECT count(*) FROM post_relay_bodies WHERE profile_id={}",
            a.profile_id
        ))
        .await,
        2000
    );
    assert_eq!(w.db.count("post_relay_dead_letters").await, 2000);
    // Another Profile is unaffected.
    w.receiver.set_default(Behavior::Accept);
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &other.profile, &w.peer.note("independent"))
            .await
            .status(),
        202
    );
    w.receiver.wait_accepted(1, Duration::from_secs(30)).await;
    // The quarantine expiry (not capacity pressure) is what frees space: inject 30 days + 1 h.
    w.db.exec("UPDATE post_relay_dead_letters SET terminal_at = terminal_at - interval '721 hours', expires_at = expires_at - interval '721 hours'").await;
    w.db.exec("UPDATE post_relay_audits SET terminal_at = terminal_at - interval '721 hours', expires_at = expires_at - interval '721 hours'").await;
    eventually(
        "expiry frees the Profile",
        Duration::from_secs(120),
        || async { db.count("post_relay_bodies").await == 0 },
    )
    .await;
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &a.profile, &w.peer.note("space again"))
            .await
            .status(),
        202
    );
}

async fn relay_row_counts(w: &World) -> Vec<(String, i64)> {
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT table_name::text FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'post_relay_%' ORDER BY 1")
            .fetch_all(&w.db.iso.pool)
            .await
            .unwrap();
    let mut out = vec![];
    for t in tables {
        out.push((t.clone(), w.db.count(&t).await));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case22_success_and_cancel_leave_no_job_attempt_or_terminal_rows() {
    let w = World::setup().await;
    let a = w.linked("c22", 0).await;
    let db = &w.db;
    // One delivery first: the per-Profile quota and per-origin schedule rows are created lazily and are
    // bounded by the number of Profiles/origins, not by deliveries.
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &a.profile, &w.peer.note("warm up"))
            .await
            .status(),
        202
    );
    w.receiver.wait_accepted(1, Duration::from_secs(30)).await;
    w.receipts_gone().await;
    let baseline = relay_row_counts(&w).await;
    let counters_before = db.i64("SELECT succeeded FROM post_relay_counters").await;
    for i in 0..25 {
        assert_eq!(
            w.peer
                .deliver_json(&w.server, &a.profile, &w.peer.note(&format!("ok {i}")))
                .await
                .status(),
            202
        );
    }
    w.receiver.wait_accepted(26, Duration::from_secs(60)).await;
    w.receipts_gone().await;
    eventually("success counter", Duration::from_secs(30), || async {
        db.i64("SELECT succeeded FROM post_relay_counters").await == counters_before + 25
    })
    .await;
    // Live relation rows do not grow with the number of successes; only the fixed counter moved.
    let after = relay_row_counts(&w).await;
    assert_eq!(
        baseline, after,
        "25 successes added no per-delivery row anywhere"
    );

    // Cancellation (unlink while a body is still being retried) leaves nothing either.
    w.receiver.set_default(Behavior::Status(503));
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &a.profile, &w.peer.note("to be cancelled"))
            .await
            .status(),
        202
    );
    eventually("retrying", Duration::from_secs(30), || async {
        db.i64("SELECT coalesce(max(total_attempts),0)::bigint FROM post_relay_jobs")
            .await
            >= 1
    })
    .await;
    let cancelled_before = db.i64("SELECT cancelled FROM post_relay_counters").await;
    let (status, _) = w.server.unlink(&a.user.jwt, &a.profile, &a.link_id).await;
    assert!(status == 200 || status == 204, "{status}");
    eventually("cancelled", Duration::from_secs(30), || async {
        db.count("post_relay_jobs").await == 0
            && db.count("post_relay_bodies").await == 0
            && db.i64("SELECT cancelled FROM post_relay_counters").await == cancelled_before + 1
    })
    .await;
    assert_eq!(
        (
            db.count("post_relay_dead_letters").await,
            db.count("post_relay_audits").await
        ),
        (0, 0)
    );
    for (table, rows) in relay_row_counts(&w).await {
        if let Some((_, base)) = baseline.iter().find(|(t, _)| *t == table) {
            assert!(
                rows <= *base + 1,
                "{table}: {rows} rows after a cancellation (baseline {base})"
            );
        }
    }
}
