//! U1 link consent against the REAL Hydra v2.3.0 / Kratos / Keto stack (cases 40-43): the
//! consent flow through the browser-style redirects, fault injection at the commit and accept
//! stops, re-consent without a Hydra revocation, and the private (c2) gate of the relay.
//! The Emumet that is faulted is a second instance on the same database whose Hydra admin URL is a
//! fault-injecting proxy in front of the real Hydra; Hydra itself is stopped for real in S1.
use super::db::eventually;
use super::emumet::Emumet;
use super::hydra_proxy::{Fault, HydraProxy};
use super::ory::{self, LinkFlow, LinkTokens};
use super::receiver::Behavior;
use super::stack::*;
use super::world::*;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn short() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..8].to_string()
}

async fn text(w: &World, sql: &str, bind: &str) -> String {
    sqlx::query_scalar(sql)
        .bind(bind)
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// (links, audits, committed attempts, verified attempts) of one client.
async fn tally(w: &World, client_id: &str) -> (i64, i64, i64, i64) {
    let one = |sql: &'static str| {
        let pool = w.db.iso.pool.clone();
        let client = client_id.to_string();
        async move {
            sqlx::query_scalar::<_, i64>(sql)
                .bind(client)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    (
        one("SELECT count(*) FROM profile_links WHERE client_id = $1").await,
        one("SELECT count(*) FROM link_audits a JOIN profile_links l ON l.id = a.link_id WHERE l.client_id = $1 AND a.kind = 'link_consented'").await,
        one("SELECT count(*) FROM link_consent_attempts WHERE client_id = $1 AND state = 'committed'").await,
        one("SELECT count(*) FROM link_consent_attempts WHERE client_id = $1 AND state = 'verified'").await,
    )
}

/// A whole consent of `profile` for the client of `origin` at `emumet`, with the tokens.
async fn consent_tokens(
    emumet: &str,
    email: &str,
    profile: &str,
    origin: &str,
    include_private: bool,
) -> (LinkTokens, Value, String) {
    let mut flow = LinkFlow::start(email, origin).await;
    let (status, screen) = flow.get(emumet).await;
    assert_eq!(status, 200, "{screen}");
    let choice = LinkFlow::choice(&screen, profile).expect("the Profile is selectable");
    let selection = flow.selection(
        &choice,
        &format!("t1-submission-{}", short()),
        include_private,
    );
    let (status, body) = flow.post(emumet, &selection).await;
    assert_eq!(status, 200, "{body}");
    let tokens = flow.finish(body["redirect_to"].as_str().unwrap()).await;
    (tokens, body, flow.client_id.clone())
}

async fn hydra_ready() {
    wait_http(
        &format!("{HYDRA_ADMIN}/health/ready"),
        "Hydra admin",
        Duration::from_secs(90),
    )
    .await;
    wait_http(
        &format!("{HYDRA_PUBLIC}/health/ready"),
        "Hydra public",
        Duration::from_secs(90),
    )
    .await;
}

/// Restarts Hydra when the test ends, so that a failing assertion cannot leave the stack down.
struct RestartHydra;
impl Drop for RestartHydra {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args([
                "compose",
                "-p",
                COMPOSE_PROJECT,
                "-f",
                &compose_file(),
                "start",
                "hydra",
            ])
            .output();
    }
}

/// link, issued grant and generation of one client: these never change once committed.
async fn identity(w: &World, client_id: &str) -> String {
    text(
        w,
        "SELECT concat_ws('|', a.link_id, a.new_grant_id, l.grant_id, l.grant_seq::text) \
           FROM link_consent_attempts a JOIN profile_links l ON l.id = a.link_id WHERE a.client_id = $1",
        client_id,
    )
    .await
}

/// The identity plus the stored state and verifier of the attempt.
async fn stored(w: &World, client_id: &str) -> String {
    let rest = text(
        w,
        "SELECT concat_ws('|', state, coalesce(redirect_to, '')) FROM link_consent_attempts WHERE client_id = $1",
        client_id,
    )
    .await;
    format!("{}|{rest}", identity(w, client_id).await)
}

async fn wait_for(path: &std::path::Path) {
    let started = Instant::now();
    while !path.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "stop point never reached: {path:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A POST that is answered in the background; `None` when no HTTP answer ever arrives.
fn spawn_post(
    emumet: &str,
    cookie: String,
    body: Value,
) -> tokio::task::JoinHandle<Option<(u16, Value)>> {
    let url = format!("{emumet}/oauth2/consent/link");
    tokio::spawn(async move {
        let response = reqwest::Client::builder()
            .timeout(Duration::from_secs(90))
            .build()
            .unwrap()
            .post(url)
            .header("cookie", cookie)
            .json(&body)
            .send()
            .await
            .ok()?;
        let status = response.status().as_u16();
        Some((status, response.json().await.unwrap_or_default()))
    })
}

/// LC-05 / LC-07: stops at the commit and at the accept, with the real Hydra behind the proxy.
/// Every scenario records (links, audits, committed, verified attempts) and the accept PUTs that
/// reached the proxy and Hydra; the business change happens once per challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case40_fault_injection_at_the_commit_and_accept_stops_with_the_real_hydra() {
    let w = World::setup().await;
    let proxy = HydraProxy::start().await;
    let mut config = w.config.clone();
    config.port = None;
    config.worker_id = 2;
    config.sender = false;
    config.hydra_admin = Some(proxy.url.clone());
    let faulted = Emumet::start(&config).await;
    let emumet = faulted.base.clone();

    let user = w.user("c40").await;
    let (_, profile) = w
        .server
        .create_account(&user.jwt, &format!("t1_c40_{}", short()))
        .await;
    let record = |name: &str, status: u16, t: (i64, i64, i64, i64), proxy: &HydraProxy| {
        eprintln!(
            "[LC-05] {name}: status={status} links={} audits={} committed={} verified={} accept_seen={} accept_forwarded={}",
            t.0, t.1, t.2, t.3, proxy.seen(), proxy.forwarded()
        );
    };

    // ---- S1: Hydra stopped for real before the commit -----------------------------------
    {
        let _restart = RestartHydra;
        let mut flow = LinkFlow::start(&user.email, &home(0)).await;
        let (_, screen) = flow.get(&emumet).await;
        let choice = LinkFlow::choice(&screen, &profile).unwrap();
        let selection = flow.selection(&choice, "t1-s1-0001", true);
        compose(&["stop", "hydra"]);
        let (status, _) = flow.post(&emumet, &selection).await;
        let t = tally(&w, &flow.client_id).await;
        record("S1 hydra stopped before the commit", status, t, &proxy);
        assert!(status >= 500, "{status}");
        assert_eq!(t, (0, 0, 0, 0), "nothing was written");
        assert_eq!(proxy.seen(), 0);
        compose(&["start", "hydra"]);
        hydra_ready().await;
        let mut status = 0;
        let mut body = json!(null);
        for _ in 0..5 {
            (status, body) = flow.post(&emumet, &selection).await;
            if status == 200 {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert_eq!(status, 200, "{body}");
        let tokens = flow.finish(body["redirect_to"].as_str().unwrap()).await;
        let t = tally(&w, &flow.client_id).await;
        record("S1 after the restart", status, t, &proxy);
        assert_eq!(t, (1, 1, 0, 1));
        assert_eq!(proxy.seen(), 1);
        assert_eq!(
            tokens.grant_id(),
            text(
                &w,
                "SELECT grant_id FROM profile_links WHERE client_id = $1",
                &flow.client_id
            )
            .await
        );
    }

    // ---- S2: committed, the accept never reaches Hydra ---------------------------------
    let mut flow = LinkFlow::start(&user.email, &home(1)).await;
    let (_, screen) = flow.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow.selection(&choice, "t1-s2-0001", true);
    let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
    proxy.set(Fault::FailBefore);
    let (status, _) = flow.post(&emumet, &selection).await;
    let t = tally(&w, &flow.client_id).await;
    record("S2 commit then accept lost before Hydra", status, t, &proxy);
    assert!(status >= 500);
    assert_eq!(t, (1, 1, 1, 0));
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (1, 0)
    );
    proxy.set(Fault::Pass);
    let (status, body) = flow.post(&emumet, &selection).await;
    assert_eq!(status, 200, "{body}");
    let tokens = flow.finish(body["redirect_to"].as_str().unwrap()).await;
    let t = tally(&w, &flow.client_id).await;
    record("S2 retried", status, t, &proxy);
    assert_eq!(t, (1, 1, 0, 1), "one business change");
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (2, 1)
    );
    assert_eq!(
        tokens.grant_id(),
        text(
            &w,
            "SELECT grant_id FROM profile_links WHERE client_id = $1",
            &flow.client_id
        )
        .await
    );

    // ---- S3: Hydra accepted, the answer is lost ----------------------------------------
    let mut flow = LinkFlow::start(&user.email, &home(2)).await;
    let (_, screen) = flow.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow.selection(&choice, "t1-s3-0001", true);
    let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
    proxy.set(Fault::DropResponse);
    let (status, _) = flow.post(&emumet, &selection).await;
    let t = tally(&w, &flow.client_id).await;
    record(
        "S3 accept processed by Hydra, answer lost",
        status,
        t,
        &proxy,
    );
    assert!(status >= 500);
    assert_eq!(t, (1, 1, 1, 0), "still committed: no verifier was stored");
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (1, 1)
    );
    proxy.set(Fault::Pass);
    let (status, body) = flow.post(&emumet, &selection).await;
    assert_eq!(
        status, 200,
        "the real Hydra answers the repeated accept: {body}"
    );
    let tokens = flow.finish(body["redirect_to"].as_str().unwrap()).await;
    let t = tally(&w, &flow.client_id).await;
    record("S3 retried", status, t, &proxy);
    assert_eq!(t, (1, 1, 0, 1));
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (2, 2)
    );
    assert_eq!(
        tokens.grant_id(),
        text(
            &w,
            "SELECT grant_id FROM profile_links WHERE client_id = $1",
            &flow.client_id
        )
        .await
    );

    // ---- S4: a late answer beyond the client timeout; no DB connection is held meanwhile
    let flow = LinkFlow::start(&user.email, &home(3)).await;
    let (_, screen) = flow.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow.selection(&choice, "t1-s4-0001", true);
    let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
    proxy.set(Fault::Delay(Duration::from_secs(14)));
    let started = Instant::now();
    let post = {
        let emumet = emumet.clone();
        let selection = selection.clone();
        let session = flow.cookie();
        tokio::spawn(async move {
            let response = reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .unwrap()
                .post(format!("{emumet}/oauth2/consent/link"))
                .header("cookie", session)
                .json(&selection)
                .send()
                .await
                .unwrap();
            (response.status().as_u16(), started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_secs(4)).await;
    let open: Vec<(i32, String, f64, String)> = sqlx::query_as(
        "SELECT pid, coalesce(state, ''), coalesce(extract(epoch FROM now() - xact_start), 0)::float8, left(coalesce(query, ''), 90) \
           FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() \
            AND (state LIKE 'idle in transaction%' OR now() - xact_start > interval '2 seconds')",
    )
    .fetch_all(&w.db.iso.pool)
    .await
    .unwrap();
    // The consent path touches these tables; a connection of it that sat in a transaction while
    // Hydra was slow would show one of them as its last statement.
    let waiting_in_transaction = open
        .iter()
        .filter(|(_, _, _, q)| {
            q.contains("link_consent") || q.contains("profile_links") || q.contains("link_audits")
        })
        .count();
    eprintln!("[LC-05] S4 open transactions during the wait: {open:?}");
    let (status, elapsed) = post.await.unwrap();
    let t = tally(&w, &flow.client_id).await;
    eprintln!(
        "[LC-05] S4 timeout: status={status} answered_after={:.1}s (client timeout 10s, proxy delay 14s) \
         db_connections_in_a_transaction_during_the_wait={waiting_in_transaction}",
        elapsed.as_secs_f64()
    );
    record("S4 late answer", status, t, &proxy);
    assert!(status >= 500);
    assert!(
        (Duration::from_secs(9)..Duration::from_secs(13)).contains(&elapsed),
        "{elapsed:?}"
    );
    assert_eq!(
        waiting_in_transaction, 0,
        "no DB connection is held during the Hydra call"
    );
    assert_eq!(t, (1, 1, 1, 0));
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (1, 1)
    );
    proxy.set(Fault::Pass);
    let (status, body) = flow.post(&emumet, &selection).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(tally(&w, &flow.client_id).await, (1, 1, 0, 1));

    // ---- S5: verifier stored, the browser lost the answer ------------------------------
    let (_, screen_resume) = flow.get(&emumet).await;
    assert_eq!(screen_resume["type"], "link_consent_committed");
    let mut flow5 = LinkFlow::start(&user.email, &home(4)).await;
    let (_, screen) = flow5.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow5.selection(&choice, "t1-s5-0001", true);
    let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
    let (status, first) = flow5.post(&emumet, &selection).await;
    assert_eq!(status, 200);
    let (status, again) = flow5.post(&emumet, &selection).await;
    assert_eq!(
        (status, &again),
        (200, &first),
        "the stored answer is repeated"
    );
    let (_, view) = flow5.get(&emumet).await;
    assert_eq!(view["type"], "link_consent_committed");
    let (status, resumed) = flow5
        .post(
            &emumet,
            &json!({"consent_challenge": flow5.challenge, "resume_token": view["resume_token"]}),
        )
        .await;
    assert_eq!((status, &resumed), (200, &first));
    let t = tally(&w, &flow5.client_id).await;
    record(
        "S5 stored answer repeated (resend, resume)",
        status,
        t,
        &proxy,
    );
    assert_eq!(t, (1, 1, 0, 1));
    assert_eq!(
        (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
        (1, 1),
        "Hydra is called once for the three answers"
    );
    let tokens = flow5.finish(first["redirect_to"].as_str().unwrap()).await;
    assert!(!tokens.grant_id().is_empty());

    // ---- S6: another service moves the collection after the commit ----------------------
    let mut flow6 = LinkFlow::start(&user.email, &home(5)).await;
    let (_, screen) = flow6.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow6.selection(&choice, "t1-s6-0001", true);
    let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
    proxy.set(Fault::FailBefore);
    let (status, _) = flow6.post(&emumet, &selection).await;
    assert!(status >= 500);
    proxy.set(Fault::Pass);
    let (moved, _, _) = consent_tokens(&emumet, &user.email, &profile, &home(6), true).await;
    assert!(!moved.grant_id().is_empty());
    let holder: String = text(
        &w,
        "SELECT client_id FROM profile_links WHERE profile_id = (SELECT id FROM profiles WHERE nanoid = $1) AND perm_collection AND state = 'active'",
        &profile,
    )
    .await;
    assert_eq!(
        holder,
        ory::client_id_of(&home(6)).await,
        "the later service holds the collection"
    );
    let (status, body) = flow6.post(&emumet, &selection).await;
    assert_eq!(
        status, 200,
        "a later move is not a conflict of this consent: {body}"
    );
    let t = tally(&w, &flow6.client_id).await;
    record(
        "S6 collection moved by another service after the commit",
        status,
        t,
        &proxy,
    );
    assert_eq!(t, (1, 1, 0, 1));
    assert_eq!(
        proxy.forwarded() - forwarded0,
        2,
        "this consent's accept plus the other service's accept"
    );
    let _ = seen0;
    let tokens = flow6.finish(body["redirect_to"].as_str().unwrap()).await;
    assert!(!tokens.grant_id().is_empty());

    // ---- S7: the challenge expires at the real Hydra (ttl.login_consent_request = 60s) --
    let flow7 = LinkFlow::start(&user.email, &home(7)).await;
    let started7 = Instant::now();
    let (_, screen) = flow7.get(&emumet).await;
    let choice = LinkFlow::choice(&screen, &profile).unwrap();
    let selection = flow7.selection(&choice, "t1-s7-0001", true);
    proxy.set(Fault::FailBefore);
    let (status, _) = flow7.post(&emumet, &selection).await;
    assert!(status >= 500);
    // A second challenge that was shown but never committed.
    let flow7c = LinkFlow::start(&user.email, "https://93.184.216.99").await;
    let (_, screen_c) = flow7c.get(&emumet).await;
    let choice_c = LinkFlow::choice(&screen_c, &profile).unwrap();
    let selection_c = flow7c.selection(&choice_c, "t1-s7c-0001", true);
    proxy.set(Fault::Pass);
    let wait = Duration::from_secs(66).saturating_sub(started7.elapsed());
    tokio::time::sleep(wait).await;

    let (status, body) = flow7.post(&emumet, &selection).await;
    let t = tally(&w, &flow7.client_id).await;
    record(
        "S7 committed, then the challenge expired",
        status,
        t,
        &proxy,
    );
    assert_eq!(
        (status, body["code"].as_str()),
        (410, Some("consent_restart_required")),
        "{body}"
    );
    assert_eq!(body["return_origin"], home(7));
    assert_eq!(
        t,
        (1, 1, 1, 0),
        "the business change stays, nothing is rolled back"
    );

    let (status, body) = flow7c.get(&emumet).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (410, Some("consent_expired")),
        "{body}"
    );
    assert_eq!(body["return_origin"], "https://93.184.216.99");
    let (status, body) = flow7c.post(&emumet, &selection_c).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (410, Some("consent_expired")),
        "{body}"
    );
    let t = tally(&w, &flow7c.client_id).await;
    record(
        "S7 shown but never committed, then expired",
        status,
        t,
        &proxy,
    );
    assert_eq!(t, (0, 0, 0, 0));

    // ---- Stop-point instance: a third Emumet on the same database whose accept path stops at the
    // test-mode stop points (EMUMET_TEST_LINK_CONSENT_STOPS) --------------------------------------
    let stops = super::emumet::working_dir();
    let stops_dir = stops.path().to_path_buf();
    let arm = |point: &str| std::fs::write(stops_dir.join(format!("{point}.arm")), b"").unwrap();
    let go = |point: &str| std::fs::write(stops_dir.join(format!("{point}.go")), b"").unwrap();
    let reached = |point: &str| stops_dir.join(format!("{point}.reached"));
    let mut stop_config = config.clone().env(
        "EMUMET_TEST_LINK_CONSENT_STOPS",
        stops_dir.to_str().unwrap(),
    );
    stop_config.worker_id = 3;
    let mut stopper = Emumet::start(&stop_config).await;
    let stopper_port: u16 = stopper.address.rsplit(':').next().unwrap().parse().unwrap();
    let stopper_url = stopper.base.clone();

    // ---- S4b: the old processing fails only after its lease ran out and a newer one succeeded ---
    {
        let mut flow = LinkFlow::start(&user.email, &home(8)).await;
        let (_, screen) = flow.get(&stopper_url).await;
        let choice = LinkFlow::choice(&screen, &profile).unwrap();
        let selection = flow.selection(&choice, "t1-s4b-0001", true);
        let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
        proxy.set(Fault::DropResponse);
        arm("before_release_after_failure");
        let old = spawn_post(&stopper_url, flow.cookie(), selection.clone());
        wait_for(&reached("before_release_after_failure")).await;
        proxy.set(Fault::Pass);
        let t = tally(&w, &flow.client_id).await;
        assert_eq!(t, (1, 1, 1, 0), "the old processing failed, nothing stored");
        // Its lease is still held: the same submission is told to wait.
        let (status, body) = flow.post(&stopper_url, &selection).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (409, Some("consent_in_progress")),
            "{body}"
        );
        let mut newer = (0, json!(null));
        for _ in 0..90 {
            newer = flow.post(&stopper_url, &selection).await;
            if newer.0 != 409 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert_eq!(newer.0, 200, "after the lease ran out: {}", newer.1);
        let before = stored(&w, &flow.client_id).await;
        let t = tally(&w, &flow.client_id).await;
        record("S4b newer processing succeeded", newer.0, t, &proxy);
        assert_eq!(t, (1, 1, 0, 1));
        go("before_release_after_failure");
        let (old_status, _) = old.await.unwrap().expect("the old request is answered");
        let t = tally(&w, &flow.client_id).await;
        record("S4b old failure arrived late", old_status, t, &proxy);
        assert!(old_status >= 500, "{old_status}");
        assert_eq!(
            stored(&w, &flow.client_id).await,
            before,
            "verified, redirect_to, grant and link are unchanged by the late failure"
        );
        assert_eq!(t, (1, 1, 0, 1));
        assert_eq!(
            (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
            (2, 2),
            "the old accept and the newer accept"
        );
        let (status, again) = flow.post(&stopper_url, &selection).await;
        assert_eq!((status, &again), (200, &newer.1), "the stored answer");
        let tokens = flow.finish(newer.1["redirect_to"].as_str().unwrap()).await;
        assert_eq!(
            tokens.grant_id(),
            text(
                &w,
                "SELECT grant_id FROM profile_links WHERE client_id = $1",
                &flow.client_id
            )
            .await
        );
    }

    // ---- S5k: the process dies after the commit / after the verifier was stored, before the HTTP
    // answer; the restarted process answers the same submission and the resume the same way -----
    for (n, point) in [
        (9u8, "after_commit_before_accept"),
        (10, "after_verifier_stored"),
    ] {
        let mut flow = LinkFlow::start(&user.email, &home(n)).await;
        let (_, screen) = flow.get(&stopper_url).await;
        let choice = LinkFlow::choice(&screen, &profile).unwrap();
        let selection = flow.selection(&choice, &format!("t1-s5k-{n}"), true);
        proxy.set(Fault::Pass);
        let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
        arm(point);
        let first = spawn_post(&stopper_url, flow.cookie(), selection.clone());
        wait_for(&reached(point)).await;
        let t = tally(&w, &flow.client_id).await;
        let stored_before = stored(&w, &flow.client_id).await;
        let identity_before = identity(&w, &flow.client_id).await;
        if point == "after_commit_before_accept" {
            assert_eq!(t, (1, 1, 1, 0), "committed, no accept yet");
            assert_eq!(proxy.seen() - seen0, 0);
        } else {
            assert_eq!(t, (1, 1, 0, 1), "the verifier is stored");
            assert_eq!(
                (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
                (1, 1)
            );
        }
        stopper.kill().await;
        assert!(
            first.await.unwrap().is_none(),
            "the killed process sent no HTTP answer"
        );
        let mut restarted = stop_config.clone();
        restarted.port = Some(stopper_port);
        stopper = Emumet::start(&restarted).await;
        let (status, answer) = flow.post(&stopper_url, &selection).await;
        assert_eq!(status, 200, "{point}: {answer}");
        let t = tally(&w, &flow.client_id).await;
        record(
            &format!("S5k {point}: kill, restart, resend"),
            status,
            t,
            &proxy,
        );
        assert_eq!(t, (1, 1, 0, 1), "one business change");
        assert_eq!(
            identity(&w, &flow.client_id).await,
            identity_before,
            "link, grant_id and grant_seq are the committed ones"
        );
        assert_eq!(
            (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
            (1, 1),
            "Hydra is asked to accept exactly once"
        );
        if point == "after_verifier_stored" {
            assert_eq!(
                stored(&w, &flow.client_id).await,
                stored_before,
                "the stored verifier is what the restarted process returns"
            );
        }
        let stored_redirect: String = text(
            &w,
            "SELECT redirect_to FROM link_consent_attempts WHERE client_id = $1",
            &flow.client_id,
        )
        .await;
        assert_eq!(answer["redirect_to"], stored_redirect);
        let (_, view) = flow.get(&stopper_url).await;
        assert_eq!(view["type"], "link_consent_committed");
        let (status, resumed) = flow
            .post(
                &stopper_url,
                &json!({"consent_challenge": flow.challenge, "resume_token": view["resume_token"]}),
            )
            .await;
        assert_eq!((status, &resumed), (200, &answer), "resume");
        let (status, again) = flow.post(&stopper_url, &selection).await;
        assert_eq!((status, &again), (200, &answer), "resend");
        assert_eq!(
            (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
            (1, 1)
        );
        let tokens = flow.finish(answer["redirect_to"].as_str().unwrap()).await;
        assert_eq!(
            tokens.grant_id(),
            text(
                &w,
                "SELECT grant_id FROM profile_links WHERE client_id = $1",
                &flow.client_id
            )
            .await
        );
    }

    // ---- S8: the same submission twice at once, the first answer held in flight ---------------
    {
        let mut flow = LinkFlow::start(&user.email, &home(11)).await;
        let (_, screen) = flow.get(&stopper_url).await;
        let choice = LinkFlow::choice(&screen, &profile).unwrap();
        let selection = flow.selection(&choice, "t1-s8-0001", true);
        let (seen0, forwarded0) = (proxy.seen(), proxy.forwarded());
        proxy.set(Fault::HoldResponse);
        let first = spawn_post(&stopper_url, flow.cookie(), selection.clone());
        let started = Instant::now();
        while proxy.forwarded() - forwarded0 < 1 {
            assert!(started.elapsed() < Duration::from_secs(30), "no accept");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (status, body) = flow.post(&stopper_url, &selection).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (409, Some("consent_in_progress")),
            "{body}"
        );
        let t = tally(&w, &flow.client_id).await;
        record("S8 concurrent second submission", status, t, &proxy);
        assert_eq!(t, (1, 1, 1, 0));
        assert_eq!(
            (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
            (1, 1),
            "the second request sent no accept"
        );
        proxy.set(Fault::Pass);
        proxy.release();
        let (status, answer) = first.await.unwrap().expect("the first request is answered");
        assert_eq!(status, 200, "{answer}");
        let t = tally(&w, &flow.client_id).await;
        record("S8 first request answered", status, t, &proxy);
        assert_eq!(t, (1, 1, 0, 1));
        assert_eq!(
            (proxy.seen() - seen0, proxy.forwarded() - forwarded0),
            (1, 1)
        );
        let (status, again) = flow.post(&stopper_url, &selection).await;
        assert_eq!((status, &again), (200, &answer));
        let tokens = flow.finish(answer["redirect_to"].as_str().unwrap()).await;
        assert!(!tokens.grant_id().is_empty());
    }
}

/// LC-04: a re-consent replaces only the link's grant. No Hydra revocation: the old refresh token
/// still exchanges, but its access token carries the OLD grant_id (the signing API rejects it).
/// The sibling Profile of the same subject and the previous granter's other link keep working.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case41_reconsent_replaces_the_grant_only_and_siblings_keep_refreshing() {
    let w = World::setup().await;
    let emumet = w.server.base.clone();
    let user = w.user("c41").await;
    let (_, p1) = w
        .server
        .create_account(&user.jwt, &format!("t1_c41a_{}", short()))
        .await;
    let (_, p2) = w
        .server
        .create_account(&user.jwt, &format!("t1_c41b_{}", short()))
        .await;
    let origin = home(2);
    let client = ory::client_id_of(&origin).await;
    let db_grant = |profile: &str| {
        let profile = profile.to_string();
        let client = client.clone();
        let pool = w.db.iso.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT grant_id FROM profile_links l JOIN profiles p ON p.id = l.profile_id \
                 WHERE p.nanoid = $1 AND l.client_id = $2 AND l.state = 'active'",
            )
            .bind(profile)
            .bind(client)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let (first, first_body, _) = consent_tokens(&emumet, &user.email, &p1, &origin, true).await;
    let (sibling, _, _) = consent_tokens(&emumet, &user.email, &p2, &origin, true).await;
    assert_eq!(first_body["mode"], "new");
    assert_ne!(first.grant_id(), sibling.grant_id());
    assert_eq!(first.grant_id(), db_grant(&p1).await);
    assert_eq!(sibling.grant_id(), db_grant(&p2).await);

    let (second, second_body, _) = consent_tokens(&emumet, &user.email, &p1, &origin, true).await;
    assert_eq!(second_body["mode"], "skip", "{second_body}");
    assert_ne!(second.grant_id(), first.grant_id());
    assert_eq!(second.grant_id(), db_grant(&p1).await);
    assert_eq!(
        second.link_id(),
        first.link_id(),
        "the same link is re-used"
    );

    // No (subject, client) revocation: the old refresh token still exchanges ...
    let old = ory::refresh(&client, &first.refresh)
        .await
        .expect("the old refresh token is not revoked at Hydra");
    // ... but what it yields carries the old grant, which no longer matches the link.
    assert_eq!(old.grant_id(), first.grant_id());
    assert_ne!(old.grant_id(), db_grant(&p1).await);
    eprintln!(
        "[LC-04] re-consent: old grant {} (refresh exchanged at Hydra), current grant {}",
        old.grant_id(),
        db_grant(&p1).await
    );
    // The sibling Profile's refresh succeeds and still matches its own link.
    let sibling_again = ory::refresh(&client, &sibling.refresh)
        .await
        .expect("the sibling is untouched");
    assert_eq!(sibling_again.grant_id(), db_grant(&p2).await);
    // The new grant refreshes and matches.
    let current = ory::refresh(&client, &second.refresh)
        .await
        .expect("the new grant refreshes");
    assert_eq!(current.grant_id(), db_grant(&p1).await);
    assert_eq!(
        w.db.count("link_audits").await,
        3,
        "three consents, three audit rows"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case42_an_organization_reconsent_by_another_admin_keeps_the_previous_granters_other_link()
{
    let w = World::setup().await;
    let emumet = w.server.base.clone();
    let owner = w.user("c42o").await;
    let admin = w.user("c42a").await;
    let (_, _) = w
        .server
        .create_account(&owner.jwt, &format!("t1_c42o_{}", short()))
        .await;
    let (admin_account, _) = w
        .server
        .create_account(&admin.jwt, &format!("t1_c42a_{}", short()))
        .await;
    let (status, org) = w
        .server
        .api(
            "POST",
            "/api/v1/organizations",
            &owner.jwt,
            Some(json!({"name": format!("t1org{}", short())})),
        )
        .await;
    assert_eq!(status, 201, "{org}");
    let org_id = org["id"].as_str().unwrap().to_string();
    let (status, profile) = w
        .server
        .api_org(
            "POST",
            "/api/v1/profiles",
            &owner.jwt,
            Some(&org_id),
            Some(json!({"username": format!("t1_c42p_{}", short())})),
        )
        .await;
    assert_eq!(status, 201, "{profile}");
    let profile = profile["id"].as_str().unwrap().to_string();
    let (status, body) = w
        .server
        .api(
            "POST",
            &format!("/api/v1/organizations/{org_id}/invites"),
            &owner.jwt,
            Some(json!({"account_id": admin_account, "role": "admin"})),
        )
        .await;
    assert_eq!(status, 204, "{body}");
    let (status, body) = w
        .server
        .api(
            "POST",
            &format!("/api/v1/organizations/{org_id}/invites/{admin_account}/accept"),
            &admin.jwt,
            None,
        )
        .await;
    assert_eq!(status, 204, "{body}");

    let (x, y) = (home(0), home(1));
    let (client_x, client_y) = (ory::client_id_of(&x).await, ory::client_id_of(&y).await);
    let (admin_x, _, _) = consent_tokens(&emumet, &admin.email, &profile, &x, true).await;
    let (admin_y, _, _) = consent_tokens(&emumet, &admin.email, &profile, &y, true).await;
    let grant = |client: &str| {
        let client = client.to_string();
        let pool = w.db.iso.pool.clone();
        async move {
            sqlx::query_as::<_, (String, String)>(
                "SELECT grant_id, grant_subject FROM profile_links WHERE client_id = $1 AND state = 'active'",
            )
            .bind(client)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let (_, admin_subject) = grant(&client_x).await;

    // The owner consents again for X: the granter of that link becomes the owner.
    let (owner_x, body, _) = consent_tokens(&emumet, &owner.email, &profile, &x, true).await;
    assert_eq!(
        body["mode"], "required",
        "Y took the collection from X, so X is asked again: {body}"
    );
    let (new_grant_x, new_subject) = grant(&client_x).await;
    assert_ne!(new_subject, admin_subject, "the granter changed");
    assert_eq!(owner_x.grant_id(), new_grant_x);
    assert_ne!(admin_x.grant_id(), new_grant_x);

    // The previous granter's OTHER link (Y) is untouched: refresh works and still matches.
    let refreshed = ory::refresh(&client_y, &admin_y.refresh)
        .await
        .expect("the previous granter's other link keeps refreshing");
    assert_eq!(refreshed.grant_id(), grant(&client_y).await.0);
    // The replaced grant is not revoked at Hydra, its tokens just carry the old grant.
    let old = ory::refresh(&client_x, &admin_x.refresh)
        .await
        .expect("no Hydra revocation");
    assert_eq!(old.grant_id(), admin_x.grant_id());
    assert_ne!(old.grant_id(), new_grant_x);
    eprintln!(
        "[LC-04] organization: granter {admin_subject} -> {new_subject}; other link refreshed with its own grant {}",
        refreshed.grant_id()
    );
}

/// The c2 (private) gate with real deliveries: with the private setting off the relay forwards a
/// body only when the ACTIVITY ITSELF is addressed to Public, even though this link holds the
/// collection; no addressing, an embedded object's Public and a DM stay home.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case43_with_the_private_setting_off_only_an_activity_addressed_to_public_is_relayed() {
    let w = World::setup().await;
    let user = w.user("c43").await;
    let (_, profile) = w
        .server
        .create_account(&user.jwt, &format!("t1_c43_{}", short()))
        .await;
    let (tokens, body, _) =
        consent_tokens(&w.server.base, &user.email, &profile, &home(0), false).await;
    assert_eq!(body["mode"], "new");
    let link = tokens.link_id();
    w.db.point_link_at(&link, &w.receiver.origin).await;
    let private: bool =
        sqlx::query_scalar("SELECT perm_receive_private FROM profile_links WHERE id = $1")
            .bind(&link)
            .fetch_one(&w.db.iso.pool)
            .await
            .unwrap();
    let collection: bool =
        sqlx::query_scalar("SELECT perm_collection FROM profile_links WHERE id = $1")
            .bind(&link)
            .fetch_one(&w.db.iso.pool)
            .await
            .unwrap();
    assert!(
        !private && collection,
        "c2 off, but it holds the collection"
    );
    w.receiver.set_default(Behavior::Accept);

    let public = "https://www.w3.org/ns/activitystreams#Public";
    let actor = w.peer.actor.clone();
    let make = |extra: Value, object: Value| {
        let mut activity = json!({
            "type": "Create", "id": w.peer.activity_id(), "actor": actor, "object": object,
        });
        for (k, v) in extra.as_object().unwrap() {
            activity[k] = v.clone();
        }
        activity
    };
    let held_back = [
        (
            "no addressing",
            make(json!({}), json!({"type": "Note", "content": "x"})),
        ),
        (
            "embedded object only",
            make(
                json!({}),
                json!({"type": "Note", "to": [public], "cc": [public]}),
            ),
        ),
        (
            "direct message",
            make(
                json!({"to": [format!("{}/ap/profiles/{profile}", PUBLIC)]}),
                json!({"type": "Note", "content": "dm"}),
            ),
        ),
        (
            "followers only",
            make(
                json!({"to": ["https://remote.example/followers"], "cc": []}),
                json!({"type": "Note"}),
            ),
        ),
    ];
    for (name, activity) in &held_back {
        let status = w
            .peer
            .deliver_json(&w.server, &profile, activity)
            .await
            .status();
        eprintln!("[LC-08] {name}: inbox status {status}");
    }
    let sent = make(
        json!({"to": [public], "cc": []}),
        json!({"type": "Note", "content": "public"}),
    );
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &profile, &sent)
            .await
            .status(),
        202
    );
    let got = w.receiver.wait_accepted(1, Duration::from_secs(40)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].raw_body, serde_json::to_vec(&sent).unwrap());
    // Nothing else is stored or sent, whatever the retry timers do.
    tokio::time::sleep(Duration::from_secs(3)).await;
    eventually(
        "only the public body exists",
        Duration::from_secs(20),
        || async { w.db.count("post_relay_bodies").await <= 1 },
    )
    .await;
    assert_eq!(w.receiver.accepted().len(), 1);
    eprintln!(
        "[LC-08] bodies stored: {}, delivered: {}",
        w.db.count("post_relay_bodies").await,
        w.receiver.accepted().len()
    );
}

async fn grant_of(w: &World, link: &str) -> String {
    sqlx::query_scalar("SELECT grant_id FROM profile_links WHERE id = $1")
        .bind(link)
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap()
}

/// U5 against the real Hydra: the private setting changes only the setting (the refresh token of
/// the grant still exchanges and keeps its `grant_id`); an unlink that leaves the pair another
/// active link does not revoke; the unlink that leaves none revokes the `(subject, client)` pair at
/// Hydra, so that the refresh tokens of the pair stop exchanging; an unlink repeated is a 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case44_the_management_api_revokes_at_the_real_hydra_only_after_the_last_unlink_of_the_pair(
) {
    let w = World::setup().await;
    let emumet = w.server.base.clone();
    let user = w.user("c44").await;
    let (_, p1) = w
        .server
        .create_account(&user.jwt, &format!("t1_c44a_{}", short()))
        .await;
    let (_, p2) = w
        .server
        .create_account(&user.jwt, &format!("t1_c44b_{}", short()))
        .await;
    let origin = home(3);
    let client = ory::client_id_of(&origin).await;
    let (first, _, _) = consent_tokens(&emumet, &user.email, &p1, &origin, true).await;
    let (sibling, _, _) = consent_tokens(&emumet, &user.email, &p2, &origin, true).await;
    let (l1, l2) = (first.link_id(), sibling.link_id());

    // The private setting off: only the setting changes. The grant and the token are the consent's.
    let (status, body) = w
        .server
        .api(
            "PATCH",
            &format!("/api/v1/profiles/{p1}/links/{l1}"),
            &user.jwt,
            Some(json!({"receive_private": false})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["permissions"]["receive_private"], false);
    assert_eq!(grant_of(&w, &l1).await, first.grant_id());
    let first = ory::refresh(&client, &first.refresh)
        .await
        .expect("a PATCH revokes nothing at Hydra");
    assert_eq!(first.grant_id(), grant_of(&w, &l1).await);

    // One of the two links of the pair: unlinked, the pair still has an active link, nothing is
    // revoked: both refresh tokens still exchange.
    let (status, body) = w.server.unlink(&user.jwt, &p1, &l1).await;
    assert_eq!(status, 204, "{body}");
    let first = ory::refresh(&client, &first.refresh)
        .await
        .expect("not the last link of the pair: no revocation");
    let sibling = ory::refresh(&client, &sibling.refresh)
        .await
        .expect("the sibling is untouched");
    // Unlinking again is a 409 and revokes nothing.
    let (status, body) = w.server.unlink(&user.jwt, &p1, &l1).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["code"], "link_already_unlinked");
    let sibling = ory::refresh(&client, &sibling.refresh)
        .await
        .expect("a 409 revokes nothing");

    // The last link of the pair: the pair is revoked at Hydra after the commit.
    let (status, body) = w.server.unlink(&user.jwt, &p2, &l2).await;
    assert_eq!(status, 204, "{body}");
    for (what, token) in [("first", &first.refresh), ("sibling", &sibling.refresh)] {
        let refused = ory::refresh(&client, token)
            .await
            .expect_err("the pair was revoked at Hydra");
        eprintln!(
            "[LM-06/e2e] {what} refresh after the last unlink: HTTP {} {}",
            refused.0, refused.1
        );
        assert!(
            refused.0 == 400 || refused.0 == 401,
            "{what}: {} {}",
            refused.0,
            refused.1
        );
    }
    for (kind, expected) in [
        ("link_consented", 2_i64),
        ("link_private_changed", 1),
        ("link_unlinked", 2),
    ] {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM link_audits a JOIN profile_links l ON l.id = a.link_id WHERE l.client_id = $1 AND a.kind = $2",
        )
        .bind(&client)
        .bind(kind)
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap();
        assert_eq!(
            n, expected,
            "{kind} audits (the repeated unlink wrote none)"
        );
    }
}

/// U5, the order "the revocation is processed -> the pair is linked again": the later grant is
/// outside the revocation and refreshes; the revoked grant does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case45_a_pair_linked_again_after_its_revocation_refreshes() {
    let w = World::setup().await;
    let emumet = w.server.base.clone();
    let user = w.user("c45").await;
    let (_, profile) = w
        .server
        .create_account(&user.jwt, &format!("t1_c45_{}", short()))
        .await;
    let origin = home(4);
    let client = ory::client_id_of(&origin).await;

    let (old, body, _) = consent_tokens(&emumet, &user.email, &profile, &origin, true).await;
    assert_eq!(body["mode"], "new");
    let (status, body) = w.server.unlink(&user.jwt, &profile, &old.link_id()).await;
    assert_eq!(status, 204, "{body}");
    ory::refresh(&client, &old.refresh)
        .await
        .expect_err("the last unlink revoked the pair");

    let (later, body, _) = consent_tokens(&emumet, &user.email, &profile, &origin, true).await;
    assert_eq!(
        body["mode"], "new",
        "an unlinked link is not reused: {body}"
    );
    assert_ne!(later.link_id(), old.link_id());
    let refreshed = ory::refresh(&client, &later.refresh)
        .await
        .expect("the grant created after the revocation refreshes");
    assert_eq!(refreshed.grant_id(), grant_of(&w, &later.link_id()).await);
    assert_eq!(refreshed.link_id(), later.link_id());
    eprintln!(
        "[LM-06/e2e] re-linked after the revocation: new link {} refreshes, grant {}",
        later.link_id(),
        refreshed.grant_id()
    );
}

/// U5 (CB-05), against the real Hydra: the revocation request of the last unlink of a pair is held
/// at the proxy BEFORE Hydra sees it. A consent for the same pair on another Profile is submitted
/// meanwhile: its commit waits for the revocation (nothing of it is visible), lands after it, and
/// the grant it creates is newer than the revocation, so its refresh token exchanges, while the
/// revoked grant's does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case46_a_consent_for_the_pair_waits_for_the_revocation_in_flight_and_its_grant_survives() {
    let w = World::setup().await;
    let proxy = HydraProxy::start().await;
    let mut config = w.config.clone();
    config.port = None;
    config.worker_id = 3;
    config.sender = false;
    config.hydra_admin = Some(proxy.url.clone());
    let faulted = Emumet::start(&config).await;
    let emumet = faulted.base.clone();

    let user = w.user("c46").await;
    let (_, p1) = w
        .server
        .create_account(&user.jwt, &format!("t1_c46a_{}", short()))
        .await;
    let (_, p2) = w
        .server
        .create_account(&user.jwt, &format!("t1_c46b_{}", short()))
        .await;
    let origin = home(6);
    let client = ory::client_id_of(&origin).await;
    let (old, _, _) = consent_tokens(&emumet, &user.email, &p1, &origin, true).await;

    // The consent screen of the second Profile is shown before the revocation starts.
    let flow = LinkFlow::start(&user.email, &origin).await;
    let (status, screen) = flow.get(&emumet).await;
    assert_eq!(status, 200, "{screen}");
    let choice = LinkFlow::choice(&screen, &p2).expect("the second Profile is selectable");
    let selection = flow.selection(&choice, "t1-c46-0001", true);

    // The last unlink of the pair; its revocation is held at the proxy, not yet at Hydra.
    proxy.hold_next_revocation();
    let unlink = {
        let (url, jwt) = (
            format!("{emumet}/api/v1/profiles/{p1}/links/{}", old.link_id()),
            user.jwt.clone(),
        );
        tokio::spawn(async move {
            reqwest::Client::new()
                .delete(url)
                .bearer_auth(jwt)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        })
    };
    tokio::time::timeout(Duration::from_secs(30), proxy.revocation_reached())
        .await
        .expect("the revocation request is at the proxy");

    let post = {
        let (emumet, selection) = (emumet.clone(), selection.clone());
        tokio::spawn(async move {
            let (status, body) = flow.post(&emumet, &selection).await;
            (flow, status, body)
        })
    };
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !post.is_finished(),
        "the consent commit waits for the revocation in flight"
    );
    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM profile_links WHERE client_id = $1 AND state = 'active'",
    )
    .bind(&client)
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(active, 0, "nothing of the waiting consent is committed");
    let held = ory::refresh(&client, &old.refresh)
        .await
        .expect("Hydra has not seen the revocation yet");

    proxy.release_revocation();
    assert_eq!(unlink.await.unwrap(), 204);
    let (mut flow, status, body) = post.await.unwrap();
    assert_eq!(status, 200, "{body}");
    let later = flow.finish(body["redirect_to"].as_str().unwrap()).await;
    assert_eq!(
        proxy
            .revocations_seen
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let refused = ory::refresh(&client, &held.refresh)
        .await
        .expect_err("the old grant was revoked");
    let refreshed = ory::refresh(&client, &later.refresh)
        .await
        .expect("the grant created after the revocation refreshes");
    assert_eq!(refreshed.grant_id(), grant_of(&w, &later.link_id()).await);
    eprintln!(
        "[LM-06/e2e] consent waited for the held revocation (1.5 s, nothing committed), then committed; old refresh: HTTP {}; later grant refresh: ok",
        refused.0
    );
}

/// U5 (CB-05, LM-06), the order "the unlink commits -> a real consent for the same pair completes ->
/// the revocation processing resumes", with the real Hydra: the unlink stops (test-mode stop point)
/// after its commit and before the revocation's re-check; a consent for the pair on another Profile
/// then runs to the end (code exchange included). The revocation then finds the pair linked again:
/// Hydra sees no revocation at all and the refresh token of the later grant exchanges.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case47_a_consent_completed_between_the_unlink_commit_and_the_revocation_check_keeps_the_pair(
) {
    let w = World::setup().await;
    let proxy = HydraProxy::start().await;
    let stops = super::emumet::working_dir();
    let stops_dir = stops.path().to_path_buf();
    let mut config = w.config.clone().env(
        "EMUMET_TEST_LINK_CONSENT_STOPS",
        stops_dir.to_str().unwrap(),
    );
    config.port = None;
    config.worker_id = 4;
    config.sender = false;
    config.hydra_admin = Some(proxy.url.clone());
    let stopper = Emumet::start(&config).await;
    let emumet = stopper.base.clone();

    let user = w.user("c47").await;
    let (_, p1) = w
        .server
        .create_account(&user.jwt, &format!("t1_c47a_{}", short()))
        .await;
    let (_, p2) = w
        .server
        .create_account(&user.jwt, &format!("t1_c47b_{}", short()))
        .await;
    let origin = home(7);
    let client = ory::client_id_of(&origin).await;
    let (old, _, _) = consent_tokens(&emumet, &user.email, &p1, &origin, true).await;

    std::fs::write(stops_dir.join("mgmt_before_revoke_check.arm"), b"").unwrap();
    let unlink = {
        let (url, jwt) = (
            format!("{emumet}/api/v1/profiles/{p1}/links/{}", old.link_id()),
            user.jwt.clone(),
        );
        tokio::spawn(async move {
            reqwest::Client::new()
                .delete(url)
                .bearer_auth(jwt)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        })
    };
    wait_for(&stops_dir.join("mgmt_before_revoke_check.reached")).await;
    let state: String = sqlx::query_scalar("SELECT state FROM profile_links WHERE id = $1")
        .bind(old.link_id())
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap();
    assert_eq!(state, "unlinked", "the unlink is committed");
    assert_eq!(
        proxy
            .revocations_seen
            .load(std::sync::atomic::Ordering::SeqCst),
        0
    );

    // A real consent for the same pair, on another Profile, completes while the revocation waits.
    let (later, body, _) = consent_tokens(&emumet, &user.email, &p2, &origin, true).await;
    assert_eq!(body["mode"], "new", "{body}");
    let later_grant: String =
        sqlx::query_scalar("SELECT grant_id FROM profile_links WHERE id = $1")
            .bind(later.link_id())
            .fetch_one(&w.db.iso.pool)
            .await
            .unwrap();

    std::fs::write(stops_dir.join("mgmt_before_revoke_check.go"), b"").unwrap();
    assert_eq!(unlink.await.unwrap(), 204);
    assert_eq!(
        proxy
            .revocations_seen
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the revocation found the pair linked again: Hydra was not called"
    );
    let refreshed = ory::refresh(&client, &later.refresh)
        .await
        .expect("the grant created after the unlink refreshes");
    assert_eq!(refreshed.grant_id(), later_grant);
    ory::refresh(&client, &old.refresh)
        .await
        .expect("nothing was revoked: the old refresh token of the pair still exchanges");
    eprintln!("[LM-06/e2e] unlink commit -> real consent for the pair -> revocation resumed: Hydra calls 0, later grant refresh ok");
}

fn c48_activity(w: &World, extra: Value, object: Value) -> Value {
    let mut activity = json!({
        "type": "Create", "id": w.peer.activity_id(), "actor": w.peer.actor.clone(), "object": object,
    });
    for (k, v) in extra.as_object().unwrap() {
        activity[k] = v.clone();
    }
    activity
}

async fn c48_bodies(w: &World, link: &str, private_or_unclassified: bool) -> i64 {
    let sql = if private_or_unclassified {
        "SELECT count(*) FROM post_relay_bodies WHERE link_id = $1 AND audience_private IS NOT FALSE"
    } else {
        "SELECT count(*) FROM post_relay_bodies WHERE link_id = $1"
    };
    sqlx::query_scalar(sql)
        .bind(link)
        .fetch_one(&w.db.iso.pool)
        .await
        .unwrap()
}

async fn c48_patch(w: &World, jwt: &str, profile: &str, link: &str, on: bool) {
    let (status, body) = w
        .server
        .api(
            "PATCH",
            &format!("/api/v1/profiles/{profile}/links/{link}"),
            jwt,
            Some(json!({"receive_private": on})),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["permissions"]["receive_private"], on);
}

/// U5 (CB-02, CB-03, LM-05), real deliveries after the PATCH. A link made by a real consent (private
/// requested and given) holds the collection, its receiver is down (503) while the private, the
/// unclassified and the public body are queued; the PATCH to off cancels the unsent private and
/// unclassified bodies; with the receiver back only the public body is delivered, private bodies
/// arriving with the setting off are not accepted, and after the PATCH back to on the cancelled bodies
/// stay unsent while a new private body is delivered. A second client then takes the collection: the
/// first link (setting on) receives nothing at all, and its PATCHes change nothing for the holder's
/// receiver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case48_the_private_setting_off_cancels_and_stops_real_deliveries_with_and_without_the_collection(
) {
    let w = World::setup().await;
    let user = w.user("c48").await;
    let (_, profile) = w
        .server
        .create_account(&user.jwt, &format!("t1_c48_{}", short()))
        .await;
    let (tokens, body, _) =
        consent_tokens(&w.server.base, &user.email, &profile, &home(1), true).await;
    assert_eq!(body["mode"], "new");
    let a = tokens.link_id();
    w.db.point_link_at(&a, &w.receiver.origin).await;
    let flags: (bool, bool) = sqlx::query_as(
        "SELECT perm_receive_private, perm_collection FROM profile_links WHERE id = $1",
    )
    .bind(&a)
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(flags, (true, true), "c2 on and the collection");

    let public = "https://www.w3.org/ns/activitystreams#Public";
    let dm = |w: &World, text: &str| {
        c48_activity(
            w,
            json!({"to": [format!("{}/ap/profiles/{profile}", PUBLIC)]}),
            json!({"type": "Note", "content": text}),
        )
    };
    let followers = c48_activity(
        &w,
        json!({"to": ["https://remote.example/followers"], "cc": []}),
        json!({"type": "Note", "content": "followers"}),
    );
    let unclassified = c48_activity(&w, json!({}), json!({"type": "Note", "content": "plain"}));
    let public_body = c48_activity(
        &w,
        json!({"to": [public], "cc": []}),
        json!({"type": "Note", "content": "public"}),
    );

    // The receiver is down: everything the setting admits is queued and stays unsent.
    w.receiver.set_default(Behavior::Status(503));
    let first_dm = dm(&w, "dm-1");
    for activity in [&first_dm, &followers, &unclassified, &public_body] {
        assert_eq!(
            w.peer
                .deliver_json(&w.server, &profile, activity)
                .await
                .status(),
            202
        );
    }
    eventually("four bodies queued", Duration::from_secs(30), || async {
        c48_bodies(&w, &a, false).await == 4
    })
    .await;
    eventually(
        "an attempt reached the down receiver",
        Duration::from_secs(60),
        || async { !w.receiver.attempts().is_empty() },
    )
    .await;
    assert!(w.receiver.accepted().is_empty());

    // Off: the unsent private and unclassified bodies are cancelled, the public one stays.
    c48_patch(&w, &user.jwt, &profile, &a, false).await;
    assert_eq!(
        c48_bodies(&w, &a, false).await,
        1,
        "only the public body is left"
    );
    assert_eq!(c48_bodies(&w, &a, true).await, 0);
    // With the collection and the setting off, private bodies are not accepted any more.
    for activity in [&dm(&w, "dm-2"), &followers, &unclassified] {
        let status = w
            .peer
            .deliver_json(&w.server, &profile, activity)
            .await
            .status();
        eprintln!("[LM-05/e2e] private body with the setting off: inbox status {status}");
    }
    assert_eq!(c48_bodies(&w, &a, false).await, 1, "nothing new was stored");

    // The receiver is back: only the public body is delivered.
    w.receiver.set_default(Behavior::Accept);
    let got = w.receiver.wait_accepted(1, Duration::from_secs(120)).await;
    assert_eq!(got[0].raw_body, serde_json::to_vec(&public_body).unwrap());
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(w.receiver.accepted().len(), 1, "no private body was sent");

    // On again: the cancelled bodies do not come back; a new private body is delivered.
    c48_patch(&w, &user.jwt, &profile, &a, true).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        w.receiver.accepted().len(),
        1,
        "cancelled bodies stay cancelled"
    );
    assert_eq!(c48_bodies(&w, &a, true).await, 0);
    let later_dm = dm(&w, "dm-3");
    assert_eq!(
        w.peer
            .deliver_json(&w.server, &profile, &later_dm)
            .await
            .status(),
        202
    );
    let got = w.receiver.wait_accepted(2, Duration::from_secs(60)).await;
    assert_eq!(got[1].raw_body, serde_json::to_vec(&later_dm).unwrap());
    eprintln!("[LM-05/e2e] holder: off cancelled 3 unsent bodies, only the public one was delivered, on again sent only the new private body");

    // Without the collection: a second client takes it; the first link keeps c2 on but is no
    // longer served at all, and the holder (c2 not requested) gets only public bodies.
    let (_, p2) = w
        .server
        .create_account(&user.jwt, &format!("t1_c48b_{}", short()))
        .await;
    let (ta, _, _) = consent_tokens(&w.server.base, &user.email, &p2, &home(2), true).await;
    let (tb, body, _) = consent_tokens(&w.server.base, &user.email, &p2, &home(3), false).await;
    assert_eq!(body["mode"], "new", "{body}");
    let (a2, b2) = (ta.link_id(), tb.link_id());
    w.db.point_link_at(&a2, &w.receiver.origin).await;
    w.db.point_link_at(&b2, &w.receiver2.origin).await;
    let flags: (bool, bool, bool) = sqlx::query_as(
        "SELECT perm_receive_private, perm_collection, \
                (SELECT perm_collection FROM profile_links WHERE id = $2) \
           FROM profile_links WHERE id = $1",
    )
    .bind(&a2)
    .bind(&b2)
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(
        flags,
        (true, false, true),
        "A: c2 on, no collection; B holds it"
    );
    let base = w.receiver.accepted().len();
    let public2 = c48_activity(
        &w,
        json!({"to": [public], "cc": []}),
        json!({"type": "Note", "content": "public-2"}),
    );
    let dm2 = c48_activity(
        &w,
        json!({"to": [format!("{}/ap/profiles/{p2}", PUBLIC)]}),
        json!({"type": "Note", "content": "dm-p2"}),
    );
    c48_patch(&w, &user.jwt, &p2, &a2, false).await;
    for activity in [&public2, &dm2] {
        w.peer.deliver_json(&w.server, &p2, activity).await;
    }
    let got = w.receiver2.wait_accepted(1, Duration::from_secs(90)).await;
    assert_eq!(got[0].raw_body, serde_json::to_vec(&public2).unwrap());
    c48_patch(&w, &user.jwt, &p2, &a2, true).await;
    let dm3 = c48_activity(
        &w,
        json!({"to": [format!("{}/ap/profiles/{p2}", PUBLIC)]}),
        json!({"type": "Note", "content": "dm-p2-2"}),
    );
    w.peer.deliver_json(&w.server, &p2, &dm3).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        w.receiver2.accepted().len(),
        1,
        "the holder (c2 not requested) received only the public body"
    );
    assert_eq!(
        w.receiver.accepted().len(),
        base,
        "the link without the collection received nothing"
    );
    assert_eq!(
        c48_bodies(&w, &a2, false).await,
        0,
        "no body was ever stored for it"
    );
    eprintln!("[LM-05/e2e] no collection: link A (c2 on, PATCH off/on) got 0 bodies; holder B got only the public body");
}

/// SA-7 (D121, E11) against the real Hydra v2.3.0: A authorizes a client with PKCE, state and nonce;
/// the consent X is continued by B. The original authorization request is followed again with
/// `prompt=login`, so that the same request goes on as a new challenge Y whose subject is B; the
/// consent of B's Profile ends with the original state, the original verifier and `sub` = B. X is
/// terminal afterwards. The control (without `prompt`) shows what the switch avoids: Hydra goes on
/// with the account it remembers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn case49_a_consent_continued_by_another_account_keeps_the_original_request() {
    let w = World::setup().await;
    let a = w.user("c49a").await;
    let b = w.user("c49b").await;
    let (a_subject, b_subject) = (ory::jwt_subject(&a.jwt), ory::jwt_subject(&b.jwt));
    assert_ne!(a_subject, b_subject);
    let (_, profile_a) = w
        .server
        .create_account(&a.jwt, &format!("t1_c49a_{}", short()))
        .await;
    let (_, profile_b) = w
        .server
        .create_account(&b.jwt, &format!("t1_c49b_{}", short()))
        .await;
    let emumet = w.server.base.clone();
    let origin = home(3);

    // 1. A authorizes the client with PKCE, state and nonce; X shows A's Profile only.
    let (mut flow, state) = LinkFlow::start_pkce(&a.email, &origin).await;
    let x = flow.challenge.clone();
    let (status, screen) = flow.get(&emumet).await;
    assert_eq!(status, 200, "{screen}");
    assert!(LinkFlow::choice(&screen, &profile_a).is_some());
    assert!(LinkFlow::choice(&screen, &profile_b).is_none());

    // 2. A asks to continue with another account.
    let (status, issued) = flow
        .post_to(
            &emumet,
            "/oauth2/consent/link/switch/ticket",
            &json!({"consent_challenge": x}),
        )
        .await;
    assert_eq!(status, 200, "{issued}");
    assert_eq!(issued["type"], "link_consent_switch_ticket");
    let ticket = issued["switch_ticket"].as_str().unwrap().to_string();

    // 3. The browser now has B's Kratos session: X is not B's.
    let a_cookie = flow.cookie();
    flow.switch_kratos_session(&b.email).await;
    let (status, refused) = flow.get(&emumet).await;
    assert_eq!(status, 403, "{refused}");

    // 4. B redeems and follows the continuation of the original request: a new challenge Y.
    let (status, redeemed) = flow
        .post_to(
            &emumet,
            "/oauth2/consent/link/switch/redeem",
            &json!({"consent_challenge": x, "switch_ticket": ticket}),
        )
        .await;
    assert_eq!(status, 200, "{redeemed}");
    assert_eq!(
        redeemed.as_object().unwrap().len(),
        1,
        "only the URL: {redeemed}"
    );
    let resume = redeemed["redirect_to"].as_str().unwrap().to_string();
    let url = url::Url::parse(&resume).unwrap();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(
        pairs
            .iter()
            .filter(|(k, _)| k == "prompt")
            .collect::<Vec<_>>()
            .len(),
        1
    );
    assert!(pairs.contains(&("prompt".into(), "login".into())));
    assert!(pairs.contains(&("state".into(), state.clone())));
    let y = flow.follow_to_consent(&resume).await;
    assert_ne!(x, y, "the same authorization request, a new challenge");
    let request = ory::hydra_consent_request(&y).await;
    assert_eq!(request["subject"], b_subject, "Y belongs to B: {request}");
    let (status, screen) = flow.get(&emumet).await;
    assert_eq!(status, 200, "{screen}");
    assert!(
        LinkFlow::choice(&screen, &profile_b).is_some(),
        "B's Profile"
    );
    assert!(LinkFlow::choice(&screen, &profile_a).is_none(), "never A's");

    // 5. B consents: the state and the verifier are the original ones and `sub` is B.
    let choice = LinkFlow::choice(&screen, &profile_b).unwrap();
    let (status, body) = flow
        .post(
            &emumet,
            &flow.selection(&choice, &format!("t1-c49-{}", short()), true),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    let tokens = flow.finish(body["redirect_to"].as_str().unwrap()).await;
    assert_eq!(flow.returned_state.as_deref(), Some(state.as_str()));
    assert_eq!(tokens.claims["sub"], b_subject, "{}", tokens.claims);
    let linked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM profile_links l JOIN profiles p ON p.id = l.profile_id \
          WHERE l.client_id = $1 AND p.nanoid = $2 AND l.state = 'active'",
    )
    .bind(&flow.client_id)
    .bind(&profile_b)
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(linked, 1, "the link is B's");
    let of_a: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM profile_links l JOIN profiles p ON p.id = l.profile_id \
          WHERE p.nanoid = $1",
    )
    .bind(&profile_a)
    .fetch_one(&w.db.iso.pool)
    .await
    .unwrap();
    assert_eq!(of_a, 0, "A's Profile is not linked");

    // 6. X is terminal: A is told it is over, B is not allowed.
    let probe = |cookie: String| {
        let url = format!("{emumet}/oauth2/consent?consent_challenge={x}");
        async move {
            reqwest::Client::new()
                .get(url)
                .header("cookie", cookie)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(probe(a_cookie).await, 410);
    assert_eq!(probe(flow.cookie()).await, 403);

    // Control (another browser): without `prompt` Hydra goes on with the account it remembers.
    let (mut control, _) = LinkFlow::start_pkce(&a.email, &origin).await;
    let recorded = ory::hydra_consent_request(&control.challenge).await["request_url"]
        .as_str()
        .unwrap()
        .to_string();
    control.switch_kratos_session(&b.email).await;
    let remembered = control.follow_to_consent(&recorded).await;
    let request = ory::hydra_consent_request(&remembered).await;
    assert_eq!(
        request["subject"], a_subject,
        "the control stays with A: {request}"
    );
}
