//! K2-09 (E1-V 6.2): the key lifecycle against a real Mastodon and a real Iceshrimp.
//!
//! One Profile P rotates its key four times while the peer follows it and it follows the peer:
//! K0 (the key at the start) -> K1 (a normal rotation) -> K2 (an immediate rotation) -> K3 (a bulk
//! rotation). After each switch the peer's own database must hold the new `keyId` with a public
//! key equal to the one Emumet publishes, and what Emumet sends must be signed with that key.
//! The entrances of the rotations are the test-mode ones (I-3 for a single rotation, I-6 for a
//! bulk one); the authentication is the existing helper of `support::auth`.
//!
//! Nothing that a peer or the server prints is published. The test writes one typed JSON document
//! (`KEY_ROTATION_EVIDENCE_DIR`, when set): `keyId`s of the form `{actor}#key-{opaque}`, counters,
//! enumerated results and, for a failure, the number of the stage and an enumerated reason. The
//! free text of a failure only goes to the raw log, which the CI job keeps in a private directory.
use super::account_helper::{
    e2e_http_client, post_follow, setup_test_account_details, TestAccount,
};
use super::config::ap_e2e_config;
use super::{auth, db, iceshrimp_setup, mastodon_setup, profile_signer};
use kernel::interfaces::http_signing::HttpSigningRequest;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The image tags of `compose.ap-e2e.yml` (the peers of this scenario).
pub const MASTODON_IMAGE_TAG: &str = "v4.6.2";
pub const ICESHRIMP_IMAGE_TAG: &str = "v2026.5.1";

/// `[container, user, database]` of the peers' own databases (`compose.ap-e2e.yml`).
const MASTODON_DB: [&str; 3] = ["emumet-ap-e2e-mastodon-db", "mastodon", "mastodon"];
const ICESHRIMP_DB: [&str; 3] = ["emumet-ap-e2e-iceshrimp-db", "iceshrimp", "iceshrimp"];

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerKind {
    Mastodon,
    Iceshrimp,
}

/// Why a stage failed. Only these words are published.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    RequestFailed,
    NotObserved,
    KeyMismatch,
    JobKeyMismatch,
    Timeout,
    Unexpected,
}

#[derive(Debug)]
pub struct Failure {
    pub stage: u8,
    pub reason: Reason,
}

/// A `keyId` that is safe to publish: `{http(s) origin}/ap/profiles/{id}#key-{opaque}` or
/// `{origin}/ap/instance#key-{opaque}`, and nothing else.
pub fn key_id_text(candidate: &str) -> String {
    let allowed = |c: char| c.is_ascii_alphanumeric() || "-_.:/#".contains(c);
    let well_formed = (candidate.starts_with("https://") || candidate.starts_with("http://"))
        && candidate.contains("#key-")
        && candidate.chars().all(allowed)
        && candidate.len() < 300;
    if well_formed {
        candidate.to_string()
    } else {
        "invalid".to_string()
    }
}

#[derive(Default, Serialize)]
struct Keys {
    k0: Option<String>,
    k1: Option<String>,
    k2: Option<String>,
    k3: Option<String>,
    instance_before: Option<String>,
    instance_after: Option<String>,
}

#[derive(Default, Serialize)]
struct Operations {
    normal: Option<i64>,
    immediate: Option<i64>,
    bulk: Option<i64>,
}

#[derive(Serialize)]
struct StageRecord {
    stage: u8,
    result: &'static str,
    reason: Option<Reason>,
    expected_key_id: Option<String>,
    sent_key_id: Option<String>,
}

/// What the peer's own database held for the key of P (stage 3, 5, 7 and the old key).
#[derive(Serialize)]
struct PeerRow {
    stage: u8,
    which: &'static str,
    present: bool,
    /// Mastodon `keypairs.revoked` (`"true"`, `"false"`); `null` for Iceshrimp (it has no flag).
    revoked: Option<String>,
    public_key_matches: bool,
    key_bits: usize,
}

#[derive(Serialize)]
struct DeleteObservation {
    status_columns_present: bool,
    status_deleted_or_absent: bool,
    tombstone_row: bool,
}

#[derive(Serialize)]
pub struct Evidence {
    version: u8,
    peer: PeerKind,
    peer_image_tag: &'static str,
    keys: Keys,
    operations: Operations,
    /// Mastodon only: the test made the stored actor of the Profile look a day old before the
    /// immediate and the bulk rotation, so that the peer fetches the actor again (see
    /// `mark_peer_actor_stale`). Always false for Iceshrimp.
    peer_actor_marked_stale: bool,
    bulk_units_switched: Option<usize>,
    stages: Vec<StageRecord>,
    peer_rows: Vec<PeerRow>,
    delete_observation: Option<DeleteObservation>,
    /// What the test could see when a peer observation failed (fixed words and numbers; test-only data).
    diagnosis: Vec<String>,
    failed_stage: Option<u8>,
    failed_reason: Option<Reason>,
}

pub struct Progress {
    stage: AtomicU8,
    evidence: Mutex<Evidence>,
}

impl Progress {
    pub fn new(kind: PeerKind) -> Arc<Self> {
        Arc::new(Self {
            stage: AtomicU8::new(0),
            evidence: Mutex::new(Evidence {
                version: 1,
                peer: kind,
                peer_image_tag: match kind {
                    PeerKind::Mastodon => MASTODON_IMAGE_TAG,
                    PeerKind::Iceshrimp => ICESHRIMP_IMAGE_TAG,
                },
                keys: Keys::default(),
                operations: Operations::default(),
                bulk_units_switched: None,
                stages: Vec::new(),
                peer_rows: Vec::new(),
                delete_observation: None,
                diagnosis: Vec::new(),
                peer_actor_marked_stale: false,
                failed_stage: None,
                failed_reason: None,
            }),
        })
    }

    fn enter(&self, stage: u8) {
        self.stage.store(stage, Ordering::SeqCst);
    }

    fn done(&self, stage: u8, expected: Option<&str>, sent: Option<&str>) {
        self.evidence.lock().unwrap().stages.push(StageRecord {
            stage,
            result: "ok",
            reason: None,
            expected_key_id: expected.map(key_id_text),
            sent_key_id: sent.map(key_id_text),
        });
    }

    fn key(&self, which: u8, value: &str) {
        let mut evidence = self.evidence.lock().unwrap();
        let text = Some(key_id_text(value));
        match which {
            0 => evidence.keys.k0 = text,
            1 => evidence.keys.k1 = text,
            2 => evidence.keys.k2 = text,
            3 => evidence.keys.k3 = text,
            4 => evidence.keys.instance_before = text,
            _ => evidence.keys.instance_after = text,
        }
    }

    pub fn fail(&self, failure: &Failure) {
        let mut evidence = self.evidence.lock().unwrap();
        evidence.stages.push(StageRecord {
            stage: failure.stage,
            result: "failed",
            reason: Some(failure.reason),
            expected_key_id: None,
            sent_key_id: None,
        });
        evidence.failed_stage = Some(failure.stage);
        evidence.failed_reason = Some(failure.reason);
    }

    pub fn current_stage(&self) -> u8 {
        self.stage.load(Ordering::SeqCst)
    }

    /// The typed document as JSON.
    pub fn json(&self) -> Value {
        serde_json::to_value(&*self.evidence.lock().unwrap()).expect("serialize the evidence")
    }

    /// Writes the typed document when `KEY_ROTATION_EVIDENCE_DIR` is set.
    pub fn write(&self) {
        let Some(dir) = std::env::var_os("KEY_ROTATION_EVIDENCE_DIR") else {
            return;
        };
        let evidence = self.evidence.lock().unwrap();
        let name = match evidence.peer {
            PeerKind::Mastodon => "key-rotation-mastodon.json",
            PeerKind::Iceshrimp => "key-rotation-iceshrimp.json",
        };
        let body = serde_json::to_vec_pretty(&*evidence).expect("serialize the evidence");
        std::fs::write(std::path::Path::new(&dir).join(name), body).expect("write the evidence");
    }
}

// ── HTTP and DB helpers ────────────────────────────────────────────────

fn test_token() -> String {
    std::env::var("EMUMET_TEST_MODE_TOKEN").expect("EMUMET_TEST_MODE_TOKEN must be set")
}

/// A test-mode entrance of the key operations (I-3, I-6).
async fn keys_call(
    method: reqwest::Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, Reason> {
    let cfg = ap_e2e_config();
    let mut request = e2e_http_client()
        .request(
            method,
            format!("{}{path}", cfg.server_base_url.trim_end_matches('/')),
        )
        .header("X-Emumet-Test-Token", test_token());
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.map_err(|_| Reason::RequestFailed)?;
    if !response.status().is_success() {
        return Err(Reason::RequestFailed);
    }
    response.json().await.map_err(|_| Reason::RequestFailed)
}

async fn rotate_profile(profile_nanoid: &str, mode: &str) -> Result<i64, Reason> {
    let target = format!("profile:{}", db::profile_numeric_id(profile_nanoid).await);
    let preview = keys_call(
        reqwest::Method::POST,
        "/__test__/keys/preview",
        Some(json!({ "target": target, "mode": mode })),
    )
    .await?;
    let started = keys_call(
        reqwest::Method::POST,
        "/__test__/keys/start",
        Some(json!({
            "target": target,
            "mode": mode,
            "planned_opaque": preview["planned_opaque"],
            "expected_digest": preview["digest"],
            "reason": "k2-09",
        })),
    )
    .await?;
    if started["outcome"] != "started" {
        return Err(Reason::Unexpected);
    }
    started["operation_id"].as_i64().ok_or(Reason::Unexpected)
}

async fn bulk_rotate(mode: &str) -> Result<(i64, Value), Reason> {
    let preview = keys_call(
        reqwest::Method::POST,
        "/__test__/keys/bulk/preview",
        Some(json!({ "mode": mode })),
    )
    .await?;
    let started = keys_call(
        reqwest::Method::POST,
        "/__test__/keys/bulk/start",
        Some(json!({ "mode": mode, "expected_digest": preview["digest"], "reason": "k2-09" })),
    )
    .await?;
    if started["outcome"] != "started" {
        return Err(Reason::Unexpected);
    }
    let id = started["operation_id"].as_i64().ok_or(Reason::Unexpected)?;
    Ok((id, preview))
}

/// `result(op_id)` until the operation is completed (the real waits of a normal rotation are in
/// it: the 2 minutes after the last Update has settled).
async fn wait_completed(operation: i64, bound: Duration) -> Result<Value, Reason> {
    let started = Instant::now();
    loop {
        let result = keys_call(
            reqwest::Method::GET,
            &format!("/__test__/keys/result/{operation}"),
            None,
        )
        .await?;
        if result["state"] == "completed" {
            return Ok(result);
        }
        if started.elapsed() > bound {
            return Err(Reason::Timeout);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The unit of the result that has this target (`profile:<id>` or `instance`).
fn unit_of<'a>(result: &'a Value, target: &str) -> Option<&'a Value> {
    result["units"]
        .as_array()?
        .iter()
        .find(|unit| unit["target"] == target)
}

async fn instance_document() -> Result<Value, Reason> {
    let cfg = ap_e2e_config();
    let response = e2e_http_client()
        .get(format!(
            "{}/ap/instance",
            cfg.server_base_url.trim_end_matches('/')
        ))
        .header("accept", "application/activity+json")
        .send()
        .await
        .map_err(|_| Reason::RequestFailed)?;
    if !response.status().is_success() {
        return Err(Reason::RequestFailed);
    }
    response.json().await.map_err(|_| Reason::RequestFailed)
}

/// The base64 body of a PEM block, read without naming its delimiters.
fn pem_body(pem: &str) -> String {
    pem.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('-'))
        .collect()
}

fn parse_public_key(pem: &str) -> Option<rsa::RsaPublicKey> {
    let der =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, pem_body(pem)).ok()?;
    rsa::RsaPublicKey::from_public_key_der(&der)
        .ok()
        .or_else(|| rsa::RsaPublicKey::from_pkcs1_der(&der).ok())
}

/// Two PEM texts of the same RSA public key (SPKI or PKCS#1), compared by modulus and exponent.
pub fn same_public_key(left: &str, right: &str) -> bool {
    match (parse_public_key(left), parse_public_key(right)) {
        (Some(left), Some(right)) => left.n() == right.n() && left.e() == right.e(),
        _ => false,
    }
}

/// Runs one SQL statement in a peer's database through `docker exec ... psql` (the same way the
/// existing setup reads the peer's keys) and returns its output (`-At`, one row per line).
async fn peer_psql(target: &[&str; 3], sql: &str) -> Result<String, Reason> {
    let output = tokio::process::Command::new("docker")
        .args([
            "exec", target[0], "psql", "-U", target[1], "-d", target[2], "-At", "-c", sql,
        ])
        .output()
        .await
        .map_err(|_| Reason::RequestFailed)?;
    if !output.status.success() {
        return Err(Reason::RequestFailed);
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Mastodon fetches the actor of a sender again when a signature does not verify only if what it
/// holds is more than a day old (`possibly_stale?`). A key that the peer has never seen (the Update of
/// an immediate or a bulk rotation is signed with the new key) is therefore learned after a day at the
/// earliest. The test does not wait a day: it makes the stored actor look two days old (the one
/// statement in which a peer database is written) and records that it did.
async fn mark_peer_actor_stale(progress: &Progress, actor_url: &str) -> Result<(), Reason> {
    let actor = sql_literal(actor_url);
    let updated = peer_psql(
        &MASTODON_DB,
        &format!(
            "update accounts set last_webfingered_at = now() - interval '2 days' where uri = '{actor}'"
        ),
    )
    .await?;
    if updated != "UPDATE 1" {
        return Err(Reason::NotObserved);
    }
    progress.evidence.lock().unwrap().peer_actor_marked_stale = true;
    Ok(())
}

/// Mastodon only: waits (up to 60 s) until the peer holds an accepted follow of the actor.
async fn wait_for_peer_follow(actor_url: &str) -> Result<(), Reason> {
    let actor = sql_literal(actor_url);
    let started = Instant::now();
    loop {
        let count = peer_psql(
            &MASTODON_DB,
            &format!(
                "select count(*) from follows f join accounts t on t.id = f.target_account_id where t.uri = '{actor}'"
            ),
        )
        .await?;
        if count.trim() != "0" {
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(60) {
            return Err(Reason::NotObserved);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Mastodon only: the id of the follow that a user of the peer holds on the actor (`None` while
/// there is no accepted follow).
async fn peer_follow_id(actor_url: &str) -> Result<Option<i64>, Reason> {
    let actor = sql_literal(actor_url);
    let id = peer_psql(
        &MASTODON_DB,
        &format!(
            "select f.id from follows f join accounts a on a.id = f.account_id \
             join accounts t on t.id = f.target_account_id \
             where t.uri = '{actor}' and a.domain is null"
        ),
    )
    .await?;
    if id.is_empty() {
        return Ok(None);
    }
    id.parse().map(Some).map_err(|_| Reason::Unexpected)
}

/// Mastodon only: waits (up to 120 s) until the peer has followed the actor again. After an
/// immediate or a bulk rotation Mastodon drops the follow and sends a new Follow (`RefollowWorker`),
/// and a Note that arrives before the Accept of that Follow is presumably discarded, as nobody
/// follows its sender then. The old follow is still there before the drop, so only a follow with
/// another id than `before` counts.
async fn wait_for_peer_refollow(
    progress: &Progress,
    actor_url: &str,
    before: i64,
) -> Result<(), Reason> {
    let started = Instant::now();
    loop {
        if peer_follow_id(actor_url)
            .await?
            .is_some_and(|id| id != before)
        {
            return Ok(());
        }
        if started.elapsed() > Duration::from_secs(120) {
            progress
                .evidence
                .lock()
                .unwrap()
                .diagnosis
                .push("refollow: no new follow of the Profile within 120 s".to_string());
            return Err(Reason::NotObserved);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Mastodon only: how long ago the peer stored the actor (`None` for Iceshrimp or when unreadable).
async fn peer_actor_age_seconds(peer: &Peer, actor_url: &str) -> Option<i64> {
    if !matches!(peer, Peer::Mastodon(_)) {
        return None;
    }
    let actor = sql_literal(actor_url);
    peer_psql(
        &MASTODON_DB,
        &format!(
            "select extract(epoch from now() - last_webfingered_at)::bigint from accounts where uri = '{actor}'"
        ),
    )
    .await
    .ok()?
    .parse()
    .ok()
}

/// A URL that is safe to put between the single quotes of a SQL literal.
fn sql_literal(url: &str) -> String {
    assert!(
        url.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.:/#".contains(c)),
        "an unexpected character in a URL used in SQL"
    );
    url.to_string()
}

/// What a peer holds for the key of an Emumet actor: `(keyId, revoked flag, public key PEM)`.
#[derive(Clone, Debug)]
pub struct PeerKey {
    pub key_id: String,
    pub revoked: Option<String>,
    pub pem: String,
}

pub fn parse_key_rows(output: &str) -> Vec<PeerKey> {
    output
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '|');
            let key_id = parts.next()?.to_string();
            let revoked = parts.next()?;
            let pem = parts.next()?.replace('~', "\n");
            Some(PeerKey {
                key_id,
                revoked: (revoked != "-").then(|| revoked.to_string()),
                pem,
            })
        })
        .collect()
}

// ── The peer ─────────────────────────────────────────────────────────────

pub enum Peer {
    Mastodon(mastodon_setup::MastodonFixture),
    Iceshrimp(iceshrimp_setup::IceshrimpFixture),
}

impl Peer {
    pub async fn signup(kind: PeerKind) -> Peer {
        match kind {
            PeerKind::Mastodon => {
                Peer::Mastodon(mastodon_setup::setup_mastodon_remote_actor().await.1)
            }
            PeerKind::Iceshrimp => {
                Peer::Iceshrimp(iceshrimp_setup::setup_iceshrimp_remote_actor().await.1)
            }
        }
    }

    pub fn actor_url(&self) -> &str {
        match self {
            Peer::Mastodon(f) => &f.user.actor_url,
            Peer::Iceshrimp(f) => &f.user.actor_url,
        }
    }

    pub fn inbox_url(&self) -> &str {
        match self {
            Peer::Mastodon(f) => &f.user.inbox_url,
            Peer::Iceshrimp(f) => &f.user.inbox_url,
        }
    }

    /// The peer user follows the Emumet actor.
    pub async fn follow(&self, emumet_actor_url: &str) -> Result<(), Reason> {
        match self {
            Peer::Mastodon(f) => {
                let remote = f
                    .client
                    .search_remote_account(emumet_actor_url, &f.user.token)
                    .await
                    .map_err(|_| Reason::RequestFailed)?;
                let id = mastodon_setup::extract_remote_account_id(&remote);
                f.client
                    .follow_account(&id, &f.user.token)
                    .await
                    .map_err(|_| Reason::RequestFailed)?;
            }
            Peer::Iceshrimp(f) => {
                let resolved = f
                    .client
                    .resolve_remote_user(emumet_actor_url, &f.user.token)
                    .await
                    .map_err(|_| Reason::RequestFailed)?;
                let id = iceshrimp_setup::extract_resolved_remote_user_id(&resolved);
                f.client
                    .follow_user(&id, &f.user.token)
                    .await
                    .map_err(|_| Reason::RequestFailed)?;
            }
        }
        Ok(())
    }

    /// The peer user follows the Emumet actor (the Accept of Emumet has arrived).
    pub async fn following_contains(&self, emumet_actor_url: &str) -> bool {
        match self {
            Peer::Mastodon(f) => {
                mastodon_setup::wait_for_mastodon_following_contains(
                    &f.client,
                    &f.user.account_id,
                    &f.user.token,
                    emumet_actor_url,
                )
                .await
            }
            Peer::Iceshrimp(f) => {
                iceshrimp_setup::wait_for_iceshrimp_following_contains(
                    &f.client,
                    &f.user.user_id,
                    &f.user.token,
                    emumet_actor_url,
                )
                .await
            }
        }
    }

    /// The Emumet actor follows the peer user (the Follow of Emumet has arrived).
    pub async fn followers_contains(&self, emumet_actor_url: &str) -> bool {
        match self {
            Peer::Mastodon(f) => {
                mastodon_setup::wait_for_mastodon_followers_contains(
                    &f.client,
                    &f.user.account_id,
                    &f.user.token,
                    emumet_actor_url,
                )
                .await
            }
            Peer::Iceshrimp(f) => {
                iceshrimp_setup::wait_for_iceshrimp_followers_contains(
                    &f.client,
                    &f.user.user_id,
                    &f.user.token,
                    emumet_actor_url,
                )
                .await
            }
        }
    }

    pub async fn note_visible(&self, note_uri: &str) -> bool {
        match self {
            Peer::Mastodon(f) => {
                mastodon_setup::wait_for_mastodon_note_uri(&f.client, &f.user.token, note_uri)
                    .await
                    .is_ok()
            }
            Peer::Iceshrimp(f) => iceshrimp_setup::wait_for_iceshrimp_global_note_uri(
                &f.client,
                &f.user.token,
                note_uri,
            )
            .await
            .is_ok(),
        }
    }

    /// The rows the peer holds for the keys of the Emumet actor.
    pub async fn key_rows(&self, emumet_actor_url: &str) -> Result<Vec<PeerKey>, Reason> {
        let actor = sql_literal(emumet_actor_url);
        let (target, sql) = match self {
            Peer::Mastodon(_) => (
                &MASTODON_DB,
                format!(
                    "select k.uri || '|' || k.revoked::text || '|' || replace(k.public_key, chr(10), '~') \
                     from keypairs k join accounts a on a.id = k.account_id \
                     where a.uri = '{actor}' order by k.id"
                ),
            ),
            Peer::Iceshrimp(_) => (
                &ICESHRIMP_DB,
                format!(
                    "select p.\"keyId\" || '|-|' || replace(p.\"keyPem\", chr(10), '~') \
                     from user_publickey p join \"user\" u on u.id = p.\"userId\" \
                     where u.uri = '{actor}'"
                ),
            ),
        };
        Ok(parse_key_rows(&peer_psql(target, &sql).await?))
    }

    /// Waits (up to 120 s) until the peer holds `expected_key_id` for the actor with a public key
    /// equal to `expected_pem` (and, for Mastodon, not revoked). Returns the row.
    pub async fn wait_for_key(
        &self,
        emumet_actor_url: &str,
        expected_key_id: &str,
        expected_pem: &str,
    ) -> Result<PeerKey, Reason> {
        let started = Instant::now();
        loop {
            if let Ok(rows) = self.key_rows(emumet_actor_url).await {
                if let Some(row) = rows.into_iter().find(|row| {
                    row.key_id == expected_key_id
                        && row.revoked.as_deref() != Some("t")
                        && same_public_key(&row.pem, expected_pem)
                }) {
                    return Ok(row);
                }
            }
            if started.elapsed() > Duration::from_secs(120) {
                return Err(Reason::NotObserved);
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }
}

// ── Signed requests that Emumet's delivery worker does not make ─────────────

/// Signs `body` as the Profile with its active key and posts it to the peer's inbox. Returns the
/// status and the `keyId` of the `Signature` header that was sent.
async fn post_signed(
    profile_nanoid: &str,
    inbox_url: &str,
    body: Vec<u8>,
) -> Result<(u16, String), Reason> {
    use sha2::Digest;
    let digest = format!(
        "SHA-256={}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            sha2::Sha256::digest(&body),
        )
    );
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let parsed = url::Url::parse(inbox_url).map_err(|_| Reason::Unexpected)?;
    let host = parsed.host_str().ok_or(Reason::Unexpected)?;
    let host_header = match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let cavage = profile_signer::sign_as_profile(
        profile_nanoid,
        &HttpSigningRequest {
            method: "POST".to_string(),
            url: inbox_url.to_string(),
            headers: HashMap::from([
                ("host".to_string(), host_header.clone()),
                ("date".to_string(), date.clone()),
                ("digest".to_string(), digest.clone()),
                (
                    "content-type".to_string(),
                    "application/activity+json".to_string(),
                ),
            ]),
            body: Some(body.clone()),
        },
    )
    .await;
    let mut sent_key_id = None;
    let mut request = e2e_http_client()
        .post(inbox_url)
        .header("host", &host_header)
        .header("date", &date)
        .header("digest", &digest)
        .header("content-type", "application/activity+json");
    for (name, value) in &cavage {
        let lower = name.to_ascii_lowercase();
        if lower == "signature" {
            sent_key_id = value
                .split("keyId=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(str::to_string);
        }
        if !["host", "date", "digest", "content-type"].contains(&lower.as_str()) {
            request = request.header(name.as_str(), value.as_str());
        }
    }
    let response = request
        .body(body)
        .send()
        .await
        .map_err(|_| Reason::RequestFailed)?;
    Ok((
        response.status().as_u16(),
        sent_key_id.ok_or(Reason::Unexpected)?,
    ))
}

fn note_activity(actor_url: &str, kind: &str, text: &str) -> (String, serde_json::Value) {
    use time::format_description::well_known::Rfc3339;
    let note_id = format!("{actor_url}/statuses/{}", uuid::Uuid::new_v4());
    let followers = format!("{actor_url}/followers");
    let published = time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("format the published time");
    let activity = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{note_id}/activity"),
        "type": kind,
        "actor": actor_url,
        "published": published,
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "cc": [followers],
        "object": {
            "id": note_id,
            "type": "Note",
            "attributedTo": actor_url,
            "content": format!("<p>{text}</p>"),
            "published": published,
            "to": ["https://www.w3.org/ns/activitystreams#Public"],
            "cc": [followers]
        }
    });
    (note_id, activity)
}

/// A Create of a new Note that the peer must show. Returns the note id and the `keyId` sent.
async fn send_create(
    profile_nanoid: &str,
    actor_url: &str,
    peer: &Peer,
    text: &str,
) -> Result<(String, String), Reason> {
    let (note_id, activity) = note_activity(actor_url, "Create", text);
    let body = serde_json::to_vec(&activity).map_err(|_| Reason::Unexpected)?;
    let (status, sent) = post_signed(profile_nanoid, peer.inbox_url(), body).await?;
    if !(200..300).contains(&status) {
        return Err(Reason::RequestFailed);
    }
    if !peer.note_visible(&note_id).await {
        return Err(Reason::NotObserved);
    }
    Ok((note_id, sent))
}

/// A Delete (object form) of the Note, signed with the active key.
async fn send_delete(
    profile_nanoid: &str,
    actor_url: &str,
    peer: &Peer,
    note_id: &str,
) -> Result<String, Reason> {
    let activity = json!({
        "@context": "https://www.w3.org/ns/activitystreams",
        "id": format!("{note_id}/delete"),
        "type": "Delete",
        "actor": actor_url,
        "to": ["https://www.w3.org/ns/activitystreams#Public"],
        "object": { "id": note_id, "type": "Tombstone" }
    });
    let body = serde_json::to_vec(&activity).map_err(|_| Reason::Unexpected)?;
    let (status, sent) = post_signed(profile_nanoid, peer.inbox_url(), body).await?;
    if !(200..300).contains(&status) {
        return Err(Reason::RequestFailed);
    }
    Ok(sent)
}

/// P-4b: the columns the Delete observation reads, then what the peer holds for the Note.
async fn observe_delete(note_id: &str) -> Result<DeleteObservation, Reason> {
    let note = sql_literal(note_id);
    let columns = peer_psql(
        &MASTODON_DB,
        "select table_name || '.' || column_name from information_schema.columns \
         where (table_name = 'statuses' and column_name in ('uri', 'deleted_at')) \
            or (table_name = 'tombstones' and column_name = 'uri') order by 1",
    )
    .await?;
    let present: Vec<&str> = columns.lines().collect();
    let status_columns_present = present.contains(&"statuses.uri")
        && present.contains(&"statuses.deleted_at")
        && present.contains(&"tombstones.uri");
    if !status_columns_present {
        return Ok(DeleteObservation {
            status_columns_present,
            status_deleted_or_absent: false,
            tombstone_row: false,
        });
    }
    let started = Instant::now();
    loop {
        let live = peer_psql(
            &MASTODON_DB,
            &format!("select count(*) from statuses where uri = '{note}' and deleted_at is null"),
        )
        .await?;
        let tombstones = peer_psql(
            &MASTODON_DB,
            &format!("select count(*) from tombstones where uri = '{note}'"),
        )
        .await?;
        let deleted = live == "0";
        let tombstone_row = tombstones != "0";
        if (deleted && tombstone_row) || started.elapsed() > Duration::from_secs(60) {
            return Ok(DeleteObservation {
                status_columns_present,
                status_deleted_or_absent: deleted,
                tombstone_row,
            });
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// ── The scenario ───────────────────────────────────────────────────────────

fn expect(condition: bool, stage: u8, reason: Reason) -> Result<(), Failure> {
    if condition {
        Ok(())
    } else {
        Err(Failure { stage, reason })
    }
}

fn at(stage: u8) -> impl Fn(Reason) -> Failure {
    move |reason| Failure { stage, reason }
}

struct Local {
    account: TestAccount,
    actor_url: String,
}

fn local(public_base_url: &str, account: TestAccount) -> Local {
    let actor_url = format!(
        "{}/ap/profiles/{}",
        public_base_url.trim_end_matches('/'),
        account.profile_id
    );
    Local { account, actor_url }
}

/// The key of a Delivery job (stage 2 and 4: the Accept and the Follow that Emumet's own worker
/// sent): it was delivered, and the key that signed it is `expected`.
async fn job_signed_with(
    profile_nanoid: &str,
    activity_type: &str,
    inbox_url: &str,
    expected: &str,
) -> bool {
    // The peer may answer (an Accept, the second follower seen) a moment before the worker has stored
    // the job as delivered, so the job is read again for a while before it counts as not signed.
    let started = Instant::now();
    loop {
        if let Some((state, Some(key_id))) =
            db::latest_delivery_job_key(profile_nanoid, activity_type, inbox_url).await
        {
            if state == "delivered" && key_id == expected {
                return true;
            }
        }
        if started.elapsed() > Duration::from_secs(30) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn run(kind: PeerKind, progress: Arc<Progress>) -> Result<(), Failure> {
    let cfg = ap_e2e_config();
    let public_base_url = cfg.public_base_url.trim_end_matches('/').to_string();

    // ── Setup (stage 0): a clean database, the Profile P and a second one, two users of the peer.
    progress.enter(0);
    db::reset_test_data().await;
    let jwt = auth::get_jwt_for_test_user().await;
    let p = local(&public_base_url, setup_test_account_details().await);
    let p2 = local(&public_base_url, setup_test_account_details().await);
    let user1 = Peer::signup(kind).await;
    let user2 = Peer::signup(kind).await;
    let profile = p.account.profile_id.clone();

    // ── 1: the peer follows P and P follows the peer; K0 is the active key.
    progress.enter(1);
    user1.follow(&p.actor_url).await.map_err(at(1))?;
    expect(
        super::mastodon_setup::wait_for_emumet_collection_count(
            &cfg.server_base_url,
            &jwt,
            &profile,
            "followers",
            1,
        )
        .await,
        1,
        Reason::NotObserved,
    )?;
    expect(
        user1.following_contains(&p.actor_url).await,
        1,
        Reason::NotObserved,
    )?;
    let followed = post_follow(&jwt, &profile, &cfg.server_base_url, user1.actor_url()).await;
    expect(
        followed.status() == reqwest::StatusCode::CREATED,
        1,
        Reason::RequestFailed,
    )?;
    expect(
        super::mastodon_setup::wait_for_emumet_collection_count(
            &cfg.server_base_url,
            &jwt,
            &profile,
            "following",
            1,
        )
        .await,
        1,
        Reason::NotObserved,
    )?;
    expect(
        user1.followers_contains(&p.actor_url).await,
        1,
        Reason::NotObserved,
    )?;
    let (k0, _encrypted, k0_pem) = db::active_profile_key(&profile).await;
    progress.key(0, &k0);
    progress.done(1, Some(&k0), None);

    // ── 2: at K0 a Create shows up at the peer, and the Accept and the Follow of Emumet's own
    // delivery worker were signed with K0.
    progress.enter(2);
    let (note_at_k0, sent) = send_create(&profile, &p.actor_url, &user1, "before the rotation")
        .await
        .map_err(at(2))?;
    expect(sent == k0, 2, Reason::KeyMismatch)?;
    expect(
        job_signed_with(&profile, "Accept", user1.inbox_url(), &k0).await,
        2,
        Reason::JobKeyMismatch,
    )?;
    expect(
        job_signed_with(&profile, "Follow", user1.inbox_url(), &k0).await,
        2,
        Reason::JobKeyMismatch,
    )?;
    progress.done(2, Some(&k0), Some(&sent));

    // ── 3: a normal rotation (K1). The wait of 2 minutes after the last Update settled is real.
    progress.enter(3);
    let normal = rotate_profile(&profile, "normal").await.map_err(at(3))?;
    progress.evidence.lock().unwrap().operations.normal = Some(normal);
    let result = wait_completed(normal, Duration::from_secs(15 * 60))
        .await
        .map_err(at(3))?;
    let (k1, k1_pem) = {
        let (key_id, _encrypted, pem) = db::active_profile_key(&profile).await;
        (key_id, pem)
    };
    let target = format!("profile:{}", db::profile_numeric_id(&profile).await);
    let unit = unit_of(&result, &target).ok_or(Failure {
        stage: 3,
        reason: Reason::Unexpected,
    })?;
    expect(
        unit["new_key"] == k1.as_str() && k1 != k0,
        3,
        Reason::KeyMismatch,
    )?;
    progress.key(1, &k1);
    let row = user1
        .wait_for_key(&p.actor_url, &k1, &k1_pem)
        .await
        .map_err(at(3))?;
    record_peer(&progress, 3, "new", &row, &k1_pem);
    record_old_key(&progress, 3, &user1, &p.actor_url, &k0, &k0_pem).await;
    progress.done(3, Some(&k1), None);

    // ── 4: after the switch a Create and a Follow of another peer user succeed with K1.
    progress.enter(4);
    let (_note, sent) = send_create(&profile, &p.actor_url, &user1, "after the normal rotation")
        .await
        .map_err(at(4))?;
    expect(sent == k1, 4, Reason::KeyMismatch)?;
    let followed = post_follow(&jwt, &profile, &cfg.server_base_url, user2.actor_url()).await;
    expect(
        followed.status() == reqwest::StatusCode::CREATED,
        4,
        Reason::RequestFailed,
    )?;
    expect(
        super::mastodon_setup::wait_for_emumet_collection_count(
            &cfg.server_base_url,
            &jwt,
            &profile,
            "following",
            2,
        )
        .await,
        4,
        Reason::NotObserved,
    )?;
    expect(
        job_signed_with(&profile, "Follow", user2.inbox_url(), &k1).await,
        4,
        Reason::JobKeyMismatch,
    )?;
    progress.done(4, Some(&k1), Some(&sent));

    // ── 5: an immediate rotation (K2).
    progress.enter(5);
    let follow_before = if kind == PeerKind::Mastodon {
        mark_peer_actor_stale(&progress, &p.actor_url)
            .await
            .map_err(at(5))?;
        let id = peer_follow_id(&p.actor_url)
            .await
            .and_then(|id| id.ok_or(Reason::NotObserved))
            .map_err(at(5))?;
        Some(id)
    } else {
        None
    };
    let immediate = rotate_profile(&profile, "immediate").await.map_err(at(5))?;
    progress.evidence.lock().unwrap().operations.immediate = Some(immediate);
    let result = wait_completed(immediate, Duration::from_secs(5 * 60))
        .await
        .map_err(at(5))?;
    let (k2, k2_pem) = {
        let (key_id, _encrypted, pem) = db::active_profile_key(&profile).await;
        (key_id, pem)
    };
    let unit = unit_of(&result, &target).ok_or(Failure {
        stage: 5,
        reason: Reason::Unexpected,
    })?;
    expect(
        unit["new_key"] == k2.as_str() && k2 != k1,
        5,
        Reason::KeyMismatch,
    )?;
    progress.key(2, &k2);
    // A peer verifies a request with the key it has: the Create follows once it holds K2 (the Update
    // of the immediate rotation is signed with K2 and carries it), as after the normal rotation.
    let row = user1
        .wait_for_key(&p.actor_url, &k2, &k2_pem)
        .await
        .map_err(at(5))?;
    record_peer(&progress, 5, "new", &row, &k2_pem);
    if let Some(before) = follow_before {
        wait_for_peer_refollow(&progress, &p.actor_url, before)
            .await
            .map_err(at(5))?;
    }
    let (_note, sent) = send_create(
        &profile,
        &p.actor_url,
        &user1,
        "after the immediate rotation",
    )
    .await
    .map_err(at(5))?;
    expect(sent == k2, 5, Reason::KeyMismatch)?;
    progress.done(5, Some(&k2), Some(&sent));

    // ── 6 (Mastodon only, before the bulk rotation): the Delete of the Note of stage 2, signed
    // with K2. The observation is required; what it finds is only recorded.
    progress.enter(6);
    if kind == PeerKind::Mastodon {
        let sent = send_delete(&profile, &p.actor_url, &user1, &note_at_k0)
            .await
            .map_err(at(6))?;
        expect(sent == k2, 6, Reason::KeyMismatch)?;
        let observation = observe_delete(&note_at_k0).await.map_err(at(6))?;
        expect(observation.status_columns_present, 6, Reason::NotObserved)?;
        progress.evidence.lock().unwrap().delete_observation = Some(observation);
        progress.done(6, Some(&k2), Some(&sent));
    }

    // ── 7: a bulk rotation of every Profile key and the instance key (K3). The second Profile has
    // the second peer user as its follower, so that every Profile has a follower on the peer.
    progress.enter(7);
    user2.follow(&p2.actor_url).await.map_err(at(7))?;
    expect(
        super::mastodon_setup::wait_for_emumet_collection_count(
            &cfg.server_base_url,
            &jwt,
            &p2.account.profile_id,
            "followers",
            1,
        )
        .await,
        7,
        Reason::NotObserved,
    )?;
    let instance_before = instance_document().await.map_err(at(7))?;
    expect(
        instance_before["publicKey"].is_array(),
        7,
        Reason::Unexpected,
    )?;
    let follow_before = if kind == PeerKind::Mastodon {
        // The follow of the second Profile was accepted a moment ago. Mastodon may fetch the actor
        // again while it handles that Accept; the mark below has to come after that, or the fetch
        // refreshes the stored actor and the Update of the bulk rotation (signed with a key the peer
        // has never seen) is no longer a reason to fetch it again.
        wait_for_peer_follow(&p2.actor_url).await.map_err(at(7))?;
        tokio::time::sleep(Duration::from_secs(10)).await;
        mark_peer_actor_stale(&progress, &p.actor_url)
            .await
            .map_err(at(7))?;
        mark_peer_actor_stale(&progress, &p2.actor_url)
            .await
            .map_err(at(7))?;
        let id = peer_follow_id(&p.actor_url)
            .await
            .and_then(|id| id.ok_or(Reason::NotObserved))
            .map_err(at(7))?;
        Some(id)
    } else {
        None
    };
    let (bulk, preview) = bulk_rotate("immediate").await.map_err(at(7))?;
    progress.evidence.lock().unwrap().operations.bulk = Some(bulk);
    expect(
        preview["profiles"].as_i64() >= Some(2) && preview["instance"] == 1,
        7,
        Reason::Unexpected,
    )?;
    let result = wait_completed(bulk, Duration::from_secs(5 * 60))
        .await
        .map_err(at(7))?;
    let units = result["units"].as_array().ok_or(Failure {
        stage: 7,
        reason: Reason::Unexpected,
    })?;
    let switched = units
        .iter()
        .filter(|unit| unit["outcome"] == "switched")
        .count();
    progress.evidence.lock().unwrap().bulk_units_switched = Some(switched);
    expect(
        switched == units.len() && switched >= 3,
        7,
        Reason::Unexpected,
    )?;

    let (k3, k3_pem) = {
        let (key_id, _encrypted, pem) = db::active_profile_key(&profile).await;
        (key_id, pem)
    };
    let unit = unit_of(&result, &target).ok_or(Failure {
        stage: 7,
        reason: Reason::Unexpected,
    })?;
    expect(
        unit["new_key"] == k3.as_str() && k3 != k2,
        7,
        Reason::KeyMismatch,
    )?;
    progress.key(3, &k3);
    let row = user1
        .wait_for_key(&p.actor_url, &k3, &k3_pem)
        .await
        .map_err(at(7))?;
    record_peer(&progress, 7, "new", &row, &k3_pem);
    let (p2_key, _encrypted, p2_pem) = db::active_profile_key(&p2.account.profile_id).await;
    let row = match user2.wait_for_key(&p2.actor_url, &p2_key, &p2_pem).await {
        Ok(row) => row,
        Err(reason) => {
            let second = format!(
                "profile:{}",
                db::profile_numeric_id(&p2.account.profile_id).await
            );
            let unit = unit_of(&result, &second).map(|unit| unit.to_string());
            let rows = user2.key_rows(&p2.actor_url).await.map_or_else(
                |_| "unreadable".to_string(),
                |rows| {
                    rows.iter()
                        .map(|row| format!("{}|{:?}", row.key_id, row.revoked))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            );
            let age = peer_actor_age_seconds(&user2, &p2.actor_url).await;
            let mut evidence = progress.evidence.lock().unwrap();
            evidence
                .diagnosis
                .push(format!("second profile: unit={unit:?}"));
            evidence.diagnosis.push(format!("second profile: expected={p2_key} peer_rows=[{rows}] peer_actor_fetched_seconds_ago={age:?}"));
            return Err(at(7)(reason));
        }
    };
    record_peer(&progress, 7, "second_profile", &row, &p2_pem);

    // The instance part: `result(op_id)` and the array of `/ap/instance`.
    let instance_unit = unit_of(&result, "instance").ok_or(Failure {
        stage: 7,
        reason: Reason::Unexpected,
    })?;
    let instance_new = instance_unit["new_key"]
        .as_str()
        .ok_or(Failure {
            stage: 7,
            reason: Reason::Unexpected,
        })?
        .to_string();
    let instance_old = instance_unit["old_key"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    progress.key(4, &instance_old);
    progress.key(5, &instance_new);
    let instance_after = instance_document().await.map_err(at(7))?;
    let published: Vec<&str> = instance_after["publicKey"]
        .as_array()
        .map(|keys| keys.iter().filter_map(|key| key["id"].as_str()).collect())
        .unwrap_or_default();
    expect(
        instance_new != instance_old && published.contains(&instance_new.as_str()),
        7,
        Reason::KeyMismatch,
    )?;

    if let Some(before) = follow_before {
        wait_for_peer_refollow(&progress, &p.actor_url, before)
            .await
            .map_err(at(7))?;
    }
    let (_note, sent) = send_create(&profile, &p.actor_url, &user1, "after the bulk rotation")
        .await
        .map_err(at(7))?;
    expect(sent == k3, 7, Reason::KeyMismatch)?;
    progress.done(7, Some(&k3), Some(&sent));
    Ok(())
}

fn record_peer(
    progress: &Progress,
    stage: u8,
    which: &'static str,
    row: &PeerKey,
    expected_pem: &str,
) {
    let key_bits = parse_public_key(&row.pem).map_or(0, |key| key.n().bits());
    progress.evidence.lock().unwrap().peer_rows.push(PeerRow {
        stage,
        which,
        present: true,
        revoked: row.revoked.clone(),
        public_key_matches: same_public_key(&row.pem, expected_pem),
        key_bits,
    });
}

/// The state of the retired key K0 at the peer after the switch (recorded, not judged).
async fn record_old_key(
    progress: &Progress,
    stage: u8,
    peer: &Peer,
    actor_url: &str,
    k0: &str,
    k0_pem: &str,
) {
    let rows = peer.key_rows(actor_url).await.unwrap_or_default();
    let old = rows.into_iter().find(|row| row.key_id == k0);
    let evidence = &mut progress.evidence.lock().unwrap();
    match old {
        Some(row) => evidence.peer_rows.push(PeerRow {
            stage,
            which: "old",
            present: true,
            revoked: row.revoked.clone(),
            public_key_matches: same_public_key(&row.pem, k0_pem),
            key_bits: parse_public_key(&row.pem).map_or(0, |key| key.n().bits()),
        }),
        None => evidence.peer_rows.push(PeerRow {
            stage,
            which: "old",
            present: false,
            revoked: None,
            public_key_matches: false,
            key_bits: 0,
        }),
    }
}

/// Runs the scenario in a task of its own, so that a panic anywhere in it (the helpers of the other
/// scenarios `expect` freely) still produces a typed failure, then writes the evidence and fails the
/// test with a message that carries only the stage and the reason.
pub async fn run_and_report(kind: PeerKind) {
    let progress = Progress::new(kind);
    let task = tokio::spawn(run(kind, progress.clone()));
    let outcome = match task.await {
        Ok(Ok(())) => None,
        Ok(Err(failure)) => Some(failure),
        Err(_) => Some(Failure {
            stage: progress.current_stage(),
            reason: Reason::Unexpected,
        }),
    };
    if let Some(failure) = &outcome {
        progress.fail(failure);
    }
    progress.write();
    if let Some(failure) = outcome {
        panic!(
            "K2-09 failed at stage {} ({:?})",
            failure.stage, failure.reason
        );
    }
}
