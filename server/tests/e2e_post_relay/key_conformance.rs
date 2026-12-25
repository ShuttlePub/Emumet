//! K2-13 (5b): what the instance key of a real relay delivery looks like on the wire. The mock P1
//! receiver gets a real signed request from the source-built server, and the instance actor
//! document is the real `/ap/instance` of that server. The checks are the contract of the key
//! (post-relay-v1 section 3.3), made on the request and the document, not on the result of an
//! operation: `publicKey` is an array, the key that the keyId selects is an RSA-3072 key, the keyId
//! has the form `{origin}/ap/instance#key-{opaque}`, the signature header names `rsa-sha256` and
//! covers exactly `(request-target) host date digest`, and that key verifies the signature.
//!
//! Run alone and privately by the `key-relay-conformance` job (E1-V 6.6):
//!   T1_PRIVATE_DIR=<0700 dir> T1_FILTER=k2_13_5b_instance_key_conformance bash e2e/post-relay/run.sh
use super::receiver::TARGET;
use super::stack::PUBLIC;
use super::world::*;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

/// The parameters of a Cavage `Signature` header (`keyId="..",algorithm=".."`).
fn parameters(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = header.trim();
    while let Some((key, after)) = rest.split_once("=\"") {
        let Some((value, tail)) = after.split_once('"') else {
            break;
        };
        out.insert(
            key.trim().trim_start_matches(',').trim().to_string(),
            value.to_string(),
        );
        rest = tail.trim_start_matches(',').trim();
    }
    out
}

/// The name of the first check that failed (a fixed word of this file, nothing from the request).
type Check = Result<(), &'static str>;

fn ensure(condition: bool, name: &'static str) -> Check {
    if condition {
        Ok(())
    } else {
        Err(name)
    }
}

/// The checks of the contract. A failure carries only the fixed name of the check, so that the
/// job can publish where it failed without publishing anything of the request or the document.
async fn conformance(w: &World, a: &Linked) -> Check {
    let activity = w.peer.note("instance key conformance");
    let response = w.peer.deliver_json(&w.server, &a.profile, &activity).await;
    ensure(response.status() == 202, "delivery_accepted")?;
    let accepted = w.receiver.wait_accepted(1, Duration::from_secs(60)).await;
    let request = &accepted[0];

    let header = request.headers.get("signature").ok_or("signature_header")?;
    let signature = parameters(header);
    let key_id = signature.get("keyId").ok_or("key_id_parameter")?.clone();
    let instance_actor = format!("{PUBLIC}/ap/instance");

    // The keyId: `{origin}/ap/instance#key-{opaque}`.
    let opaque = key_id
        .strip_prefix(&format!("{instance_actor}#key-"))
        .ok_or("key_id_form")?;
    ensure(
        !opaque.is_empty()
            && opaque
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "key_id_opaque",
    )?;
    // The algorithm and the covered headers.
    ensure(
        signature.get("algorithm").map(String::as_str) == Some("rsa-sha256"),
        "algorithm",
    )?;
    ensure(
        signature.get("headers").map(String::as_str) == Some("(request-target) host date digest"),
        "covered_headers",
    )?;

    // The real instance actor document: `publicKey` is an array and the keyId selects an
    // RSA-3072 key whose owner is the instance actor.
    let document: Value = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| "document_client")?
        .get(w.server.url("/ap/instance"))
        .header("accept", "application/activity+json")
        .send()
        .await
        .map_err(|_| "document_fetch")?
        .json()
        .await
        .map_err(|_| "document_json")?;
    ensure(document["id"] == instance_actor.as_str(), "document_id")?;
    let keys = document["publicKey"].as_array().ok_or("public_key_array")?;
    ensure(!keys.is_empty(), "public_key_not_empty")?;
    let mut ids: Vec<&str> = keys.iter().filter_map(|k| k["id"].as_str()).collect();
    ensure(ids.len() == keys.len(), "every_key_has_an_id")?;
    ids.sort_unstable();
    ids.dedup();
    ensure(ids.len() == keys.len(), "key_ids_distinct")?;
    let key = keys
        .iter()
        .find(|k| k["id"] == key_id.as_str())
        .ok_or("key_selected_by_key_id")?;
    ensure(key["owner"] == instance_actor.as_str(), "key_owner")?;
    let pem = key["publicKeyPem"].as_str().ok_or("public_key_pem")?;
    let public = rsa::RsaPublicKey::from_public_key_pem(pem).map_err(|_| "spki_public_key")?;
    ensure(public.n().bits() == 3072, "rsa_3072")?;

    // The signature verifies with that key over the signing string of the request itself.
    let digest = format!(
        "SHA-256={}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            Sha256::digest(&request.outer_body)
        )
    );
    ensure(
        request.headers.get("digest") == Some(&digest),
        "digest_header",
    )?;
    let signing_string = format!(
        "(request-target): post {TARGET}\nhost: {}\ndate: {}\ndigest: {}",
        request.headers.get("host").ok_or("host_header")?,
        request.headers.get("date").ok_or("date_header")?,
        digest,
    );
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature.get("signature").ok_or("signature_parameter")?,
    )
    .map_err(|_| "signature_base64")?;
    VerifyingKey::<Sha256>::new(public)
        .verify(
            signing_string.as_bytes(),
            &Signature::try_from(raw.as_slice()).map_err(|_| "signature_size")?,
        )
        .map_err(|_| "signature_verifies")?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn k2_13_5b_instance_key_conformance() {
    // A panic of the stack (setup, linking, a helper that asserts) is reported by the stage it
    // happened in: the job log of this test is private, so a fixed word is all that is published.
    let stage = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
    let body = {
        let stage = stage.clone();
        tokio::spawn(async move {
            let w = World::setup().await;
            stage.store(1, std::sync::atomic::Ordering::SeqCst);
            let a = w.linked("k2135b", 0).await;
            stage.store(2, std::sync::atomic::Ordering::SeqCst);
            conformance(&w, &a).await
        })
    };
    let outcome = match body.await {
        Ok(outcome) => outcome,
        Err(_) => Err(match stage.load(std::sync::atomic::Ordering::SeqCst) {
            0 => "panic_in_stack_setup",
            1 => "panic_in_linking",
            _ => "panic_in_delivery_or_checks",
        }),
    };
    // The job publishes this document (fixed words only) next to the checked test result.
    if let Ok(dir) = std::env::var("KEY_CONFORMANCE_EVIDENCE_DIR") {
        let document = serde_json::json!({
            "version": 1,
            "ok": outcome.is_ok(),
            "failed_check": outcome.err(),
        });
        let _ = std::fs::write(
            std::path::Path::new(&dir).join("key-conformance.json"),
            serde_json::to_string_pretty(&document).unwrap(),
        );
    }
    assert!(outcome.is_ok(), "the instance key conformance check failed");
}
