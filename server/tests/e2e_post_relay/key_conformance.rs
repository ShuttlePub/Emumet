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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the T1 stack: bash e2e/post-relay/run.sh"]
async fn k2_13_5b_instance_key_conformance() {
    let w = World::setup().await;
    let a = w.linked("k2135b", 0).await;
    let activity = w.peer.note("instance key conformance");
    let response = w.peer.deliver_json(&w.server, &a.profile, &activity).await;
    assert_eq!(response.status(), 202);
    let accepted = w.receiver.wait_accepted(1, Duration::from_secs(60)).await;
    let request = &accepted[0];

    let header = request
        .headers
        .get("signature")
        .expect("the relay request carries a Signature header");
    let signature = parameters(header);
    let key_id = signature.get("keyId").expect("keyId").clone();
    let instance_actor = format!("{PUBLIC}/ap/instance");

    // The keyId: `{origin}/ap/instance#key-{opaque}`.
    let opaque = key_id
        .strip_prefix(&format!("{instance_actor}#key-"))
        .unwrap_or_else(|| panic!("keyId is not {{origin}}/ap/instance#key-{{opaque}}: {key_id}"));
    assert!(
        !opaque.is_empty()
            && opaque
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "the opaque part of the keyId is a URL-safe token: {opaque}"
    );
    // The algorithm and the covered headers.
    assert_eq!(
        signature.get("algorithm").map(String::as_str),
        Some("rsa-sha256")
    );
    assert_eq!(
        signature.get("headers").map(String::as_str),
        Some("(request-target) host date digest"),
        "the signature covers exactly these headers, in this order"
    );

    // The real instance actor document: `publicKey` is an array and the keyId selects an
    // RSA-3072 key whose owner is the instance actor.
    let document: Value = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
        .get(w.server.url("/ap/instance"))
        .header("accept", "application/activity+json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(document["id"], instance_actor.as_str());
    let keys = document["publicKey"]
        .as_array()
        .expect("`publicKey` of the instance actor is an array");
    assert!(!keys.is_empty());
    let mut ids: Vec<&str> = keys.iter().filter_map(|k| k["id"].as_str()).collect();
    assert_eq!(ids.len(), keys.len(), "every key has an id");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), keys.len(), "the key ids are distinct");
    let key = keys
        .iter()
        .find(|k| k["id"] == key_id.as_str())
        .expect("the keyId of the signature selects a key of the document");
    assert_eq!(key["owner"], instance_actor.as_str());
    let pem = key["publicKeyPem"].as_str().expect("publicKeyPem");
    let public = rsa::RsaPublicKey::from_public_key_pem(pem).expect("an SPKI public key");
    assert_eq!(public.n().bits(), 3072, "the instance key is RSA-3072");

    // The signature verifies with that key over the signing string of the request itself.
    let digest = format!(
        "SHA-256={}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            Sha256::digest(&request.outer_body)
        )
    );
    assert_eq!(request.headers.get("digest"), Some(&digest));
    let signing_string = format!(
        "(request-target): post {TARGET}\nhost: {}\ndate: {}\ndigest: {}",
        request.headers.get("host").expect("host"),
        request.headers.get("date").expect("date"),
        digest,
    );
    let raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        signature.get("signature").expect("signature"),
    )
    .expect("a base64 signature");
    VerifyingKey::<Sha256>::new(public)
        .verify(
            signing_string.as_bytes(),
            &Signature::try_from(raw.as_slice()).expect("a signature of the key size"),
        )
        .expect("the instance key verifies the signature of the relay request");
}
