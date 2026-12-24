//! K2-08 (K8): Profile and instance keys are RSA-3072 on aws-lc-rs. Generation, SPKI public key
//! PEM, PKCS#8 round trip with immediate encryption, interoperability with the `openssl` command
//! line in both directions (a missing `openssl` fails the test), and the algorithm / key length
//! specification. The signing and verifying path of the HTTP signature code is covered by
//! `http_signing::tests`, which uses the same production generator.

use driver::crypto::{
    rsa_algorithm_of, rsa_bits_of, Argon2Encryptor, AwsRsaKeyGenerator, RsaBits,
    RsaPreparedSignerFactory, RsaRawGenerator, RsaSigner, RsaVerifier,
};
use kernel::interfaces::crypto::{
    KeyEncryptor, PreparedSignerFactory, RawKeyGenerator, SignatureVerifier, Signer,
    SigningAlgorithm,
};
use openssl::pkey::PKey;
use std::path::Path;
use std::process::Command;

fn openssl(args: &[&str], dir: &Path) -> std::process::Output {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the openssl command line tool must be installed for this test")
}

#[test]
fn k8_generated_key_is_rsa3072_with_a_spki_public_key_pem() {
    let pair = RsaRawGenerator.generate_raw().unwrap();
    assert_eq!(pair.algorithm, SigningAlgorithm::Rsa3072);
    assert_eq!(RsaRawGenerator.algorithm(), SigningAlgorithm::Rsa3072);
    let public = PKey::public_key_from_pem(pair.public_key_pem.as_bytes()).unwrap();
    assert_eq!(public.bits(), 3072);
    let begin = ["-----BEGIN ", "PUBLIC KEY", "-----"].concat();
    assert!(pair.public_key_pem.starts_with(&begin));
    assert_eq!(SigningAlgorithm::default(), SigningAlgorithm::Rsa3072);
}

#[test]
fn k8_pkcs8_round_trip_and_immediate_encryption() {
    let pair = RsaRawGenerator.generate_raw().unwrap();
    let password = b"k8 test password, generated at run time: 7f3a91c2";
    let encrypted = Argon2Encryptor::default()
        .encrypt(&pair.private_key_pem, password, pair.algorithm)
        .unwrap();
    let stored = serde_json::to_string(&serde_json::json!({
        "ciphertext": encrypted.ciphertext,
        "nonce": encrypted.nonce,
        "salt": encrypted.salt,
    }))
    .unwrap();
    let plain_b64 = base64_of(&pair.private_key_pem);
    assert!(
        !stored.contains(&plain_b64[..64]),
        "the stored form must not contain the plaintext key"
    );
    let decrypted = Argon2Encryptor::default()
        .decrypt(&encrypted, password)
        .unwrap();
    assert_eq!(decrypted.as_slice(), pair.private_key_pem.as_slice());
    let signer = RsaPreparedSignerFactory
        .prepare(&decrypted, SigningAlgorithm::Rsa3072)
        .unwrap();
    let signature = signer.sign(b"after the round trip").unwrap();
    assert!(RsaVerifier
        .verify(
            b"after the round trip",
            &signature,
            pair.public_key_pem.as_bytes()
        )
        .unwrap());
}

fn base64_of(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn k8_openssl_command_line_interoperates_in_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();

    // aws-lc signs, `openssl dgst -verify` checks.
    let pair = RsaRawGenerator.generate_raw().unwrap();
    std::fs::write(path.join("data.bin"), b"k8 interop payload").unwrap();
    std::fs::write(path.join("pub-aws.pem"), pair.public_key_pem.as_bytes()).unwrap();
    let signature = RsaSigner
        .sign(b"k8 interop payload", &pair.private_key_pem)
        .unwrap();
    std::fs::write(path.join("sig-aws.bin"), &signature).unwrap();
    let out = openssl(
        &[
            "dgst",
            "-sha256",
            "-verify",
            "pub-aws.pem",
            "-signature",
            "sig-aws.bin",
            "data.bin",
        ],
        path,
    );
    assert!(
        out.status.success(),
        "openssl rejected the aws-lc signature: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // `openssl` generates a 3072 bit key and signs, aws-lc verifies and also imports the PKCS#8 key.
    assert!(openssl(&["genrsa", "-out", "key-ossl.pem", "3072"], path)
        .status
        .success());
    assert!(openssl(
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "key-ossl.pem",
            "-out",
            "key-ossl-pkcs8.pem"
        ],
        path
    )
    .status
    .success());
    assert!(openssl(
        &[
            "pkey",
            "-in",
            "key-ossl.pem",
            "-pubout",
            "-out",
            "pub-ossl.pem"
        ],
        path
    )
    .status
    .success());
    assert!(openssl(
        &[
            "dgst",
            "-sha256",
            "-sign",
            "key-ossl.pem",
            "-out",
            "sig-ossl.bin",
            "data.bin"
        ],
        path
    )
    .status
    .success());
    let ossl_signature = std::fs::read(path.join("sig-ossl.bin")).unwrap();
    let ossl_public = std::fs::read(path.join("pub-ossl.pem")).unwrap();
    assert!(RsaVerifier
        .verify(b"k8 interop payload", &ossl_signature, &ossl_public)
        .unwrap());
    let ossl_private = std::fs::read(path.join("key-ossl-pkcs8.pem")).unwrap();
    assert_eq!(
        RsaSigner
            .sign(b"k8 interop payload", &ossl_private)
            .unwrap(),
        ossl_signature,
        "PKCS#1 v1.5 is deterministic: the imported key signs identically"
    );
}

#[test]
fn k8_algorithm_names_the_scheme_and_the_key_length() {
    assert_eq!(
        rsa_bits_of(SigningAlgorithm::Rsa2048),
        Some(RsaBits::Rsa2048)
    );
    assert_eq!(
        rsa_bits_of(SigningAlgorithm::Rsa3072),
        Some(RsaBits::Rsa3072)
    );
    assert_eq!(
        rsa_bits_of(SigningAlgorithm::Rsa4096),
        Some(RsaBits::Rsa4096)
    );
    assert_eq!(rsa_bits_of(SigningAlgorithm::Ed25519), None);
    for bits in [RsaBits::Rsa2048, RsaBits::Rsa3072, RsaBits::Rsa4096] {
        assert_eq!(rsa_bits_of(rsa_algorithm_of(bits)), Some(bits));
    }
    assert_eq!(
        serde_json::to_string(&SigningAlgorithm::Rsa3072).unwrap(),
        "\"rsa3072\"",
        "the database stores the algorithm as rsa<length>"
    );
    let pair = AwsRsaKeyGenerator::new(RsaBits::Rsa2048)
        .generate()
        .unwrap();
    let pem = RsaRawGenerator.generate_raw().unwrap().private_key_pem;
    assert!(
        RsaPreparedSignerFactory
            .prepare(&pem, SigningAlgorithm::Rsa2048)
            .is_err(),
        "a 3072 bit key is not an rsa2048 key"
    );
    assert!(RsaPreparedSignerFactory
        .prepare(&pem, SigningAlgorithm::Ed25519)
        .is_err());
    assert_eq!(pair.bits(), RsaBits::Rsa2048);
}
