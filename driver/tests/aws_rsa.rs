//! S1 checks of the aws-lc RSA types (E1-V K2-08). An integration test target, so that it builds
//! without the e2e fixtures the library unit tests include.

use driver::crypto::{verify_rsa_sha256_spki, AwsRsaKeyGenerator, AwsRsaSigner, RsaBits};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::sign::{Signer, Verifier};

#[test]
fn generated_3072_key_round_trips_through_pkcs8_and_signs() {
    let pair = AwsRsaKeyGenerator::default().generate().unwrap();
    assert_eq!(pair.bits(), RsaBits::Rsa3072);
    let signer = AwsRsaSigner::from_pkcs8_der(pair.pkcs8_der()).unwrap();
    assert_eq!(signer.bits(), 3072);
    assert_eq!(signer.spki_der().unwrap(), pair.spki_der());
    let signature = signer.sign(b"payload").unwrap();
    assert_eq!(signature.len(), 384);
    assert!(verify_rsa_sha256_spki(pair.spki_der(), b"payload", &signature).unwrap());
    assert!(!verify_rsa_sha256_spki(pair.spki_der(), b"other", &signature).unwrap());
}

#[test]
fn key_length_is_an_argument() {
    let pair = AwsRsaKeyGenerator::new(RsaBits::Rsa2048)
        .generate()
        .unwrap();
    assert_eq!(
        AwsRsaSigner::from_pkcs8_der(pair.pkcs8_der())
            .unwrap()
            .bits(),
        2048
    );
}

#[test]
fn a_non_rsa_or_garbage_key_is_rejected() {
    assert!(AwsRsaSigner::from_pkcs8_der(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_err());
    assert!(verify_rsa_sha256_spki(b"not der", b"x", b"y").is_err());
}

#[test]
fn aws_lc_signature_verifies_in_openssl_and_back() {
    let pair = AwsRsaKeyGenerator::default().generate().unwrap();
    let signer = AwsRsaSigner::from_pkcs8_der(pair.pkcs8_der()).unwrap();
    let signature = signer.sign(b"interop").unwrap();
    let public = PKey::public_key_from_der(pair.spki_der()).unwrap();
    assert_eq!(public.bits(), 3072);
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public).unwrap();
    verifier.update(b"interop").unwrap();
    assert!(verifier.verify(&signature).unwrap());

    let key = PKey::from_rsa(Rsa::generate(3072).unwrap()).unwrap();
    let pkcs8 = key.private_key_to_pkcs8().unwrap();
    let spki = key.public_key_to_der().unwrap();
    let mut openssl_signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    openssl_signer.update(b"interop").unwrap();
    let signature = openssl_signer.sign_to_vec().unwrap();
    assert!(verify_rsa_sha256_spki(&spki, b"interop", &signature).unwrap());
    let imported = AwsRsaSigner::from_pkcs8_der(&pkcs8).unwrap();
    assert_eq!(imported.bits(), 3072);
    assert_eq!(imported.spki_der().unwrap(), spki);
}
