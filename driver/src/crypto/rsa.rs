//! RSA signing keys on `aws-lc-rs` (K2-08). The key length is part of the algorithm
//! ([`SigningAlgorithm`]); new keys are RSA-3072. Private keys are stored (encrypted) as PKCS#8 PEM
//! and public keys are published as SubjectPublicKeyInfo PEM, as before. The PEM text is only a
//! transport form built from the DER at the edge: it is never written in source form here.

use super::aws_rsa::{verify_rsa_sha256_spki, AwsRsaKeyGenerator, AwsRsaSigner, RsaBits};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use error_stack::{Report, Result};
use kernel::interfaces::crypto::{
    PreparedSigner, PreparedSignerFactory, RawKeyGenerator, RawKeyPair, SignatureVerifier, Signer,
    SigningAlgorithm,
};
use kernel::KernelError;
use zeroize::Zeroizing;

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";
const PUBLIC_KEY_LABEL: &str = "PUBLIC KEY";

fn internal(what: impl Into<String>) -> Report<KernelError> {
    Report::new(KernelError::Internal).attach_printable(what.into())
}

/// `algorithm` → the RSA modulus size it names. `None` for non-RSA algorithms.
pub fn rsa_bits_of(algorithm: SigningAlgorithm) -> Option<RsaBits> {
    match algorithm {
        SigningAlgorithm::Rsa2048 => Some(RsaBits::Rsa2048),
        SigningAlgorithm::Rsa3072 => Some(RsaBits::Rsa3072),
        SigningAlgorithm::Rsa4096 => Some(RsaBits::Rsa4096),
        SigningAlgorithm::Ed25519 => None,
    }
}

pub fn rsa_algorithm_of(bits: RsaBits) -> SigningAlgorithm {
    match bits {
        RsaBits::Rsa2048 => SigningAlgorithm::Rsa2048,
        RsaBits::Rsa3072 => SigningAlgorithm::Rsa3072,
        RsaBits::Rsa4096 => SigningAlgorithm::Rsa4096,
    }
}

pub(crate) fn pem_encode(label: &str, der: &[u8]) -> Zeroizing<String> {
    let body = STANDARD.encode(der);
    let mut out = String::with_capacity(body.len() + body.len() / 64 + 2 * label.len() + 40);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    Zeroizing::new(out)
}

pub(crate) fn pem_decode(label: &str, pem: &[u8]) -> Result<Zeroizing<Vec<u8>>, KernelError> {
    let text = std::str::from_utf8(pem).map_err(|_| internal("PEM is not valid UTF-8"))?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some(begin.as_str()) {
        return Err(internal(format!("PEM does not start with a {label} block")));
    }
    let mut body = Zeroizing::new(String::new());
    let mut closed = false;
    for line in lines {
        if line == end {
            closed = true;
            break;
        }
        body.push_str(line);
    }
    if !closed {
        return Err(internal(format!("PEM {label} block is not terminated")));
    }
    STANDARD
        .decode(body.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| internal("PEM body is not valid base64"))
}

/// RSA-3072 raw key pair generator (without encryption).
#[derive(Debug, Clone, Copy, Default)]
pub struct RsaRawGenerator;

const GENERATED_BITS: RsaBits = RsaBits::Rsa3072;

impl RawKeyGenerator for RsaRawGenerator {
    fn generate_raw(&self) -> Result<RawKeyPair, KernelError> {
        let pair = AwsRsaKeyGenerator::new(GENERATED_BITS).generate()?;
        Ok(RawKeyPair {
            public_key_pem: pem_encode(PUBLIC_KEY_LABEL, pair.spki_der()).to_string(),
            private_key_pem: Zeroizing::new(
                pem_encode(PRIVATE_KEY_LABEL, pair.pkcs8_der())
                    .as_bytes()
                    .to_vec(),
            ),
            algorithm: rsa_algorithm_of(GENERATED_BITS),
        })
    }

    fn algorithm(&self) -> SigningAlgorithm {
        rsa_algorithm_of(GENERATED_BITS)
    }
}

/// Parses a PKCS#8 PEM private key into an aws-lc signer.
pub fn rsa_signer_from_pem(private_key_pem: &[u8]) -> Result<AwsRsaSigner, KernelError> {
    let der = pem_decode(PRIVATE_KEY_LABEL, private_key_pem)?;
    AwsRsaSigner::from_pkcs8_der(&der)
}

/// RSA signer using PKCS#1 v1.5 + SHA-256 (any supported key length).
#[derive(Debug, Clone, Copy, Default)]
pub struct RsaSigner;

impl Signer for RsaSigner {
    fn sign(&self, data: &[u8], private_key_pem: &[u8]) -> Result<Vec<u8>, KernelError> {
        rsa_signer_from_pem(private_key_pem)?.sign(data)
    }
}

/// Parses an RSA private key once into a signer that holds the parsed key. The algorithm names the
/// expected key length; a key of another length is rejected.
#[derive(Debug, Clone, Copy, Default)]
pub struct RsaPreparedSignerFactory;

impl PreparedSignerFactory for RsaPreparedSignerFactory {
    fn prepare(
        &self,
        private_key_pem: &[u8],
        algorithm: SigningAlgorithm,
    ) -> Result<Box<dyn PreparedSigner>, KernelError> {
        let bits = rsa_bits_of(algorithm)
            .ok_or_else(|| internal(format!("Not an RSA key algorithm: {algorithm}")))?;
        let signer = rsa_signer_from_pem(private_key_pem)?;
        if signer.bits() != bits.bits() {
            return Err(internal(format!(
                "The key is not {algorithm}: it has {} bits",
                signer.bits()
            )));
        }
        Ok(Box::new(RsaPreparedSigner { signer, algorithm }))
    }
}

/// An RSA (PKCS#1 v1.5 + SHA-256) signer over an already parsed key.
struct RsaPreparedSigner {
    signer: AwsRsaSigner,
    algorithm: SigningAlgorithm,
}

impl PreparedSigner for RsaPreparedSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KernelError> {
        self.signer.sign(data)
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }
}

/// RSA signature verifier using PKCS#1 v1.5 + SHA-256 (public keys of 2048 to 8192 bits).
#[derive(Debug, Clone, Copy, Default)]
pub struct RsaVerifier;

impl SignatureVerifier for RsaVerifier {
    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key_pem: &[u8],
    ) -> Result<bool, KernelError> {
        let spki = pem_decode(PUBLIC_KEY_LABEL, public_key_pem)?;
        verify_rsa_sha256_spki(&spki, data, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_generation_defaults_to_rsa3072() {
        let key_pair = RsaRawGenerator.generate_raw().unwrap();
        assert!(key_pair
            .public_key_pem
            .starts_with(&format!("-----BEGIN {PUBLIC_KEY_LABEL}-----")));
        assert!(!key_pair.private_key_pem.is_empty());
        assert_eq!(key_pair.algorithm, SigningAlgorithm::Rsa3072);
        let spki = pem_decode(PUBLIC_KEY_LABEL, key_pair.public_key_pem.as_bytes()).unwrap();
        assert!(
            spki.len() > 3072 / 8,
            "a 3072 bit SPKI is longer than the modulus"
        );
        assert_eq!(
            rsa_signer_from_pem(&key_pair.private_key_pem)
                .unwrap()
                .bits(),
            3072
        );
    }

    #[test]
    fn sign_and_verify() {
        let key_pair = RsaRawGenerator.generate_raw().unwrap();
        let data = b"Hello, ActivityPub!";
        let signature = RsaSigner.sign(data, &key_pair.private_key_pem).unwrap();
        assert!(RsaVerifier
            .verify(data, &signature, key_pair.public_key_pem.as_bytes())
            .unwrap());
        assert!(!RsaVerifier
            .verify(
                b"Tampered message",
                &signature,
                key_pair.public_key_pem.as_bytes()
            )
            .unwrap());
    }

    #[test]
    fn prepared_signer_signs_like_the_per_call_signer_and_checks_the_algorithm() {
        let key_pair = RsaRawGenerator.generate_raw().unwrap();
        let prepared = RsaPreparedSignerFactory
            .prepare(&key_pair.private_key_pem, SigningAlgorithm::Rsa3072)
            .unwrap();
        let data = b"prepared signer";
        // PKCS#1 v1.5 is deterministic: both paths produce the same bytes.
        assert_eq!(
            prepared.sign(data).unwrap(),
            RsaSigner.sign(data, &key_pair.private_key_pem).unwrap()
        );
        assert_eq!(prepared.algorithm(), SigningAlgorithm::Rsa3072);
        assert!(RsaPreparedSignerFactory
            .prepare(&key_pair.private_key_pem, SigningAlgorithm::Ed25519)
            .is_err());
        assert!(
            RsaPreparedSignerFactory
                .prepare(&key_pair.private_key_pem, SigningAlgorithm::Rsa2048)
                .is_err(),
            "the algorithm names the key length"
        );
        assert!(RsaPreparedSignerFactory
            .prepare(b"not a pem", SigningAlgorithm::Rsa3072)
            .is_err());
    }

    #[test]
    fn pem_round_trip_and_rejection() {
        let der = vec![1u8, 2, 3, 4, 5, 250, 251, 252];
        let pem = pem_encode(PUBLIC_KEY_LABEL, &der);
        assert_eq!(
            pem_decode(PUBLIC_KEY_LABEL, pem.as_bytes())
                .unwrap()
                .to_vec(),
            der
        );
        assert!(pem_decode(PRIVATE_KEY_LABEL, pem.as_bytes()).is_err());
        assert!(pem_decode(PUBLIC_KEY_LABEL, b"garbage").is_err());
    }
}
