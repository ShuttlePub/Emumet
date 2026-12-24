//! RSA key handling on `aws-lc-rs` (E1-V K2-08, S1). Generation, PKCS#8 / SPKI DER, PKCS#1 v1.5 +
//! SHA-256 signing and verification. The key length is an argument (default 3072).
//!
//! These types are not wired into the DI yet (S2). Everything is DER: private keys never take a
//! textual form here, and the PKCS#8 bytes live in `Zeroizing` buffers.

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize, PublicKey};
use aws_lc_rs::signature::{
    KeyPair as _, UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256,
};
use error_stack::{Report, Result};
use kernel::KernelError;
use zeroize::Zeroizing;

/// Supported RSA modulus sizes. The default is [`RsaBits::Rsa3072`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RsaBits {
    Rsa2048,
    #[default]
    Rsa3072,
    Rsa4096,
}

impl RsaBits {
    pub const fn bits(self) -> usize {
        match self {
            Self::Rsa2048 => 2048,
            Self::Rsa3072 => 3072,
            Self::Rsa4096 => 4096,
        }
    }

    const fn key_size(self) -> KeySize {
        match self {
            Self::Rsa2048 => KeySize::Rsa2048,
            Self::Rsa3072 => KeySize::Rsa3072,
            Self::Rsa4096 => KeySize::Rsa4096,
        }
    }
}

fn internal(what: &str) -> Report<KernelError> {
    Report::new(KernelError::Internal).attach_printable(what.to_owned())
}

/// A generated key pair in DER form.
pub struct AwsRsaKeyPair {
    pkcs8_der: Zeroizing<Vec<u8>>,
    spki_der: Vec<u8>,
    bits: RsaBits,
}

impl AwsRsaKeyPair {
    /// PKCS#8 (`PrivateKeyInfo`, version 1) DER of the private key.
    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    /// SubjectPublicKeyInfo DER of the public key.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    pub fn bits(&self) -> RsaBits {
        self.bits
    }
}

/// Generates RSA key pairs (non-FIPS aws-lc build).
#[derive(Debug, Clone, Copy, Default)]
pub struct AwsRsaKeyGenerator {
    bits: RsaBits,
}

impl AwsRsaKeyGenerator {
    pub const fn new(bits: RsaBits) -> Self {
        Self { bits }
    }

    pub fn bits(&self) -> RsaBits {
        self.bits
    }

    pub fn generate(&self) -> Result<AwsRsaKeyPair, KernelError> {
        let key = KeyPair::generate(self.bits.key_size())
            .map_err(|_| internal("RSA key generation failed"))?;
        let pkcs8 = AsDer::<Pkcs8V1Der>::as_der(&key)
            .map_err(|_| internal("PKCS#8 encoding of the private key failed"))?;
        let spki = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(key.public_key())
            .map_err(|_| internal("SPKI encoding of the public key failed"))?;
        Ok(AwsRsaKeyPair {
            pkcs8_der: Zeroizing::new(pkcs8.as_ref().to_vec()),
            spki_der: spki.as_ref().to_vec(),
            bits: self.bits,
        })
    }
}

/// PKCS#1 v1.5 + SHA-256 signer over a parsed private key.
pub struct AwsRsaSigner {
    key: KeyPair,
    rng: SystemRandom,
}

impl std::fmt::Debug for AwsRsaSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsRsaSigner")
            .field("modulus_len", &self.key.public_modulus_len())
            .finish_non_exhaustive()
    }
}

impl AwsRsaSigner {
    /// Parses a PKCS#8 DER private key. Rejects keys that are not RSA.
    pub fn from_pkcs8_der(pkcs8_der: &[u8]) -> Result<Self, KernelError> {
        let key = KeyPair::from_pkcs8(pkcs8_der)
            .map_err(|_| internal("Failed to parse the PKCS#8 RSA private key"))?;
        Ok(Self {
            key,
            rng: SystemRandom::new(),
        })
    }

    /// Modulus length in bits.
    pub fn bits(&self) -> usize {
        self.key.public_modulus_len() * 8
    }

    pub fn spki_der(&self) -> Result<Vec<u8>, KernelError> {
        AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(self.key.public_key())
            .map(|der| der.as_ref().to_vec())
            .map_err(|_| internal("SPKI encoding of the public key failed"))
    }

    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KernelError> {
        let mut signature = vec![0u8; self.key.public_modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &self.rng, data, &mut signature)
            .map_err(|_| internal("RSA signing failed"))?;
        Ok(signature)
    }
}

/// Verifies a PKCS#1 v1.5 + SHA-256 signature against an SPKI DER public key (2048–8192 bits).
/// `Ok(false)` is a signature mismatch; an unparsable key is an error.
pub fn verify_rsa_sha256_spki(
    spki_der: &[u8],
    data: &[u8],
    signature: &[u8],
) -> Result<bool, KernelError> {
    let public = PublicKey::from_der(spki_der)
        .map_err(|_| internal("Failed to parse the RSA public key (SPKI DER)"))?;
    // aws-lc verifies against the RFC 8017 `RSAPublicKey` encoding.
    let key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public.as_ref());
    Ok(key.verify(data, signature).is_ok())
}
