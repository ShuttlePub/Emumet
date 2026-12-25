use crate::KernelError;
use error_stack::Result;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Supported signing algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SigningAlgorithm {
    Rsa2048,
    #[default]
    Rsa3072,
    Rsa4096,
    Ed25519,
}

impl std::fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa2048 => write!(f, "rsa2048"),
            Self::Rsa3072 => write!(f, "rsa3072"),
            Self::Rsa4096 => write!(f, "rsa4096"),
            Self::Ed25519 => write!(f, "ed25519"),
        }
    }
}

/// Encrypted private key with metadata for decryption
#[derive(Clone, Serialize, Deserialize)]
pub struct EncryptedPrivateKey {
    /// Base64-encoded ciphertext (encrypted PEM)
    pub ciphertext: String,
    /// Base64-encoded nonce (12 bytes for AES-GCM)
    pub nonce: String,
    /// Base64-encoded salt (16 bytes for Argon2id)
    pub salt: String,
    /// Algorithm used to generate the key pair
    pub algorithm: SigningAlgorithm,
}

impl std::fmt::Debug for EncryptedPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedPrivateKey")
            .field("ciphertext", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .finish()
    }
}

/// Generated key pair with public key in PEM format and encrypted private key
pub struct GeneratedKeyPair {
    /// Public key in PEM format
    pub public_key_pem: String,
    /// Encrypted private key with metadata
    pub encrypted_private_key: EncryptedPrivateKey,
}

/// Raw key pair before encryption (private key is zeroized on drop)
pub struct RawKeyPair {
    /// Public key in PEM format
    pub public_key_pem: String,
    /// Private key in PEM format (zeroized on drop)
    pub private_key_pem: Zeroizing<Vec<u8>>,
    /// Algorithm used to generate the key pair
    pub algorithm: SigningAlgorithm,
}

/// Trait for providing master password
pub trait PasswordProvider: Send + Sync {
    fn get_password(&self) -> Result<Zeroizing<Vec<u8>>, KernelError>;
}

/// Attached to the error of a decryption whose ciphertext does not authenticate (a wrong password
/// for the version it is written under, a damaged ciphertext, or a malformed envelope). Key
/// derivation and resource failures do not carry it: they say nothing about the ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadFailed;

pub fn is_aead_failed(report: &error_stack::Report<KernelError>) -> bool {
    report.downcast_ref::<AeadFailed>().is_some()
}

/// What a [`MasterKeyRing`] saw of the password files at one refresh (E1-P OB2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RingObservation {
    /// Registered versions whose password this process can now read.
    pub visible: Vec<crate::entity::MasterKeyVersionId>,
    /// Whether the `current` slot file was usable (present, permitted, non-empty).
    pub current_usable: bool,
    /// Whether the `next` slot file was usable.
    pub next_usable: bool,
}

/// The master key passwords by version (E1-P F1/F2). A version is identified by a fingerprint of
/// the password and the version's salt, never by the file it was read from. The ring is refreshed
/// by the observer (O1); between refreshes it answers from what the last refresh verified.
pub trait MasterKeyRing: Send + Sync {
    /// The password of `version`, if this process can see it.
    fn password_for(
        &self,
        version: crate::entity::MasterKeyVersionId,
    ) -> Option<Zeroizing<Vec<u8>>>;

    /// The versions this process can see (the last refresh).
    fn visible_versions(&self) -> Vec<crate::entity::MasterKeyVersionId>;

    /// The password of the `current` slot, for the first registration of a version (IN2).
    fn current_password(&self) -> Result<Zeroizing<Vec<u8>>, KernelError>;

    /// Compares `candidate` with the usable `next` slot in constant time. `None` when the slot is
    /// absent or unusable (E1-P F3 (1)).
    fn next_matches(&self, candidate: &[u8]) -> Option<bool>;

    /// Compares two byte strings in constant time (a password and a registered fingerprint).
    fn constant_time_eq(&self, a: &[u8], b: &[u8]) -> bool;

    /// A fingerprint of `password` under `salt` (Argon2id, 32 bytes).
    fn fingerprint(&self, password: &[u8], salt: &[u8]) -> Result<Vec<u8>, KernelError>;

    /// Re-reads the password files and matches them against the registered `versions`.
    fn refresh(
        &self,
        versions: &[crate::repository::MasterKeyVersion],
    ) -> Result<RingObservation, KernelError>;
}

/// Trait for raw key pair generation (without encryption)
pub trait RawKeyGenerator: Send + Sync {
    /// Generate a new raw key pair (unencrypted)
    fn generate_raw(&self) -> Result<RawKeyPair, KernelError>;

    /// Returns the algorithm used by this generator
    fn algorithm(&self) -> SigningAlgorithm;
}

/// Trait for encrypting/decrypting private keys
pub trait KeyEncryptor: Send + Sync {
    fn encrypt(
        &self,
        private_key_pem: &[u8],
        password: &[u8],
        algorithm: SigningAlgorithm,
    ) -> Result<EncryptedPrivateKey, KernelError>;

    fn decrypt(
        &self,
        encrypted: &EncryptedPrivateKey,
        password: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KernelError>;
}

/// Trait for signing data with a private key
pub trait Signer: Send + Sync {
    /// Sign data using PKCS#1 v1.5 + SHA-256 (for RSA) or Ed25519
    fn sign(&self, data: &[u8], private_key_pem: &[u8]) -> Result<Vec<u8>, KernelError>;
}

/// A private key that has already been parsed and is ready to sign: signing with it does not parse
/// the PEM again. It lives in memory only and must not expose or print the key.
pub trait PreparedSigner: Send + Sync {
    /// Signs data with the same scheme as [`Signer::sign`] (PKCS#1 v1.5 + SHA-256 for RSA).
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KernelError>;

    fn algorithm(&self) -> SigningAlgorithm;
}

/// Parses a private key PEM once into a [`PreparedSigner`]. Used by the long-lived instance key
/// cache; the per-call [`Signer`] used for Profile keys is unchanged.
pub trait PreparedSignerFactory: Send + Sync {
    fn prepare(
        &self,
        private_key_pem: &[u8],
        algorithm: SigningAlgorithm,
    ) -> Result<Box<dyn PreparedSigner>, KernelError>;
}

/// Trait for verifying signatures with a public key
pub trait SignatureVerifier: Send + Sync {
    /// Verify a signature using the public key
    fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key_pem: &[u8],
    ) -> Result<bool, KernelError>;
}

// --- DI Traits ---

pub trait DependOnPasswordProvider: Send + Sync {
    type PasswordProvider: PasswordProvider;
    fn password_provider(&self) -> &Self::PasswordProvider;
}

pub trait DependOnRawKeyGenerator: Send + Sync {
    type RawKeyGenerator: RawKeyGenerator;
    fn raw_key_generator(&self) -> &Self::RawKeyGenerator;
}

pub trait DependOnKeyEncryptor: Send + Sync {
    type KeyEncryptor: KeyEncryptor;
    fn key_encryptor(&self) -> &Self::KeyEncryptor;
}

pub trait DependOnSigner: Send + Sync {
    type Signer: Signer;
    fn signer(&self) -> &Self::Signer;
}

pub trait DependOnPreparedSignerFactory: Send + Sync {
    type PreparedSignerFactory: PreparedSignerFactory;
    fn prepared_signer_factory(&self) -> &Self::PreparedSignerFactory;
}

pub trait DependOnSignatureVerifier: Send + Sync {
    type SignatureVerifier: SignatureVerifier;
    fn signature_verifier(&self) -> &Self::SignatureVerifier;
}

/// Signing key pair generator composed from [`RawKeyGenerator`] + [`KeyEncryptor`].
///
/// Blanket-implemented for any type that implements both [`DependOnRawKeyGenerator`]
/// and [`DependOnKeyEncryptor`]. (ADR 0006 Stage 8: moved from adapter to kernel.)
pub trait SigningKeyGenerator: Send + Sync {
    /// Generate a new key pair, encrypting the private key with the given password
    fn generate(&self, password: &[u8]) -> error_stack::Result<GeneratedKeyPair, KernelError>;

    /// Returns the algorithm used by this generator
    fn algorithm(&self) -> SigningAlgorithm;
}

impl<T> SigningKeyGenerator for T
where
    T: DependOnRawKeyGenerator + DependOnKeyEncryptor + Send + Sync,
{
    fn generate(&self, password: &[u8]) -> error_stack::Result<GeneratedKeyPair, KernelError> {
        let raw = self.raw_key_generator().generate_raw()?;
        let encrypted =
            self.key_encryptor()
                .encrypt(&raw.private_key_pem, password, raw.algorithm)?;
        Ok(GeneratedKeyPair {
            public_key_pem: raw.public_key_pem,
            encrypted_private_key: encrypted,
        })
    }

    fn algorithm(&self) -> SigningAlgorithm {
        self.raw_key_generator().algorithm()
    }
}

pub trait DependOnSigningKeyGenerator: Send + Sync {
    type SigningKeyGenerator: SigningKeyGenerator;
    fn signing_key_generator(&self) -> &Self::SigningKeyGenerator;
}

impl<T> DependOnSigningKeyGenerator for T
where
    T: DependOnRawKeyGenerator + DependOnKeyEncryptor + Send + Sync,
{
    type SigningKeyGenerator = Self;
    fn signing_key_generator(&self) -> &Self::SigningKeyGenerator {
        self
    }
}
