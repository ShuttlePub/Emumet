//! The Emumet instance actor identity and its signing key (P1 post-relay, K1).
//!
//! * [`EnsureInstanceIdentityUseCase`] runs once at start-up: it creates the identity and its first
//!   key **only when neither exists**, serialized by an advisory lock and backed by database
//!   unique constraints so that concurrent starts produce exactly one identity and one active key.
//!   Every other state — a different configured origin, a missing / extra / damaged key, a key
//!   that cannot be decrypted — is an error that stops the start-up. Nothing is ever repaired by
//!   generating another key (rotation and revocation are K2 and have no entry point here).
//! * [`UnlockInstanceSigningKeyUseCase`] decrypts the active key into an in-process, bounded cache
//!   ([`InstanceKeyCache`]); the delivery worker (S1) signs with it without running the KDF per
//!   request.
//! * [`GetInstanceActorUseCase`] builds the public actor document. It exposes public keys only.
//!
//! Every URL is derived from the configured public origin, never from a request `Host`.

use crate::key_ops::observer::KeyObserving;
use crate::key_ops::signing::{
    select_from_view, unavailable, KeySigning, KeyTarget, KeyView, SigningUnavailable,
};
use crate::key_ops::write::{ensure_eligible, retry_key_write};
use error_stack::Report;
use kernel::activitypub::InstanceActor;
use kernel::interfaces::config::DependOnPublicBaseUrl;
use kernel::interfaces::crypto::{
    DependOnPreparedSignerFactory, DependOnSignatureVerifier, DependOnSigningKeyGenerator,
    PreparedSigner, PreparedSignerFactory, SignatureVerifier, SigningAlgorithm,
    SigningKeyGenerator,
};
use kernel::interfaces::database::{
    DatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::repository::{
    is_version_unavailable, DependOnInstanceIdentityRepository, InstanceIdentityRepository,
    MasterKeyRepository,
};
use kernel::prelude::entity::{
    InstanceIdentity, InstanceOrigin, InstanceSigningKey, InstanceSigningKeyId, KeyLifecycle,
};
use kernel::KernelError;
use std::fmt::{Debug, Display, Formatter};
use std::future::Future;
use std::sync::Arc;

/// Why the stored instance identity was refused. Attached to the error so that callers and tests
/// can tell the cases apart; none of them is repaired automatically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceIdentityProblem {
    /// The stored public origin differs from the configured `PUBLIC_BASE_URL`.
    OriginMismatch,
    /// Keys exist without an identity (impossible through this code; a damaged database).
    KeysWithoutIdentity,
    /// An identity exists but has no active (signing) key: every key is retired or revoked.
    NoActiveKey,
    /// More than one active key (the database unique index forbids it; a damaged database).
    MultipleActiveKeys,
    /// A stored key id URI differs from `{origin}/ap/instance#key-{id}`.
    KeyIdUriMismatch,
    /// The key uses an algorithm other than the RSA-2048 the post-relay contract requires.
    UnsupportedAlgorithm,
    /// The private key cannot be decrypted with the configured master key password.
    UndecryptableKey,
    /// The decrypted private key is not a usable key (cannot be parsed for signing).
    UnparsableKey,
    /// The private key does not belong to the stored public key.
    KeyPairMismatch,
}

impl Display for InstanceIdentityProblem {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OriginMismatch => {
                "the stored instance public origin differs from the configured PUBLIC_BASE_URL"
            }
            Self::KeysWithoutIdentity => "instance signing keys exist without an instance identity",
            Self::NoActiveKey => "the instance identity has no active signing key",
            Self::MultipleActiveKeys => "the instance identity has more than one active key",
            Self::KeyIdUriMismatch => "a stored instance key id differs from the one derived from the origin",
            Self::UnsupportedAlgorithm => "the instance signing key does not use RSA-3072",
            Self::UndecryptableKey => {
                "the instance private key cannot be decrypted with the configured master key password"
            }
            Self::UnparsableKey => "the decrypted instance private key cannot be parsed for signing",
            Self::KeyPairMismatch => "the instance private key does not match the stored public key",
        })
    }
}

fn refuse(problem: InstanceIdentityProblem) -> Report<KernelError> {
    Report::new(KernelError::Internal).attach_printable(problem)
}

/// The active key of a stored identity, after checking everything that can be checked without the
/// master key password. Pure: no key is ever generated here.
pub fn select_active_key<'a>(
    origin: &InstanceOrigin,
    identity: &InstanceIdentity,
    keys: &'a [InstanceSigningKey],
) -> error_stack::Result<&'a InstanceSigningKey, KernelError> {
    if identity.public_origin() != origin {
        return Err(refuse(InstanceIdentityProblem::OriginMismatch));
    }
    if keys
        .iter()
        .any(|key| key.key_id_uri != origin.key_id_uri(key.id()))
    {
        return Err(refuse(InstanceIdentityProblem::KeyIdUriMismatch));
    }
    let mut active = keys.iter().filter(|key| key.is_active());
    let key = active
        .next()
        .ok_or_else(|| refuse(InstanceIdentityProblem::NoActiveKey))?;
    if active.next().is_some() {
        return Err(refuse(InstanceIdentityProblem::MultipleActiveKeys));
    }
    if *key.algorithm() != SigningAlgorithm::Rsa3072 {
        return Err(refuse(InstanceIdentityProblem::UnsupportedAlgorithm));
    }
    Ok(key)
}

// ---------------------------------------------------------------------------
// The unlocked key
// ---------------------------------------------------------------------------

/// The unlocked instance signing key: the private key is decrypted **and parsed once** into a
/// [`PreparedSigner`], so signing with it neither runs the KDF nor parses the PEM again. The parsed
/// key lives in memory only (it zeroizes itself on drop) and `Debug` never prints it.
///
/// This is the handle boundary of K2: a revoked or retired key is replaced by selecting another
/// handle under a different key id / revision, and nothing else holds key material.
pub struct UnlockedInstanceSigningKey {
    key_id: InstanceSigningKeyId,
    revision: i64,
    key_id_uri: String,
    algorithm: SigningAlgorithm,
    signer: Arc<dyn PreparedSigner>,
}

impl UnlockedInstanceSigningKey {
    pub fn key_id(&self) -> &InstanceSigningKeyId {
        &self.key_id
    }

    pub fn revision(&self) -> i64 {
        self.revision
    }

    /// The `keyId` of the signatures made with this key.
    pub fn key_id_uri(&self) -> &str {
        &self.key_id_uri
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    /// Signs with the parsed key (the S1 sender signs every attempt through this). No KDF, no PEM
    /// parse.
    pub fn sign(&self, data: &[u8]) -> error_stack::Result<Vec<u8>, KernelError> {
        self.signer.sign(data)
    }
}

impl Debug for UnlockedInstanceSigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedInstanceSigningKey")
            .field("key_id_uri", &self.key_id_uri)
            .field("revision", &self.revision)
            .field("signer", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

const SELF_CHECK_PAYLOAD: &[u8] = b"emumet instance key self check";

pub trait UnlockInstanceSigningKeyUseCase:
    KeySigning + DependOnPreparedSignerFactory + DependOnSignatureVerifier + DependOnPublicBaseUrl
{
    /// The unlocked active key. The KDF runs only on a cache miss (first use or after the TTL), on
    /// the decrypt pool, under the master key password version the key is written under. A key that
    /// cannot sign right now fails with a [`SigningUnavailable`] reason (see
    /// [`unavailable`]): no key is ever generated to replace it.
    fn unlock_instance_signing_key(
        &self,
    ) -> impl Future<Output = error_stack::Result<Arc<UnlockedInstanceSigningKey>, KernelError>> + Send
    {
        async move {
            let origin = InstanceOrigin::parse(self.public_base_url().as_str())?;
            let mut executor = self.database_connection().connection().await?;
            let repository = self.instance_identity_repository();
            let identity = repository
                .find_identity(&mut executor)
                .await?
                .ok_or_else(|| {
                    Report::new(KernelError::Internal)
                        .attach_printable("the instance identity has not been provisioned")
                })?;
            let keys = repository.find_signing_keys(&mut executor).await?;
            let key = select_active_key(&origin, &identity, &keys)?;
            let view = KeyView {
                owner: crate::key_ops::signing::SigningOwner::Instance,
                target: KeyTarget::Instance(key.id().clone()),
                revision: *key.revision(),
                key_id_uri: key.key_id_uri.clone(),
                algorithm: *key.algorithm(),
                pw_version: key.lifecycle.pw_version,
                encrypted: key.encrypted_private_key().clone(),
                marked: key.lifecycle.is_marked(),
            };
            let selection = select_from_view(self, &mut executor, Some(view)).await?;
            drop(executor);

            let signer = match selection.material.prepared() {
                Some(signer) => signer.clone(),
                None => {
                    // Parsed once here; the PEM stays in the cache entry (zeroized on drop).
                    let signer: Arc<dyn PreparedSigner> = Arc::from(
                        self.prepared_signer_factory()
                            .prepare(selection.material.pem(), *key.algorithm())
                            .map_err(|e| {
                                e.attach_printable(InstanceIdentityProblem::UnparsableKey)
                            })?,
                    );
                    let signature = signer.sign(SELF_CHECK_PAYLOAD).map_err(|e| {
                        e.attach_printable(InstanceIdentityProblem::KeyPairMismatch)
                    })?;
                    let matches = self
                        .signature_verifier()
                        .verify(
                            SELF_CHECK_PAYLOAD,
                            &signature,
                            key.public_key_pem.as_bytes(),
                        )
                        .unwrap_or(false);
                    if !matches {
                        return Err(refuse(InstanceIdentityProblem::KeyPairMismatch));
                    }
                    selection.material.attach_prepared(signer).clone()
                }
            };
            Ok(Arc::new(UnlockedInstanceSigningKey {
                key_id: key.id().clone(),
                revision: *key.revision(),
                key_id_uri: key.key_id_uri.clone(),
                algorithm: *key.algorithm(),
                signer,
            }))
        }
    }
}

impl<T> UnlockInstanceSigningKeyUseCase for T where
    T: KeySigning
        + DependOnPreparedSignerFactory
        + DependOnSignatureVerifier
        + DependOnPublicBaseUrl
{
}

// ---------------------------------------------------------------------------
// Provisioning
// ---------------------------------------------------------------------------

/// What [`EnsureInstanceIdentityUseCase::ensure_instance_identity`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceIdentityReport {
    /// `true` when this call created the identity and its key (first start).
    pub created: bool,
    /// The `keyId` of the active key.
    pub key_id_uri: String,
    /// Why the key could not be unlocked at start-up, when it could not (the process keeps
    /// running; instance signing fails with this reason until it can).
    pub unavailable: Option<SigningUnavailable>,
    /// The identity does not exist yet and could not be created because the write version is not
    /// visible to this process while versioned key ciphertext exists (E1-P IN6): the start-up goes
    /// on and the caller repeats the call once a version is visible. `key_id_uri` is empty.
    pub deferred: bool,
}

pub trait EnsureInstanceIdentityUseCase:
    'static
    + Clone
    + Sync
    + Send
    + KeyObserving
    + DependOnTransactionManager
    + DependOnInstanceIdentityRepository
    + DependOnSigningKeyGenerator
    + DependOnPublicBaseUrl
    + UnlockInstanceSigningKeyUseCase
{
    /// Creates the identity and its first key if (and only if) neither exists, then proves that the
    /// stored state is usable: the origin matches, exactly one active key, its private part is
    /// decryptable and belongs to the public key. The unlocked key is left in the cache.
    ///
    /// Any structural inconsistency is an error. An undecryptable key or a master key password
    /// version this process cannot see is **not** a missing key: nothing is regenerated, the existing
    /// rows are left untouched and the report carries the reason (E1-P IN7).
    fn ensure_instance_identity(
        &self,
    ) -> impl Future<Output = error_stack::Result<InstanceIdentityReport, KernelError>> + Send + '_
    {
        async move {
            let origin = InstanceOrigin::parse(self.public_base_url().as_str())?;
            let created = {
                let mut executor = self.database_connection().connection().await?;
                let repository = self.instance_identity_repository();
                let identity = repository.find_identity(&mut executor).await?;
                let keys = repository.find_signing_keys(&mut executor).await?;
                drop(executor);
                match identity {
                    Some(identity) => {
                        select_active_key(&origin, &identity, &keys)?;
                        false
                    }
                    None if !keys.is_empty() => {
                        return Err(refuse(InstanceIdentityProblem::KeysWithoutIdentity));
                    }
                    None => match self.create_instance_identity(&origin).await {
                        Ok(created) => created,
                        Err(report) if is_version_unavailable(&report) => {
                            let versioned = {
                                let mut executor = self.database_connection().connection().await?;
                                !self
                                    .master_key_repository()
                                    .active_key_versions(&mut executor)
                                    .await?
                                    .is_empty()
                            };
                            if !versioned {
                                return Err(report);
                            }
                            tracing::warn!(
                                "the instance identity is not created yet: no master key version this \
                                 process can write is visible; it is retried when one is"
                            );
                            return Ok(InstanceIdentityReport {
                                created: false,
                                key_id_uri: String::new(),
                                unavailable: Some(SigningUnavailable::NoActiveKey),
                                deferred: true,
                            });
                        }
                        Err(report) => return Err(report),
                    },
                }
            };
            let key_id_uri = {
                let mut executor = self.database_connection().connection().await?;
                let repository = self.instance_identity_repository();
                let identity = repository
                    .find_identity(&mut executor)
                    .await?
                    .ok_or_else(|| refuse(InstanceIdentityProblem::KeysWithoutIdentity))?;
                let keys = repository.find_signing_keys(&mut executor).await?;
                select_active_key(&origin, &identity, &keys)?
                    .key_id_uri
                    .clone()
            };
            match self.unlock_instance_signing_key().await {
                Ok(_) => Ok(InstanceIdentityReport {
                    created,
                    key_id_uri,
                    unavailable: None,
                    deferred: false,
                }),
                Err(report) => match unavailable(&report) {
                    Some(reason) => {
                        tracing::warn!(%reason, "the instance signing key cannot be unlocked");
                        Ok(InstanceIdentityReport {
                            created,
                            key_id_uri,
                            unavailable: Some(reason),
                            deferred: false,
                        })
                    }
                    None => Err(report),
                },
            }
        }
    }

    /// W4: the identity and its first key in one transaction, the key prepared before it under the
    /// write version. Returns whether this call created them (another process may have won).
    fn create_instance_identity<'a>(
        &'a self,
        origin: &'a InstanceOrigin,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send + 'a {
        async move {
            retry_key_write(self, |ticket| {
                let deps = self.clone();
                let origin = origin.clone();
                async move {
                    let worker = deps.clone();
                    let key_pair = deps
                        .key_runtime()
                        .pools()
                        .run_key(move || worker.signing_key_generator().generate(&ticket.password))
                        .await
                        .map_err(|e| {
                            Report::new(KernelError::Internal)
                                .attach_printable(format!("key generation task failed: {e}"))
                        })??;
                    let version = ticket.version;
                    let tx_deps = deps.clone();
                    deps.transaction_manager()
                        .transaction(move |executor| {
                            let deps = tx_deps;
                            Box::pin(async move {
                                let repository = deps.instance_identity_repository();
                                repository.lock_provisioning(executor).await?;
                                if repository.find_identity(executor).await?.is_some() {
                                    return Ok(false);
                                }
                                let now = time::OffsetDateTime::now_utc();
                                let key_id = InstanceSigningKeyId::generate();
                                let signing_key = InstanceSigningKey::new(
                                    key_id.clone(),
                                    1,
                                    deps.signing_key_generator().algorithm(),
                                    Some(key_pair.encrypted_private_key),
                                    key_pair.public_key_pem,
                                    origin.key_id_uri(&key_id),
                                    now,
                                    None,
                                    None,
                                    KeyLifecycle::new_active(now, version),
                                );
                                repository
                                    .create_identity(
                                        executor,
                                        &InstanceIdentity::new(origin.clone(), now),
                                    )
                                    .await?;
                                repository
                                    .create_signing_key(executor, &signing_key)
                                    .await?;
                                ensure_eligible(&deps, executor).await?;
                                Ok(true)
                            })
                        })
                        .await
                }
            })
            .await
        }
    }
}

impl<T> EnsureInstanceIdentityUseCase for T where
    T: 'static
        + Clone
        + Sync
        + Send
        + KeyObserving
        + DependOnTransactionManager
        + DependOnInstanceIdentityRepository
        + DependOnSigningKeyGenerator
        + DependOnPublicBaseUrl
        + UnlockInstanceSigningKeyUseCase
{
}

// ---------------------------------------------------------------------------
// Actor document
// ---------------------------------------------------------------------------

pub trait GetInstanceActorUseCase:
    'static + Sync + Send + DependOnInstanceIdentityRepository + DependOnPublicBaseUrl
{
    /// The public instance actor document: id `{PUBLIC_BASE_URL}/ap/instance`, type `Application`,
    /// and every published (not revoked) public key: the active one and any retired ones. The stored state is validated on every read, so
    /// a damaged or mismatching identity is a 500 rather than a document with wrong URLs.
    fn get_instance_actor(
        &self,
    ) -> impl Future<Output = error_stack::Result<InstanceActor, KernelError>> + Send {
        async move {
            let origin = InstanceOrigin::parse(self.public_base_url().as_str())?;
            let mut executor = self.database_connection().connection().await?;
            let repository = self.instance_identity_repository();
            let identity = repository
                .find_identity(&mut executor)
                .await?
                .ok_or_else(|| {
                    Report::new(KernelError::Internal)
                        .attach_printable("the instance identity has not been provisioned")
                })?;
            let keys = repository.find_signing_keys(&mut executor).await?;
            drop(executor);
            select_active_key(&origin, &identity, &keys)?;
            Ok(InstanceActor::new(
                origin.actor_id(),
                keys.iter()
                    .filter(|key| key.is_published())
                    .map(|key| (key.key_id_uri.clone(), key.public_key_pem.clone())),
            ))
        }
    }
}

impl<T> GetInstanceActorUseCase for T where
    T: 'static + Sync + Send + DependOnInstanceIdentityRepository + DependOnPublicBaseUrl
{
}

#[cfg(test)]
mod tests;
