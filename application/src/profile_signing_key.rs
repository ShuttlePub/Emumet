//! Profile-owned actor signing keys (P1, ADR profile-actor-identity).
//!
//! Keys are generated at Profile creation (W1 personal, W2 organisation) and by the self-repair
//! pass ([`EnsureProfileSigningKeysUseCase`], W3) for Profiles that have none. Every write of key
//! material goes through the master key write gate: the key is prepared under the write version
//! outside any transaction (on the key pool), stored with the version it is written under, and the
//! whole attempt is redone when the version changes under it (see [`crate::key_ops::write`]). Keys
//! are not exposed through any HTTP route and no generic "sign anything" API is built on top of
//! them: signing happens only inside the delivery worker ([`SignProfileRequestUseCase`]).

use crate::key_ops::observer::KeyObserving;
use crate::key_ops::signing::{select_signing_key, KeySigning, SigningOwner, SCHEME};
use crate::key_ops::write::{ensure_eligible, retry_key_write, WriteTicket};
use error_stack::Report;
use kernel::activitypub::ActorUrlBuilder;
use kernel::interfaces::config::DependOnPublicBaseUrl;
use kernel::interfaces::crypto::{
    DependOnSigningKeyGenerator, GeneratedKeyPair, SigningAlgorithm, SigningKeyGenerator,
};
use kernel::interfaces::database::{
    DatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::http_signing::{
    DependOnHttpSigner, HttpSigner, HttpSigningRequest, HttpSigningResponse,
};
use kernel::interfaces::repository::{
    DependOnMasterKeyRepository, DependOnProfileSigningKeyRepository, MasterKeyRepository,
};
use kernel::prelude::entity::{
    KeyLifecycle, KeyOpaque, MasterKeyVersionId, Nanoid, Profile, ProfileId, ProfileSigningKey,
    ProfileSigningKeyRepository, SigningKeyId,
};
use kernel::KernelError;
use std::future::Future;

/// The public part of a Profile actor key as published in the actor document.
#[derive(Debug, Clone)]
pub struct PublicKeyInfo {
    pub id: String,
    pub owner: String,
    pub public_key_pem: String,
}

/// A key pair generated and encrypted under the write version, not yet stored.
pub struct PreparedProfileKey {
    pub key_pair: GeneratedKeyPair,
    pub pw_version: MasterKeyVersionId,
    pub opaque: KeyOpaque,
}

pub trait CreateProfileSigningKeyUseCase:
    'static
    + Sync
    + Send
    + Clone
    + KeyObserving
    + DependOnProfileSigningKeyRepository
    + DependOnSigningKeyGenerator
    + DependOnPublicBaseUrl
{
    /// Generate and store the Profile's key inside the caller's transaction. Fails with
    /// `Concurrency` when the Profile already has an active key (database unique index), so a
    /// second generation never silently replaces an existing identity key. Prefer preparing the key
    /// before the transaction ([`Self::prepare_profile_key`]) so that generation does not run
    /// while a transaction is open.
    fn create_profile_signing_key(
        &self,
        executor: &mut <<Self as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
        profile_id: ProfileId,
        profile_nanoid: &Nanoid<Profile>,
        algorithm: SigningAlgorithm,
    ) -> impl Future<Output = error_stack::Result<ProfileSigningKey, KernelError>> + Send {
        async move {
            let ticket = crate::key_ops::write::write_ticket(self).await?;
            let prepared = self.prepare_profile_key(ticket).await?;
            self.store_profile_signing_key(
                executor,
                profile_id,
                profile_nanoid,
                algorithm,
                prepared,
            )
            .await
        }
    }

    /// CPU-heavy key generation and encryption under the write version of `ticket`, on the key
    /// pool and outside any transaction (RSA generation must not eat the time budget of a
    /// gate-holding transaction).
    fn prepare_profile_key(
        &self,
        ticket: WriteTicket,
    ) -> impl Future<Output = error_stack::Result<PreparedProfileKey, KernelError>> + Send {
        async move {
            let worker = self.clone();
            let version = ticket.version;
            let key_pair = self
                .key_runtime()
                .pools()
                .run_key(move || worker.signing_key_generator().generate(&ticket.password))
                .await
                .map_err(|e| {
                    Report::new(KernelError::Internal)
                        .attach_printable(format!("key generation task failed: {e}"))
                })??;
            Ok(PreparedProfileKey {
                key_pair,
                pw_version: version,
                opaque: KeyOpaque::generate(),
            })
        }
    }

    /// Stores a key prepared by [`Self::prepare_profile_key`]. The write gate trigger rejects it
    /// (`WriteVersionChanged`) when the write version moved since the preparation, and the process
    /// must still be eligible (OB7) when the row is written.
    fn store_profile_signing_key(
        &self,
        executor: &mut <<Self as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
        profile_id: ProfileId,
        profile_nanoid: &Nanoid<Profile>,
        algorithm: SigningAlgorithm,
        prepared: PreparedProfileKey,
    ) -> impl Future<Output = error_stack::Result<ProfileSigningKey, KernelError>> + Send {
        async move {
            let key_id_uri = ActorUrlBuilder::for_profile(
                self.public_base_url().as_str(),
                profile_nanoid.as_ref(),
            )
            .key_id(&prepared.opaque);
            let now = time::OffsetDateTime::now_utc();
            let signing_key = ProfileSigningKey::new(
                SigningKeyId::default(),
                profile_id,
                algorithm,
                Some(prepared.key_pair.encrypted_private_key),
                prepared.key_pair.public_key_pem,
                key_id_uri,
                now,
                None,
                None,
                1,
                KeyLifecycle::new_active(now, prepared.pw_version),
            );
            self.profile_signing_key_repository()
                .create(executor, &signing_key)
                .await?;
            ensure_eligible(self, executor).await?;
            Ok(signing_key)
        }
    }
}

impl<T: ?Sized> CreateProfileSigningKeyUseCase for T where
    T: 'static
        + Sync
        + Send
        + Clone
        + KeyObserving
        + DependOnProfileSigningKeyRepository
        + DependOnSigningKeyGenerator
        + DependOnPublicBaseUrl
{
}

/// Result of [`EnsureProfileSigningKeysUseCase::ensure_profile_signing_keys`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileKeyProvisioningReport {
    /// Keys generated by this run (Profiles that had no active key).
    pub created: usize,
    /// The run did nothing because the process is degraded or not eligible (self-repair stops).
    pub skipped_degraded: bool,
}

/// Self-repair of Profile keys (E1-P G7, W3; also the one-time provisioning of the P4 cutover).
///
/// Generates a key for every Profile that has **no active key** and for no other Profile (a Profile
/// whose active key is marked undecryptable has one and is never regenerated: that is a rebuild).
/// It is idempotent: after the first run a repeat creates nothing and never replaces an existing
/// key (the unique active-key index is the backstop). Each Profile is one attempt of its own,
/// serialized by an advisory lock, so two server processes starting together cannot both generate;
/// the key, a system audit event and the `key_self_repaired` notification are written in one
/// transaction. A degraded process does not repair (it cannot tell a missing key from one it just
/// cannot read). No Update activity is ever created.
pub trait EnsureProfileSigningKeysUseCase:
    'static
    + Clone
    + Sync
    + Send
    + CreateProfileSigningKeyUseCase
    + DependOnTransactionManager
    + DependOnMasterKeyRepository
{
    fn ensure_profile_signing_keys(
        &self,
    ) -> impl Future<Output = error_stack::Result<ProfileKeyProvisioningReport, KernelError>> + Send + '_
    {
        async move {
            let mut created = 0usize;
            loop {
                let batch = {
                    let mut conn = self.database_connection().connection().await?;
                    let visible = self.key_runtime().ring().visible_versions();
                    if self
                        .master_key_repository()
                        .is_degraded(&mut conn, &visible)
                        .await?
                    {
                        return Ok(ProfileKeyProvisioningReport {
                            created,
                            skipped_degraded: true,
                        });
                    }
                    self.profile_signing_key_repository()
                        .find_profiles_without_active_key(&mut conn, 100)
                        .await?
                };
                if batch.is_empty() {
                    break;
                }
                let mut progressed = false;
                for (profile_id, nanoid) in batch {
                    if self.repair_profile_key(profile_id, nanoid).await? {
                        created += 1;
                        progressed = true;
                    }
                }
                if !progressed {
                    break;
                }
            }
            Ok(ProfileKeyProvisioningReport {
                created,
                skipped_degraded: false,
            })
        }
    }

    /// One Profile: true when a key was created, false when another process created it first.
    fn repair_profile_key(
        &self,
        profile_id: ProfileId,
        nanoid: String,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send + '_ {
        async move {
            retry_key_write(self, |ticket| {
                let (profile_id, nanoid) = (profile_id.clone(), nanoid.clone());
                async move {
                    let prepared = self.prepare_profile_key(ticket).await?;
                    let deps = self.clone();
                    self.transaction_manager()
                        .transaction(move |executor| {
                            Box::pin(async move {
                                deps.profile_signing_key_repository()
                                    .lock_provisioning(executor)
                                    .await?;
                                let already = deps
                                    .profile_signing_key_repository()
                                    .find_active_by_profile_id(executor, &profile_id)
                                    .await?;
                                if !already.is_empty() {
                                    return Ok(false);
                                }
                                let key = deps
                                    .store_profile_signing_key(
                                        executor,
                                        profile_id.clone(),
                                        &Nanoid::<Profile>::new(nanoid.clone()),
                                        SigningAlgorithm::Rsa3072,
                                        prepared,
                                    )
                                    .await?;
                                let target = format!("profile:{}", profile_id.as_ref());
                                let master = deps.master_key_repository();
                                master
                                    .append_event(
                                        executor,
                                        "key_self_repaired",
                                        "system",
                                        "profile_without_active_key",
                                        serde_json::json!({
                                            "profile_id": profile_id.as_ref(),
                                            "key_id_uri": key.key_id_uri,
                                        }),
                                    )
                                    .await?;
                                master
                                    .open_notification(
                                        executor,
                                        "key_self_repaired",
                                        &target,
                                        "profile_without_active_key",
                                    )
                                    .await?;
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

impl<T> EnsureProfileSigningKeysUseCase for T where
    T: 'static
        + Clone
        + Sync
        + Send
        + CreateProfileSigningKeyUseCase
        + DependOnTransactionManager
        + DependOnMasterKeyRepository
{
}

pub trait GetProfilePublicKeyUseCase:
    'static + Sync + Send + DependOnProfileSigningKeyRepository + DependOnPublicBaseUrl
{
    fn get_profile_public_key_info(
        &self,
        profile_id: &ProfileId,
        profile_nanoid: &Nanoid<Profile>,
    ) -> impl Future<Output = error_stack::Result<PublicKeyInfo, KernelError>> + Send {
        async move {
            let mut executor = self.database_connection().connection().await?;
            let key = self
                .profile_signing_key_repository()
                .find_active_by_profile_id(&mut executor, profile_id)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    Report::new(KernelError::NotFound)
                        .attach_printable("No active signing key found for profile")
                })?;
            let owner = ActorUrlBuilder::for_profile(
                self.public_base_url().as_str(),
                profile_nanoid.as_ref(),
            )
            .actor_id();
            Ok(PublicKeyInfo {
                id: key.key_id_uri,
                owner,
                public_key_pem: key.public_key_pem,
            })
        }
    }
}

impl<T> GetProfilePublicKeyUseCase for T where
    T: 'static + Sync + Send + DependOnProfileSigningKeyRepository + DependOnPublicBaseUrl
{
}

/// Signs an outgoing HTTP request with the Profile's active key. Internal building block for the
/// Profile delivery worker (P3o); not reachable from any route.
///
/// The key is chosen by [`select_signing_key`]: when no key can sign the error carries a
/// [`crate::key_ops::signing::SigningUnavailable`] reason (see
/// [`crate::key_ops::signing::unavailable`]) and the caller decides whether the attempt counts.
pub trait SignProfileRequestUseCase: KeySigning + DependOnHttpSigner {
    /// Signs the request of a claimed delivery job (E1-R SG1). An Update fixed to a key signs with that
    /// key (and the lock of its own rotation lets it through); every other job signs with the active
    /// key. Never fails: what happened is returned as the input of the decision transaction.
    fn sign_for_job<'a>(
        &'a self,
        claim: &'a kernel::prelude::entity::ClaimedProfileDeliveryJob,
        request: HttpSigningRequest,
    ) -> impl Future<
        Output = (
            Option<HttpSigningResponse>,
            crate::key_ops::decision::SigningInput,
        ),
    > + Send
           + 'a {
        use crate::key_ops::decision::{signing_input_of, SigningInput};
        async move {
            let selected = async {
                let mut executor = self.database_connection().connection().await?;
                match &claim.key_update {
                    Some(fixed) => {
                        crate::key_ops::signing::select_fixed_profile_key(
                            self,
                            &mut executor,
                            &claim.sender,
                            &fixed.signing_key_id,
                            fixed.signing_key_revision,
                            fixed.operation_id,
                        )
                        .await
                    }
                    None => {
                        select_signing_key(
                            self,
                            &mut executor,
                            &SigningOwner::Profile(claim.sender.clone()),
                            SCHEME,
                        )
                        .await
                    }
                }
            }
            .await;
            let selection = match selected {
                Ok(selection) => selection,
                Err(error) => return (None, signing_input_of(&error)),
            };
            let key = match &selection.target {
                crate::key_ops::signing::KeyTarget::Profile(id) => {
                    kernel::prelude::entity::KeyRef::Profile(id.clone())
                }
                crate::key_ops::signing::KeyTarget::Instance(id) => {
                    kernel::prelude::entity::KeyRef::Instance(id.clone())
                }
            };
            match self
                .http_signer()
                .sign(
                    &request,
                    selection.material.pem(),
                    &selection.key_id_uri,
                    &selection.algorithm,
                )
                .await
            {
                Ok(signature) => (
                    Some(signature),
                    SigningInput::Signed {
                        key,
                        revision: selection.revision,
                    },
                ),
                Err(error) => {
                    tracing::warn!(error = ?error, "signing a delivery request failed");
                    (None, SigningInput::Internal)
                }
            }
        }
    }

    fn sign_as_profile(
        &self,
        profile_id: &ProfileId,
        request: HttpSigningRequest,
    ) -> impl Future<Output = error_stack::Result<HttpSigningResponse, KernelError>> + Send {
        async move {
            let mut executor = self.database_connection().connection().await?;
            let selection = select_signing_key(
                self,
                &mut executor,
                &SigningOwner::Profile(profile_id.clone()),
                SCHEME,
            )
            .await?;
            drop(executor);
            self.http_signer()
                .sign(
                    &request,
                    selection.material.pem(),
                    &selection.key_id_uri,
                    &selection.algorithm,
                )
                .await
        }
    }
}

impl<T> SignProfileRequestUseCase for T where T: KeySigning + DependOnHttpSigner {}
