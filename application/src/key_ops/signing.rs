//! Choosing and unlocking a signing key (E1-0 section 3, E1-R SG1/SG2).
//!
//! The judgement runs on every call, in this order, and the first rule that applies decides:
//!
//! 1. no active key: [`SigningUnavailable::NoActiveKey`];
//! 2. the process is degraded (it can see none of the master key password versions the active keys
//!    are written under): [`SigningUnavailable::Degraded`], even when the key is cached;
//! 3. the owner is locked (the lock row does not exist before S3, so this never applies yet);
//! 4. the key carries an undecryptable mark: [`SigningUnavailable::Undecryptable`];
//! 5. the key is in the process cache by `(key id, revision)`: sign;
//! 6. otherwise unlock it on the decrypt pool. A version this process cannot see is
//!    [`SigningUnavailable::VersionUnavailable`] and changes nothing in the database; an
//!    authentication failure under a version the fingerprint verified marks the key `aead`
//!    (with a notification, in its own transaction) and is [`SigningUnavailable::Undecryptable`].
//!
//! The database state decides before the cache does: a key whose row changed revision is no longer
//! the cached one, and a degraded process stops signing even with warm keys.

use super::runtime::DependOnKeyRuntime;
use error_stack::Report;
use kernel::interfaces::crypto::{
    is_aead_failed, DependOnKeyEncryptor, EncryptedPrivateKey, KeyEncryptor, PreparedSigner,
    SigningAlgorithm,
};
use kernel::interfaces::database::{DependOnTransactionManager, TransactionManager};
use kernel::interfaces::repository::{
    DependOnInstanceIdentityRepository, DependOnKeyOpsRepository, DependOnMasterKeyRepository,
    DependOnProfileSigningKeyRepository, KeyOpsRepository, LockMode, MasterKeyRepository,
};
use kernel::prelude::entity::{
    InstanceIdentityRepository, InstanceSigningKeyId, MasterKeyVersionId, ProfileId,
    ProfileSigningKeyRepository, SigningKeyId, UndecryptableReason, DEFAULT_KEY_SCHEME,
};
use kernel::KernelError;
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

/// Why no key can sign right now. Attached to the error (see [`unavailable`]); none of them
/// regenerates a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningUnavailable {
    NoActiveKey,
    /// The process cannot see the master key password version any active key needs.
    Degraded,
    /// The owner's keys are being rotated. Not produced before the owner state lock exists (S3).
    Locked,
    Undecryptable,
    /// This key's version is not visible to this process (or the process is not eligible to
    /// decrypt). The database is unchanged.
    VersionUnavailable,
}

impl std::fmt::Display for SigningUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoActiveKey => "no active signing key",
            Self::Degraded => "the process is degraded (no usable master key password version)",
            Self::Locked => "the owner's signing keys are locked",
            Self::Undecryptable => "the signing key cannot be decrypted",
            Self::VersionUnavailable => "the master key password version of the key is not visible",
        })
    }
}

pub fn signing_unavailable(reason: SigningUnavailable) -> Report<KernelError> {
    let context = match reason {
        SigningUnavailable::NoActiveKey => KernelError::NotFound,
        SigningUnavailable::Locked | SigningUnavailable::VersionUnavailable => KernelError::Timeout,
        SigningUnavailable::Degraded | SigningUnavailable::Undecryptable => KernelError::Internal,
    };
    Report::new(context)
        .attach(reason)
        .attach_printable(reason.to_string())
}

/// When a [`SigningUnavailable::Locked`] owner's keys are expected to be available again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockedUntil(pub OffsetDateTime);

pub fn locked(retry_after: OffsetDateTime) -> Report<KernelError> {
    signing_unavailable(SigningUnavailable::Locked).attach(LockedUntil(retry_after))
}

pub fn locked_until(report: &Report<KernelError>) -> Option<OffsetDateTime> {
    report.downcast_ref::<LockedUntil>().map(|until| until.0)
}

/// The reason a report carries, if it is a "cannot sign right now" report.
pub fn unavailable(report: &Report<KernelError>) -> Option<SigningUnavailable> {
    report.downcast_ref::<SigningUnavailable>().copied()
}

/// An unlocked private key. The PEM is zeroized on drop and never printed; a parsed signer may be
/// attached once so that signing does not parse the PEM again.
pub struct KeyMaterial {
    pem: Zeroizing<Vec<u8>>,
    prepared: OnceLock<Arc<dyn PreparedSigner>>,
}

impl KeyMaterial {
    pub fn new(pem: Zeroizing<Vec<u8>>) -> Self {
        Self {
            pem,
            prepared: OnceLock::new(),
        }
    }

    pub fn pem(&self) -> &[u8] {
        &self.pem
    }

    pub fn prepared(&self) -> Option<&Arc<dyn PreparedSigner>> {
        self.prepared.get()
    }

    /// Attaches the parsed signer the first time; later callers keep the first one.
    pub fn attach_prepared(&self, signer: Arc<dyn PreparedSigner>) -> &Arc<dyn PreparedSigner> {
        let _ = self.prepared.set(signer);
        self.prepared.get().expect("set above or earlier")
    }
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("pem", &"[REDACTED]")
            .finish()
    }
}

/// Default lifetime of a cached key (SA-10).
pub const SIGNING_KEY_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
/// Default bound of the cache.
pub const SIGNING_KEY_CACHE_MAX_ENTRIES: usize = 1024;

type Slot = Arc<Mutex<Option<(Instant, Arc<KeyMaterial>)>>>;

/// The process-wide cache of unlocked keys, by `(key id, revision)`. A load of one key never blocks
/// the lookup of another, and concurrent misses of the same key load it once.
pub struct SigningKeyCache {
    slots: StdMutex<HashMap<(String, i64), Slot>>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for SigningKeyCache {
    fn default() -> Self {
        Self::new(SIGNING_KEY_CACHE_MAX_ENTRIES, SIGNING_KEY_CACHE_TTL)
    }
}

impl SigningKeyCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            slots: StdMutex::new(HashMap::new()),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    /// A fresh cached key, without loading anything.
    pub async fn get(&self, key: &(String, i64)) -> Option<Arc<KeyMaterial>> {
        self.get_at(Instant::now(), key).await
    }

    pub(crate) async fn get_at(
        &self,
        now: Instant,
        key: &(String, i64),
    ) -> Option<Arc<KeyMaterial>> {
        let slot = self.slots.lock().unwrap().get(key).cloned()?;
        let guard = slot.lock().await;
        match &*guard {
            Some((loaded_at, material)) if now.saturating_duration_since(*loaded_at) < self.ttl => {
                Some(material.clone())
            }
            _ => None,
        }
    }

    /// The cached key, or the one `load` produces (an error is not cached).
    pub async fn get_or_try_load<F, Fut>(
        &self,
        key: (String, i64),
        load: F,
    ) -> error_stack::Result<Arc<KeyMaterial>, KernelError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = error_stack::Result<KeyMaterial, KernelError>>,
    {
        self.get_or_try_load_at(Instant::now(), key, load).await
    }

    pub(crate) async fn get_or_try_load_at<F, Fut>(
        &self,
        now: Instant,
        key: (String, i64),
        load: F,
    ) -> error_stack::Result<Arc<KeyMaterial>, KernelError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = error_stack::Result<KeyMaterial, KernelError>>,
    {
        let slot = {
            let mut slots = self.slots.lock().unwrap();
            if slots.len() >= self.max_entries && !slots.contains_key(&key) {
                self.evict(now, &mut slots);
            }
            slots.entry(key).or_default().clone()
        };
        let mut guard = slot.lock().await;
        if let Some((loaded_at, material)) = &*guard {
            if now.saturating_duration_since(*loaded_at) < self.ttl {
                return Ok(material.clone());
            }
        }
        *guard = None;
        let material = Arc::new(load().await?);
        *guard = Some((now, material.clone()));
        Ok(material)
    }

    /// Drops expired and empty entries, then the oldest ones until there is room. A slot that is
    /// being loaded (locked) is kept.
    fn evict(&self, now: Instant, slots: &mut HashMap<(String, i64), Slot>) {
        let mut loaded: Vec<((String, i64), Instant)> = Vec::new();
        let mut drop_keys = Vec::new();
        for (key, slot) in slots.iter() {
            match slot.try_lock() {
                Err(_) => {}
                Ok(guard) => match &*guard {
                    None => drop_keys.push(key.clone()),
                    Some((at, _)) if now.saturating_duration_since(*at) >= self.ttl => {
                        drop_keys.push(key.clone())
                    }
                    Some((at, _)) => loaded.push((key.clone(), *at)),
                },
            }
        }
        for key in drop_keys {
            slots.remove(&key);
        }
        loaded.sort_by_key(|(_, at)| *at);
        for (key, _) in loaded {
            if slots.len() < self.max_entries {
                break;
            }
            slots.remove(&key);
        }
    }

    pub async fn len(&self) -> usize {
        let slots: Vec<Slot> = self.slots.lock().unwrap().values().cloned().collect();
        let mut count = 0;
        for slot in slots {
            if slot.lock().await.is_some() {
                count += 1;
            }
        }
        count
    }

    pub async fn is_empty(&self) -> bool {
        self.len().await == 0
    }
}

/// Whose key it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningOwner {
    Profile(ProfileId),
    Instance,
}

/// The identity of the stored key (for the cache and for marking it undecryptable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyTarget {
    Profile(SigningKeyId),
    Instance(InstanceSigningKeyId),
}

impl KeyTarget {
    fn cache_id(&self) -> String {
        match self {
            Self::Profile(id) => format!("profile:{id}"),
            Self::Instance(id) => format!("instance:{id}"),
        }
    }

    fn notification_target(&self) -> String {
        self.cache_id()
    }
}

/// What the choice needs of a stored active key.
#[derive(Debug, Clone)]
pub struct KeyView {
    pub owner: SigningOwner,
    pub target: KeyTarget,
    pub revision: i64,
    pub key_id_uri: String,
    pub algorithm: SigningAlgorithm,
    pub pw_version: Option<MasterKeyVersionId>,
    pub encrypted: Option<EncryptedPrivateKey>,
    pub marked: bool,
}

/// The chosen key and its unlocked material.
#[derive(Debug, Clone)]
pub struct Selection {
    pub target: KeyTarget,
    pub revision: i64,
    pub key_id_uri: String,
    pub algorithm: SigningAlgorithm,
    pub material: Arc<KeyMaterial>,
}

/// What the key engine needs of a dependency module. Implemented for every module that has the
/// pieces; nothing to write by hand.
pub trait KeySigning:
    'static
    + Clone
    + Sync
    + Send
    + DependOnKeyRuntime
    + DependOnMasterKeyRepository
    + DependOnTransactionManager
    + DependOnKeyEncryptor
    + DependOnProfileSigningKeyRepository
    + DependOnInstanceIdentityRepository
    + DependOnKeyOpsRepository
{
}

impl<T> KeySigning for T where
    T: 'static
        + Clone
        + Sync
        + Send
        + DependOnKeyRuntime
        + DependOnMasterKeyRepository
        + DependOnTransactionManager
        + DependOnKeyEncryptor
        + DependOnProfileSigningKeyRepository
        + DependOnInstanceIdentityRepository
        + DependOnKeyOpsRepository
{
}

type Conn<D> = <<D as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as kernel::interfaces::database::DatabaseConnection>::Connection;

/// Rules 2 to 6 for a stored active key. `view` is `None` when there is no active key (rule 1).
pub async fn select_from_view<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    view: Option<KeyView>,
) -> error_stack::Result<Selection, KernelError> {
    select_from_view_with(deps, conn, view, FixedKey::none()).await
}

/// A job fixed to a key (E1-R SG1, third column): the owner lock is passed only for the Update of
/// the rotation that holds it, and the cache entry must be the fixed revision.
#[derive(Debug, Clone, Copy, Default)]
pub struct FixedKey {
    pub lock_operation: Option<i64>,
    pub revision: Option<i64>,
}

impl FixedKey {
    pub const fn none() -> Self {
        Self {
            lock_operation: None,
            revision: None,
        }
    }
}

pub async fn select_from_view_with<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    view: Option<KeyView>,
    fixed: FixedKey,
) -> error_stack::Result<Selection, KernelError> {
    let Some(view) = view else {
        return Err(signing_unavailable(SigningUnavailable::NoActiveKey));
    };
    let runtime = deps.key_runtime();
    let visible = runtime.ring().visible_versions();
    if deps
        .master_key_repository()
        .is_degraded(conn, &visible)
        .await?
    {
        return Err(signing_unavailable(SigningUnavailable::Degraded));
    }
    if let SigningOwner::Profile(profile_id) = &view.owner {
        if let Some(retry_after) =
            lock_retry_after(deps, conn, profile_id, fixed.lock_operation).await?
        {
            return Err(locked(retry_after));
        }
    }
    if view.marked {
        return Err(signing_unavailable(SigningUnavailable::Undecryptable));
    }
    if fixed
        .revision
        .is_some_and(|revision| revision != view.revision)
    {
        return Err(signing_unavailable(SigningUnavailable::NoActiveKey));
    }
    let cache_key = (view.target.cache_id(), view.revision);
    if let Some(material) = runtime.cache().get(&cache_key).await {
        return Ok(selection(view, material));
    }
    let material = runtime
        .cache()
        .get_or_try_load(cache_key, || unlock(deps, conn, &view))
        .await?;
    Ok(selection(view, material))
}

fn selection(view: KeyView, material: Arc<KeyMaterial>) -> Selection {
    Selection {
        target: view.target,
        revision: view.revision,
        key_id_uri: view.key_id_uri,
        algorithm: view.algorithm,
        material,
    }
}

/// Rule 6: unlock on the decrypt pool.
async fn unlock<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    view: &KeyView,
) -> error_stack::Result<KeyMaterial, KernelError> {
    let runtime = deps.key_runtime();
    let (Some(version), Some(encrypted)) = (view.pw_version, view.encrypted.clone()) else {
        return Err(signing_unavailable(SigningUnavailable::VersionUnavailable));
    };
    let Some(password) = runtime.ring().password_for(version) else {
        return Err(signing_unavailable(SigningUnavailable::VersionUnavailable));
    };
    if !deps
        .master_key_repository()
        .is_eligible(conn, runtime.boot_id())
        .await?
    {
        return Err(signing_unavailable(SigningUnavailable::VersionUnavailable));
    }
    let worker = deps.clone();
    let decrypted = runtime
        .pools()
        .run_decrypt(move || worker.key_encryptor().decrypt(&encrypted, &password))
        .await
        .map_err(|e| {
            Report::new(KernelError::Internal)
                .attach_printable(format!("key unlock task failed: {e}"))
        })?;
    match decrypted {
        Ok(pem) => Ok(KeyMaterial::new(pem)),
        Err(report) if is_aead_failed(&report) => {
            mark_aead(deps, view).await?;
            Err(signing_unavailable(SigningUnavailable::Undecryptable))
        }
        Err(report) => Err(report),
    }
}

/// Marks the key `aead` and opens the notification in one transaction of its own (never inside the
/// caller's connection, which may still be rolled back).
async fn mark_aead<D: KeySigning>(
    deps: &D,
    view: &KeyView,
) -> error_stack::Result<(), KernelError> {
    let (target, revision) = (view.target.clone(), view.revision);
    let worker = deps.clone();
    deps.transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                let marked = match &target {
                    KeyTarget::Profile(id) => {
                        worker
                            .profile_signing_key_repository()
                            .mark_undecryptable(executor, id, revision, UndecryptableReason::Aead)
                            .await?
                    }
                    KeyTarget::Instance(id) => {
                        worker
                            .instance_identity_repository()
                            .mark_undecryptable(executor, id, revision, UndecryptableReason::Aead)
                            .await?
                    }
                };
                if marked {
                    worker
                        .master_key_repository()
                        .open_notification(
                            executor,
                            "key_undecryptable",
                            &target.notification_target(),
                            UndecryptableReason::Aead.as_str(),
                        )
                        .await?;
                }
                Ok(())
            })
        })
        .await
}

/// The key that signs for `owner`, unlocked (rules 1 to 6).
pub async fn select_signing_key<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    owner: &SigningOwner,
    scheme: &str,
) -> error_stack::Result<Selection, KernelError> {
    let view = match owner {
        SigningOwner::Profile(profile_id) => deps
            .profile_signing_key_repository()
            .find_active_by_profile_id(conn, profile_id)
            .await?
            .into_iter()
            .find(|key| key.lifecycle.scheme == scheme)
            .map(|key| KeyView {
                owner: owner.clone(),
                target: KeyTarget::Profile(key.id().clone()),
                revision: key.revision,
                key_id_uri: key.key_id_uri.clone(),
                algorithm: *key.algorithm(),
                pw_version: key.lifecycle.pw_version,
                encrypted: key.encrypted_private_key().clone(),
                marked: key.lifecycle.is_marked(),
            }),
        SigningOwner::Instance => deps
            .instance_identity_repository()
            .find_signing_keys(conn)
            .await?
            .into_iter()
            .find(|key| key.is_active() && key.lifecycle.scheme == scheme)
            .map(|key| KeyView {
                owner: SigningOwner::Instance,
                target: KeyTarget::Instance(key.id().clone()),
                revision: *key.revision(),
                key_id_uri: key.key_id_uri.clone(),
                algorithm: *key.algorithm(),
                pw_version: key.lifecycle.pw_version,
                encrypted: key.encrypted_private_key().clone(),
                marked: key.lifecycle.is_marked(),
            }),
    };
    select_from_view(deps, conn, view).await
}

/// Rule 3: when the Profile's keys are locked by a rotation, when the keys are expected to be
/// available again (`switch_due` of the locked batch, else the lock deadline plus two minutes). The
/// lock of `exempt_operation` does not apply (the Update that rotation sends).
async fn lock_retry_after<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    profile_id: &ProfileId,
    exempt_operation: Option<i64>,
) -> error_stack::Result<Option<OffsetDateTime>, KernelError> {
    let repository = deps.key_ops_repository();
    let owner = kernel::prelude::entity::KeyOwner::Profile(profile_id.clone());
    let Some(state) = repository.owner_state(conn, &owner, LockMode::None).await? else {
        return Ok(None);
    };
    let Some(operation_id) = state.lock_op_id else {
        return Ok(None);
    };
    if exempt_operation == Some(operation_id) {
        return Ok(None);
    }
    let switch_due = repository
        .batches(conn, operation_id)
        .await?
        .into_iter()
        .find_map(|batch| batch.switch_due);
    let fallback = state
        .lock_deadline
        .map(|deadline| deadline + time::Duration::minutes(2));
    Ok(Some(switch_due.or(fallback).unwrap_or_else(|| {
        OffsetDateTime::now_utc() + time::Duration::minutes(2)
    })))
}

/// The key a rotation's Update job is fixed to (E1-R SG1, third column). The lock of the rotation
/// itself is let through; a key that has no ciphertext any more, or whose revision is not the
/// fixed one, is `NoActiveKey`.
pub async fn select_fixed_profile_key<D: KeySigning>(
    deps: &D,
    conn: &mut Conn<D>,
    profile_id: &ProfileId,
    key_id: &str,
    revision: i64,
    lock_operation: i64,
) -> error_stack::Result<Selection, KernelError> {
    let id = key_id
        .parse::<i64>()
        .map(SigningKeyId::new)
        .map_err(|_| signing_unavailable(SigningUnavailable::NoActiveKey))?;
    let found = deps
        .profile_signing_key_repository()
        .find_by_id(conn, &id)
        .await;
    let key = match found {
        Ok(key) if key.profile_id() == profile_id && key.encrypted_private_key().is_some() => key,
        Ok(_) => return Err(signing_unavailable(SigningUnavailable::NoActiveKey)),
        Err(report) if report.current_context() == &KernelError::NotFound => {
            return Err(signing_unavailable(SigningUnavailable::NoActiveKey))
        }
        Err(report) => return Err(report),
    };
    let view = KeyView {
        owner: SigningOwner::Profile(profile_id.clone()),
        target: KeyTarget::Profile(key.id().clone()),
        revision: key.revision,
        key_id_uri: key.key_id_uri.clone(),
        algorithm: *key.algorithm(),
        pw_version: key.lifecycle.pw_version,
        encrypted: key.encrypted_private_key().clone(),
        marked: key.lifecycle.is_marked(),
    };
    select_from_view_with(
        deps,
        conn,
        Some(view),
        FixedKey {
            lock_operation: Some(lock_operation),
            revision: Some(revision),
        },
    )
    .await
}

/// The scheme of every key that exists today.
pub const SCHEME: &str = DEFAULT_KEY_SCHEME;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn material() -> KeyMaterial {
        KeyMaterial::new(Zeroizing::new(b"not-a-real-key".to_vec()))
    }

    fn key(id: &str, revision: i64) -> (String, i64) {
        (id.to_string(), revision)
    }

    #[tokio::test]
    async fn cache_hits_do_not_reload_and_misses_are_single_flight() {
        let cache = Arc::new(SigningKeyCache::default());
        let loads = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let (cache, loads) = (cache.clone(), loads.clone());
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_try_load(key("instance:a", 1), || async {
                        loads.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(material())
                    })
                    .await
                    .unwrap()
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cache_is_keyed_by_key_id_and_revision_and_bounded() {
        let cache = SigningKeyCache::new(2, Duration::from_secs(900));
        let start = Instant::now();
        let loads = AtomicUsize::new(0);
        let load = |id: &'static str, revision: i64, at: Duration| {
            let (loads, cache) = (&loads, &cache);
            async move {
                cache
                    .get_or_try_load_at(start + at, key(id, revision), || async {
                        loads.fetch_add(1, Ordering::SeqCst);
                        Ok(material())
                    })
                    .await
                    .unwrap()
            }
        };
        load("a", 1, Duration::from_secs(0)).await;
        load("a", 1, Duration::from_secs(1)).await;
        assert_eq!(loads.load(Ordering::SeqCst), 1);
        load("a", 2, Duration::from_secs(2)).await;
        assert_eq!(
            loads.load(Ordering::SeqCst),
            2,
            "another revision is another entry"
        );
        load("b", 1, Duration::from_secs(3)).await;
        assert!(cache.len().await <= 2, "the cap is 2");
        load("a", 1, Duration::from_secs(4)).await;
        assert_eq!(
            loads.load(Ordering::SeqCst),
            4,
            "the evicted entry is loaded again"
        );
        assert!(cache.len().await <= 2);
    }

    #[tokio::test]
    async fn an_expired_entry_is_reloaded_and_a_failure_then_is_an_error_not_a_stale_key() {
        let ttl = Duration::from_secs(900);
        let cache = SigningKeyCache::new(2, ttl);
        let start = Instant::now();
        cache
            .get_or_try_load_at(start, key("a", 1), || async { Ok(material()) })
            .await
            .unwrap();
        cache
            .get_or_try_load_at(
                start + ttl - Duration::from_secs(1),
                key("a", 1),
                || async { Err(Report::new(KernelError::Internal)) },
            )
            .await
            .unwrap();
        let error = cache
            .get_or_try_load_at(start + ttl, key("a", 1), || async {
                Err(Report::new(KernelError::Internal))
            })
            .await
            .unwrap_err();
        assert_eq!(error.current_context(), &KernelError::Internal);
        assert_eq!(cache.len().await, 0);
        assert!(cache.get_at(start + ttl, &key("a", 1)).await.is_none());
    }

    #[test]
    fn key_material_debug_never_prints_the_private_key() {
        let debug = format!("{:?}", material());
        assert!(!debug.contains("not-a-real-key"));
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn unavailable_reasons_round_trip_through_the_report() {
        for reason in [
            SigningUnavailable::NoActiveKey,
            SigningUnavailable::Degraded,
            SigningUnavailable::Locked,
            SigningUnavailable::Undecryptable,
            SigningUnavailable::VersionUnavailable,
        ] {
            assert_eq!(unavailable(&signing_unavailable(reason)), Some(reason));
        }
        assert_eq!(unavailable(&Report::new(KernelError::Internal)), None);
    }
}
