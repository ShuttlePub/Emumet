//! The per-process state of the key engine: the process's start id, the master key password ring,
//! the two slot pools and the signing-key cache. One [`KeyRuntime`] exists per process and is shared
//! (by `Arc`) between the application module and the post-relay module.

use super::pool::KeyOpsPools;
use super::signing::SigningKeyCache;
use kernel::interfaces::crypto::MasterKeyRing;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// `(operation id, lease_epoch, version id)` of a C-25 value.
type HeldKey = (i64, i64, i64);

pub struct KeyRuntime {
    boot_id: String,
    worker_id: String,
    ring: Arc<dyn MasterKeyRing>,
    pools: Arc<KeyOpsPools>,
    cache: SigningKeyCache,
    held: Mutex<HashMap<HeldKey, Zeroizing<Vec<u8>>>>,
}

impl KeyRuntime {
    /// `boot_id` identifies this process start in the observation table (a fresh random value on
    /// every start, so a restarted process is a new participant).
    pub fn new(ring: Arc<dyn MasterKeyRing>, pools: Arc<KeyOpsPools>) -> Arc<Self> {
        let boot_id = rand::distributions::DistString::sample_string(
            &rand::distributions::Alphanumeric,
            &mut rand::thread_rng(),
            24,
        );
        Arc::new(Self {
            worker_id: format!("worker-{boot_id}"),
            boot_id,
            ring,
            pools,
            cache: SigningKeyCache::default(),
            held: Mutex::new(HashMap::new()),
        })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// The name of this process in the lease of an operation. The rotation loop and the C-25
    /// resume both use it, so the lease that C-25 takes is one the loop of the same process runs
    /// on (E1-0 1.3: the accepted value is bound to the process that takes the lease).
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    pub fn ring(&self) -> &Arc<dyn MasterKeyRing> {
        &self.ring
    }

    pub fn pools(&self) -> &Arc<KeyOpsPools> {
        &self.pools
    }

    pub fn cache(&self) -> &SigningKeyCache {
        &self.cache
    }

    /// Keeps the password a C-25 resume accepted for `version`, for the lease `lease_epoch` of
    /// operation `operation` only (E1-P RE5). It lives in memory and nowhere else.
    pub fn hold(
        &self,
        operation: i64,
        lease_epoch: i64,
        version: i64,
        password: Zeroizing<Vec<u8>>,
    ) {
        self.held
            .lock()
            .unwrap()
            .insert((operation, lease_epoch, version), password);
    }

    pub fn held_password(
        &self,
        operation: i64,
        lease_epoch: i64,
        version: i64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.held
            .lock()
            .unwrap()
            .get(&(operation, lease_epoch, version))
            .map(|password| Zeroizing::new(password.to_vec()))
    }

    /// Forgets (and zeroizes) the held values of `operation` that do not belong to `keep_epoch`
    /// (`None`: every one of them).
    pub fn drop_held(&self, operation: i64, keep_epoch: Option<i64>) {
        self.held
            .lock()
            .unwrap()
            .retain(|(op, epoch, _), _| *op != operation || Some(*epoch) == keep_epoch);
    }
}

pub trait DependOnKeyRuntime: Sync + Send {
    fn key_runtime(&self) -> &Arc<KeyRuntime>;
}
