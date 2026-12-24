//! The per-process state of the key engine: the process's start id, the master key password ring,
//! the two slot pools and the signing-key cache. One [`KeyRuntime`] exists per process and is shared
//! (by `Arc`) between the application module and the post-relay module.

use super::pool::KeyOpsPools;
use super::signing::SigningKeyCache;
use kernel::interfaces::crypto::MasterKeyRing;
use std::sync::Arc;

pub struct KeyRuntime {
    boot_id: String,
    ring: Arc<dyn MasterKeyRing>,
    pools: Arc<KeyOpsPools>,
    cache: SigningKeyCache,
}

impl KeyRuntime {
    /// `boot_id` identifies this process start in the observation table (a fresh random value on
    /// every start, so a restarted process is a new participant).
    pub fn new(ring: Arc<dyn MasterKeyRing>, pools: Arc<KeyOpsPools>) -> Arc<Self> {
        Arc::new(Self {
            boot_id: rand::distributions::DistString::sample_string(
                &rand::distributions::Alphanumeric,
                &mut rand::thread_rng(),
                24,
            ),
            ring,
            pools,
            cache: SigningKeyCache::default(),
        })
    }

    pub fn boot_id(&self) -> &str {
        &self.boot_id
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
}

pub trait DependOnKeyRuntime: Sync + Send {
    fn key_runtime(&self) -> &Arc<KeyRuntime>;
}
