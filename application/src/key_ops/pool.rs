//! The two slot pools of key operations (E1-V 2.4). One [`KeyOpsPools`] exists per process.
//!
//! * the key pool (capacity `c`): self-repair, W1–W4 prepare, rotation, rebuild, re-encryption;
//! * the decrypt pool ([`DECRYPT_SLOTS`] = 2): fingerprint computation, O1, signing cache misses,
//!   instance unlock.
//!
//! The two pools never wait for each other. A permit is moved into the blocking closure and returned
//! only when the work has actually finished, so cancelling or dropping the caller never lets the
//! next operation start while the previous one still runs. No database transaction may be held
//! while the closure runs (the caller's responsibility; the closure has no connection).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;

/// How many closures of a pool run at once, and the most that ever did (PL-e reads the peak).
#[derive(Debug, Default)]
struct Meter {
    now: AtomicUsize,
    peak: AtomicUsize,
}

struct Running<'a>(&'a Meter);

impl<'a> Running<'a> {
    fn enter(meter: &'a Meter) -> Self {
        let now = meter.now.fetch_add(1, Ordering::SeqCst) + 1;
        meter.peak.fetch_max(now, Ordering::SeqCst);
        Self(meter)
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Capacity of the decrypt pool.
pub const DECRYPT_SLOTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// The pool was closed.
    Closed,
    /// The blocking closure panicked or was cancelled by a runtime shutdown.
    TaskFailed,
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Closed => f.write_str("key operation pool closed"),
            Self::TaskFailed => f.write_str("key operation task failed"),
        }
    }
}

impl std::error::Error for PoolError {}

#[derive(Debug)]
pub struct KeyOpsPools {
    key: Arc<Semaphore>,
    decrypt: Arc<Semaphore>,
    key_meter: Arc<Meter>,
    decrypt_meter: Arc<Meter>,
    key_capacity: usize,
    capacity: Option<super::capacity::Capacity>,
}

impl KeyOpsPools {
    /// `key_capacity` is the decided concurrency `c` (at least 1).
    pub fn new(key_capacity: usize) -> Arc<Self> {
        let key_capacity = key_capacity.max(1);
        Arc::new(Self {
            key: Arc::new(Semaphore::new(key_capacity)),
            decrypt: Arc::new(Semaphore::new(DECRYPT_SLOTS)),
            key_meter: Arc::default(),
            decrypt_meter: Arc::default(),
            key_capacity,
            capacity: None,
        })
    }

    /// The capacity decision of this process (E1-V 2.4): decided once, after the migration and
    /// before initialisation, from the configuration (`KEY_OPS_MAX_CONCURRENCY`, 1..=U), the usable
    /// CPU threads and the memory limit. Logs the inputs and the result; a resource shortage runs
    /// with one operation at a time and is reported (it is not refused).
    pub fn at_startup() -> Arc<Self> {
        use super::capacity::{decide, CapacityInputs, KEY_OP_ESTIMATE_BYTES, MAX_CONCURRENCY};
        use super::cgroup::{read_memory_limit, read_vm_rss, HostPaths};

        let paths = HostPaths::default();
        let configured = std::env::var("KEY_OPS_MAX_CONCURRENCY")
            .ok()
            .and_then(|value| value.trim().parse::<usize>().ok());
        let capacity = decide(&CapacityInputs {
            configured,
            cpu: std::thread::available_parallelism().map_or(1, usize::from),
            memory: read_memory_limit(&paths),
            rss: read_vm_rss(&paths.proc_root).unwrap_or(0),
            estimate: KEY_OP_ESTIMATE_BYTES,
            max_concurrency: MAX_CONCURRENCY,
        });
        tracing::info!(
            configured = capacity.configured,
            cpu = capacity.cpu,
            memory_bytes = capacity.memory_bytes,
            memory_source = capacity.memory_source.as_str(),
            base = capacity.base,
            estimate = capacity.estimate,
            concurrency = capacity.concurrency,
            "key operation capacity decided"
        );
        if capacity.configured_was_clamped {
            tracing::warn!(
                configured = capacity.configured,
                "KEY_OPS_MAX_CONCURRENCY is outside 1..=U and was rounded to U"
            );
        }
        if capacity.resource_shortage {
            tracing::warn!(
                memory_bytes = capacity.memory_bytes,
                base = capacity.base,
                estimate = capacity.estimate,
                "resource_shortage: not even one key operation fits; running one at a time"
            );
        }
        Self::with_capacity(capacity)
    }

    /// A pool set for an already decided capacity (`at_startup`, and tests of the decision).
    pub fn with_capacity(capacity: super::capacity::Capacity) -> Arc<Self> {
        let key_capacity = capacity.concurrency.max(1);
        Arc::new(Self {
            key: Arc::new(Semaphore::new(key_capacity)),
            decrypt: Arc::new(Semaphore::new(DECRYPT_SLOTS)),
            key_meter: Arc::default(),
            decrypt_meter: Arc::default(),
            key_capacity,
            capacity: Some(capacity),
        })
    }

    /// The decision this pool set was built from (`None` for a pool built by [`Self::new`]).
    pub fn capacity(&self) -> Option<&super::capacity::Capacity> {
        self.capacity.as_ref()
    }

    pub fn key_capacity(&self) -> usize {
        self.key_capacity
    }

    pub fn decrypt_capacity(&self) -> usize {
        DECRYPT_SLOTS
    }

    /// The most closures that ran at once in the key pool and in the decrypt pool since the last
    /// [`Self::reset_peaks`] (PL-e).
    pub fn peaks(&self) -> (usize, usize) {
        (
            self.key_meter.peak.load(Ordering::SeqCst),
            self.decrypt_meter.peak.load(Ordering::SeqCst),
        )
    }

    pub fn reset_peaks(&self) {
        for meter in [&self.key_meter, &self.decrypt_meter] {
            meter
                .peak
                .store(meter.now.load(Ordering::SeqCst), Ordering::SeqCst);
        }
    }

    /// Runs `work` on a blocking thread holding a key-pool permit.
    pub async fn run_key<T, F>(&self, work: F) -> Result<T, PoolError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        run(&self.key, &self.key_meter, work).await
    }

    /// Runs `work` on a blocking thread holding a decrypt-pool permit.
    pub async fn run_decrypt<T, F>(&self, work: F) -> Result<T, PoolError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        run(&self.decrypt, &self.decrypt_meter, work).await
    }
}

async fn run<T, F>(pool: &Arc<Semaphore>, meter: &Arc<Meter>, work: F) -> Result<T, PoolError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = pool
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| PoolError::Closed)?;
    let meter = meter.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _running = Running::enter(&meter);
        work()
    })
    .await
    .map_err(|_| PoolError::TaskFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    /// Tracks how many closures run at once.
    #[derive(Default)]
    struct Gauge {
        now: AtomicUsize,
        peak: AtomicUsize,
    }

    impl Gauge {
        fn enter(&self) {
            let now = self.now.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
        }
        fn leave(&self) {
            self.now.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// PL-a: twice the capacity is submitted, never more than the capacity runs at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pl_a_running_never_exceeds_the_capacity() {
        for (capacity, pool_of) in [(3usize, "key"), (DECRYPT_SLOTS, "decrypt")] {
            let pools = KeyOpsPools::new(capacity);
            let gauge = Arc::new(Gauge::default());
            let mut tasks = Vec::new();
            for _ in 0..capacity * 2 {
                let (pools, gauge) = (pools.clone(), gauge.clone());
                tasks.push(tokio::spawn(async move {
                    let work = move || {
                        gauge.enter();
                        std::thread::sleep(Duration::from_millis(60));
                        gauge.leave();
                    };
                    if pool_of == "key" {
                        pools.run_key(work).await
                    } else {
                        pools.run_decrypt(work).await
                    }
                }));
            }
            for task in tasks {
                task.await.unwrap().unwrap();
            }
            let peak = gauge.peak.load(Ordering::SeqCst);
            assert!(peak <= capacity, "{pool_of}: peak {peak} > {capacity}");
            assert_eq!(peak, capacity, "{pool_of}: the capacity was never reached");
        }
    }

    /// PL-b: dropping a running or a waiting caller does not release the slot early.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pl_b_dropping_callers_keeps_the_slot_until_the_work_ends() {
        let pools = KeyOpsPools::new(1);
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let first = tokio::spawn({
            let pools = pools.clone();
            async move {
                pools
                    .run_key(move || {
                        started_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    })
                    .await
            }
        });
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();

        let second_started = Arc::new(AtomicBool::new(false));
        let second = tokio::spawn({
            let (pools, flag) = (pools.clone(), second_started.clone());
            async move {
                pools
                    .run_key(move || flag.store(true, Ordering::SeqCst))
                    .await
            }
        });
        let third_started = Arc::new(AtomicBool::new(false));
        let third = tokio::spawn({
            let (pools, flag) = (pools.clone(), third_started.clone());
            async move {
                pools
                    .run_key(move || flag.store(true, Ordering::SeqCst))
                    .await
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        first.abort();
        third.abort();
        let _ = first.await;
        let _ = third.await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !second_started.load(Ordering::SeqCst),
            "the next work started while the dropped work was still running"
        );

        release_tx.send(()).unwrap();
        second.await.unwrap().unwrap();
        assert!(second_started.load(Ordering::SeqCst));
        assert!(
            !third_started.load(Ordering::SeqCst),
            "a dropped waiting caller must not run"
        );
    }

    /// Holds `holders` slots of one pool until the returned sender fires (the sender is dropped to
    /// release them) and waits until every holder has started.
    async fn hold(
        pools: &Arc<KeyOpsPools>,
        key_pool: bool,
        holders: usize,
    ) -> (mpsc::Sender<()>, Vec<tokio::task::JoinHandle<()>>) {
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let (started_tx, started_rx) = mpsc::channel::<()>();
        let mut tasks = Vec::new();
        for _ in 0..holders {
            let (pools, release_rx, started_tx) =
                (pools.clone(), release_rx.clone(), started_tx.clone());
            tasks.push(tokio::spawn(async move {
                let work = move || {
                    started_tx.send(()).unwrap();
                    let _ = release_rx.lock().unwrap().recv();
                };
                let result = if key_pool {
                    pools.run_key(work).await
                } else {
                    pools.run_decrypt(work).await
                };
                result.unwrap();
            }));
        }
        drop(started_tx);
        tokio::task::spawn_blocking(move || {
            for _ in 0..holders {
                started_rx.recv().unwrap();
            }
        })
        .await
        .unwrap();
        (release_tx, tasks)
    }

    /// PL-c: the two pools do not wait for each other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pl_c_the_pools_are_independent() {
        let pools = KeyOpsPools::new(1);

        // Key pool full -> a decrypt request still runs.
        let (release, tasks) = hold(&pools, true, 1).await;
        let decrypt = tokio::time::timeout(Duration::from_secs(2), pools.run_decrypt(|| 7)).await;
        assert_eq!(
            decrypt.expect("decrypt must not wait for the key pool"),
            Ok(7)
        );
        drop(release);
        for task in tasks {
            task.await.unwrap();
        }

        // Both decrypt slots taken -> a key request still runs.
        let (release, tasks) = hold(&pools, false, DECRYPT_SLOTS).await;
        let key = tokio::time::timeout(Duration::from_secs(2), pools.run_key(|| 9)).await;
        assert_eq!(key.expect("the key pool must not wait for decrypt"), Ok(9));
        drop(release);
        for task in tasks {
            task.await.unwrap();
        }
    }
}
