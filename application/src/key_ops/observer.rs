//! Master key versions at start-up and in operation (E1-P IN2, OB1 to OB3, NT3, NT4).
//!
//! * [`initialize_master_key`] registers the first version from the `current` password file. It
//!   writes nothing when a write version already exists.
//! * [`observe_once`] is O1: it re-reads the password files, matches them against the registered
//!   versions, and records what this process can see together with its liveness. The record is
//!   written under the master key state row held FOR SHARE (lock point 5) and only when the
//!   generation did not move since it was read; otherwise the observation is redone.
//! * [`spawn_observer`] repeats O1 every 15 seconds.

use super::runtime::DependOnKeyRuntime;
use error_stack::Report;
use kernel::interfaces::database::{
    DatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::repository::{
    DependOnMasterKeyRepository, InitializeOutcome, MasterKeyRepository, Observation,
    ObservationResult,
};
use kernel::KernelError;
use rand::RngCore;
use std::time::Duration;

/// O1 runs this often.
pub const OBSERVE_INTERVAL: Duration = Duration::from_secs(15);

/// A process whose heartbeat is older than this is not alive (OB3).
pub const ALIVE_SECS: i64 = 60;

const OBSERVE_ATTEMPTS: usize = 5;

pub const NT_DEGRADED: &str = "key_degraded";
pub const NT_VERSION_UNAVAILABLE: &str = "key_version_unavailable";

/// What the observer and the write gate need of a dependency module.
pub trait KeyObserving:
    'static
    + Clone
    + Sync
    + Send
    + DependOnKeyRuntime
    + DependOnMasterKeyRepository
    + DependOnTransactionManager
{
}

impl<T> KeyObserving for T where
    T: 'static
        + Clone
        + Sync
        + Send
        + DependOnKeyRuntime
        + DependOnMasterKeyRepository
        + DependOnTransactionManager
{
}

fn pool_error(error: super::pool::PoolError) -> Report<KernelError> {
    Report::new(KernelError::Internal)
        .attach_printable(format!("key operation task failed: {error}"))
}

/// IN2. Registers version 1 from the `current` password file when the state row is not yet
/// initialised. A missing or unusable `current` file stops here (the caller stops the start-up);
/// ciphertext without a version in either key table fails with `Rejected`
/// (`unversioned_ciphertext`) and nothing is written.
pub async fn initialize_master_key<D: KeyObserving>(
    deps: &D,
) -> error_stack::Result<InitializeOutcome, KernelError> {
    let runtime = deps.key_runtime();
    let repository = deps.master_key_repository();
    {
        let mut conn = deps.database_connection().connection().await?;
        let state = repository.state(&mut conn).await?;
        if let Some(version) = state.write_version {
            return Ok(InitializeOutcome::AlreadyInitialized(version));
        }
    }
    let ring = runtime.ring().clone();
    let (salt, fingerprint) = runtime
        .pools()
        .run_decrypt(move || {
            let password = ring.current_password()?;
            let mut salt = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let fingerprint = ring.fingerprint(&password, &salt)?;
            Ok::<_, Report<KernelError>>((salt, fingerprint))
        })
        .await
        .map_err(pool_error)??;
    let worker = deps.clone();
    deps.transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                worker
                    .master_key_repository()
                    .initialize(executor, &salt, &fingerprint)
                    .await
            })
        })
        .await
}

/// O1. Returns the result that was recorded.
pub async fn observe_once<D: KeyObserving>(
    deps: &D,
) -> error_stack::Result<ObservationResult, KernelError> {
    for _ in 0..OBSERVE_ATTEMPTS {
        if let Some(result) = observe_attempt(deps).await? {
            return Ok(result);
        }
    }
    Err(Report::new(KernelError::Concurrency)
        .attach_printable("the master key generation kept changing during observation"))
}

async fn observe_attempt<D: KeyObserving>(
    deps: &D,
) -> error_stack::Result<Option<ObservationResult>, KernelError> {
    let runtime = deps.key_runtime();
    let repository = deps.master_key_repository();
    let (t0, state, versions, epochs) = {
        let mut conn = deps.database_connection().connection().await?;
        let t0 = repository.database_time(&mut conn).await?;
        let state = repository.state(&mut conn).await?;
        let versions = repository.versions(&mut conn).await?;
        let epochs = repository.confirming_epochs(&mut conn).await?;
        (t0, state, versions, epochs)
    };
    let ring = runtime.ring().clone();
    let seen = runtime
        .pools()
        .run_decrypt(move || ring.refresh(&versions))
        .await
        .map_err(pool_error)??;

    let worker = deps.clone();
    let boot_id = runtime.boot_id().to_string();
    deps.transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                let repository = worker.master_key_repository();
                let degraded = repository.is_degraded(executor, &seen.visible).await?;
                let result = ObservationResult {
                    t0,
                    gen: state.gen,
                    epochs: epochs.clone(),
                    versions: seen.visible.clone(),
                    slots_current: seen.current_usable,
                    slots_next: seen.next_usable,
                    degraded,
                };
                let observation = Observation {
                    boot_id: boot_id.clone(),
                    process_label: String::new(),
                    heartbeat_at: t0,
                    result: Some(result.clone()),
                };
                if !repository
                    .record_observation(executor, &observation)
                    .await?
                {
                    return Ok(None);
                }
                write_notifications(repository, executor, &boot_id, &result).await?;
                Ok(Some(result))
            })
        })
        .await
}

/// NT3 and NT4, written in the transaction of the observation that found them, and the closing of
/// the notifications of processes that are no longer alive.
async fn write_notifications<R: MasterKeyRepository>(
    repository: &R,
    executor: &mut R::Connection,
    boot_id: &str,
    result: &ObservationResult,
) -> error_stack::Result<(), KernelError> {
    if result.degraded {
        repository
            .open_notification(executor, NT_DEGRADED, boot_id, "no_usable_version")
            .await?;
    } else {
        repository
            .resolve_notification(executor, NT_DEGRADED, boot_id)
            .await?;
    }

    let needed = repository.active_key_versions(executor).await?;
    let mut still_missing = Vec::new();
    for (version, _count) in &needed {
        let target = format!("{boot_id}:{version}");
        if result.versions.contains(version) {
            repository
                .resolve_notification(executor, NT_VERSION_UNAVAILABLE, &target)
                .await?;
        } else {
            repository
                .open_notification(
                    executor,
                    NT_VERSION_UNAVAILABLE,
                    &target,
                    "version_not_visible",
                )
                .await?;
            still_missing.push(target);
        }
    }
    let prefix = format!("{boot_id}:");
    for (target, _) in repository
        .open_notifications(executor, NT_VERSION_UNAVAILABLE)
        .await?
    {
        if target.starts_with(&prefix) && !still_missing.contains(&target) {
            repository
                .resolve_notification(executor, NT_VERSION_UNAVAILABLE, &target)
                .await?;
        }
    }

    let alive: Vec<String> = repository
        .live_observations(executor, ALIVE_SECS)
        .await?
        .into_iter()
        .map(|observation| observation.boot_id)
        .collect();
    for kind in [NT_DEGRADED, NT_VERSION_UNAVAILABLE] {
        for (target, _) in repository.open_notifications(executor, kind).await? {
            let owner = target.split(':').next().unwrap_or(&target);
            if !alive.iter().any(|boot| boot == owner) {
                repository
                    .resolve_notification(executor, kind, &target)
                    .await?;
            }
        }
    }
    Ok(())
}

/// Runs O1 every [`OBSERVE_INTERVAL`] for the life of the process (the first run is the caller's:
/// start-up waits for it). Failures are logged and retried on the next tick.
pub fn spawn_observer<D: KeyObserving>(deps: D) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticks = 0u64;
        let mut last = (None, Vec::new());
        let mut since_last = 0u64;
        loop {
            tokio::time::sleep(CHANGE_POLL).await;
            since_last += 1;
            let now = match current_state(&deps).await {
                Ok(now) => now,
                Err(report) => {
                    tracing::warn!(?report, "reading the master key generation failed");
                    continue;
                }
            };
            // O1 runs every OBSERVE_INTERVAL, and at once when the generation or a confirmation
            // epoch changes (E1-P OB2).
            if since_last < OBSERVE_INTERVAL.as_secs() / CHANGE_POLL.as_secs() && now == last {
                continue;
            }
            since_last = 0;
            match observe_once(&deps).await {
                Ok(result) => last = (Some(result.gen), result.epochs),
                Err(report) => tracing::warn!(?report, "master key observation failed"),
            }
            ticks += 1;
            if ticks.is_multiple_of(240) {
                purge(&deps).await;
            }
        }
    })
}

/// How often the generation and the confirmation epochs are looked at.
const CHANGE_POLL: Duration = Duration::from_secs(1);

async fn current_state<D: KeyObserving>(
    deps: &D,
) -> error_stack::Result<(Option<i64>, Vec<(i64, i64)>), KernelError> {
    let repository = deps.master_key_repository();
    let mut conn = deps.database_connection().connection().await?;
    let state = repository.state(&mut conn).await?;
    let epochs = repository.confirming_epochs(&mut conn).await?;
    Ok((Some(state.gen), epochs))
}

async fn purge<D: KeyObserving>(deps: &D) {
    let worker = deps.clone();
    let purged = deps
        .transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                worker
                    .master_key_repository()
                    .purge_observations(executor)
                    .await
            })
        })
        .await;
    if let Err(report) = purged {
        tracing::warn!(?report, "purging old master key observations failed");
    }
}

/// The first half of the start-up order after the migration and the capacity decision:
/// initialise the master key versions (IN2), then observe once (O1) so that the process is
/// eligible (O2) before anything is written or unlocked. Both stop on a configuration error.
pub async fn start_key_engine<D: KeyObserving>(deps: &D) -> error_stack::Result<(), KernelError> {
    initialize_master_key(deps).await?;
    observe_once(deps).await?;
    Ok(())
}
