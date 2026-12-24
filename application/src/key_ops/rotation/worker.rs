//! The loop that runs rotations and revokes retired keys (E1-R EP1, TX5).
//!
//! Every process runs it. Which process runs an operation is decided by the lease in the database
//! (the first to take an empty or expired lease), never by this loop.

use super::runner::{drive_runnable, sweep_revocations, DriveOutcome};
use super::{KeyRotating, RotationConfig};
use std::time::Duration;
use tokio::sync::watch;

/// How often the runnable operations are looked at.
pub const DRIVE_INTERVAL: Duration = Duration::from_secs(2);
/// How often retired keys that are due are revoked.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const SWEEP_LIMIT: i64 = 100;

#[derive(Clone)]
pub struct RotationWorkerShutdown {
    tx: watch::Sender<bool>,
}

impl RotationWorkerShutdown {
    pub fn trigger(&self) {
        let _ = self.tx.send(true);
    }
}

/// Starts the loop. `worker` names this process in the lease of an operation.
pub fn spawn_rotation_worker<D: KeyRotating + 'static>(
    deps: D,
    worker: String,
    config: RotationConfig,
) -> (RotationWorkerShutdown, tokio::task::JoinHandle<()>) {
    let (tx, mut rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut drive = tokio::time::interval(DRIVE_INTERVAL);
        drive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                _ = drive.tick() => {
                    match drive_runnable(&deps, &worker, &config).await {
                        Ok(outcomes) => {
                            for (operation, outcome) in outcomes {
                                if outcome == DriveOutcome::Finished {
                                    tracing::info!(operation, "key rotation finished");
                                }
                            }
                        }
                        Err(report) => tracing::warn!(?report, "key rotation step failed"),
                    }
                }
                _ = sweep.tick() => {
                    match sweep_revocations(&deps, SWEEP_LIMIT).await {
                        Ok(0) => {}
                        Ok(revoked) => tracing::info!(revoked, "retired keys revoked"),
                        Err(report) => tracing::warn!(?report, "revoking retired keys failed"),
                    }
                }
            }
            if *rx.borrow() {
                break;
            }
        }
    });
    (RotationWorkerShutdown { tx }, handle)
}
