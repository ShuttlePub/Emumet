//! Deterministic step ordering for concurrent-connection proofs (E1-V, C0-V1).
//!
//! Two (or more) connections are driven by independent tasks. A task announces that it reached a
//! named step with [`Steps::reach`] and another task proceeds past [`Steps::wait`] only after that
//! step was reached, so the interleaving is fixed by the test and not by timing. A statement that
//! is expected to *wait* for another connection is only accepted once PostgreSQL itself reports
//! the wait: [`observe_blocked_by`] polls `pg_blocking_pids(waiter)` until it contains the
//! blocker's backend pid. A test that cannot observe the wait must not count as a pass.
#![allow(dead_code)]

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sqlx::{Connection, PgConnection};
use tokio::sync::Notify;

/// Hard upper bound for every wait in a proof; exceeding it is reported as a stall (a deadlock or a
/// missed step), never silently retried.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BarrierError {
    /// A named step was not reached within the bound.
    StepTimeout(String),
    /// PostgreSQL did not report the expected wait within the bound.
    WaitNotObserved,
    /// The waiter finished before any wait could be observed (the statement did not block).
    FinishedWithoutWaiting,
}

impl std::fmt::Display for BarrierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StepTimeout(step) => write!(f, "step `{step}` was not reached in time"),
            Self::WaitNotObserved => write!(f, "pg_blocking_pids never showed the expected wait"),
            Self::FinishedWithoutWaiting => write!(f, "statement finished without waiting"),
        }
    }
}

impl std::error::Error for BarrierError {}

#[derive(Default)]
struct Inner {
    reached: Mutex<HashSet<String>>,
    notify: Notify,
}

/// Named, order-independent rendezvous points shared by the tasks of one scenario.
#[derive(Clone, Default)]
pub struct Steps {
    inner: Arc<Inner>,
}

impl Steps {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `step` as reached. Reaching a step twice is harmless.
    pub fn reach(&self, step: &str) {
        self.inner
            .reached
            .lock()
            .expect("steps lock")
            .insert(step.to_string());
        self.inner.notify.notify_waiters();
    }

    pub fn is_reached(&self, step: &str) -> bool {
        self.inner
            .reached
            .lock()
            .expect("steps lock")
            .contains(step)
    }

    /// Waits until `step` was reached (it may already have been).
    pub async fn wait(&self, step: &str) -> Result<(), BarrierError> {
        let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
        loop {
            // Register interest before checking so a reach between the check and the await is
            // not lost.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_reached(step) {
                return Ok(());
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(BarrierError::StepTimeout(step.to_string()));
            }
        }
    }
}

pub async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .expect("pg_backend_pid")
}

/// True when `pg_blocking_pids(waiter)` contains `blocker` right now.
pub async fn is_blocked_by(observer: &mut PgConnection, waiter: i32, blocker: i32) -> bool {
    sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
        .bind(blocker)
        .bind(waiter)
        .fetch_one(observer)
        .await
        .expect("pg_blocking_pids")
}

/// Polls until PostgreSQL reports that `waiter` waits for `blocker`. `finished` tells whether the
/// waiting statement already completed, in which case no wait can be observed any more.
pub async fn observe_blocked_by(
    observer: &mut PgConnection,
    waiter: i32,
    blocker: i32,
    finished: impl Fn() -> bool,
) -> Result<(), BarrierError> {
    let deadline = tokio::time::Instant::now() + STEP_TIMEOUT;
    loop {
        if is_blocked_by(observer, waiter, blocker).await {
            return Ok(());
        }
        if finished() {
            return Err(BarrierError::FinishedWithoutWaiting);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(BarrierError::WaitNotObserved);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Opens a dedicated observer connection to the same database.
pub async fn connect(url: &str) -> PgConnection {
    PgConnection::connect(url).await.expect("connect")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_step_reached_before_the_wait_is_not_lost() {
        let steps = Steps::new();
        steps.reach("early");
        steps.wait("early").await.unwrap();
    }

    #[tokio::test]
    async fn a_waiter_is_released_only_by_its_own_step() {
        let steps = Steps::new();
        let waiter = {
            let steps = steps.clone();
            tokio::spawn(async move { steps.wait("go").await })
        };
        steps.reach("other");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiter.is_finished());
        steps.reach("go");
        waiter.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_step_that_is_never_reached_times_out() {
        let steps = Steps::new();
        assert_eq!(
            steps.wait("never").await,
            Err(BarrierError::StepTimeout("never".to_string()))
        );
    }
}
