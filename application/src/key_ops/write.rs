//! The write gate of key material (E1-P G4, G6, OB7).
//!
//! One attempt of a key write is: check that this process may write (its observation is valid and
//! current) and read the write version W, prepare the key under W's password outside any
//! transaction, then store inside a transaction that checks eligibility again. The database trigger
//! (`EKW01`) is the last line: a key prepared under a version that is no longer W is rejected and
//! the whole attempt is redone. [`retry_key_write`] makes up to three attempts, refreshing the
//! observation (O1) between them; when they are used up nothing has been written and the error is
//! [`VersionUnavailable`].

use super::observer::{observe_once, KeyObserving};
use error_stack::Report;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    is_not_eligible, is_version_unavailable, is_write_version_changed, MasterKeyRepository,
    NotEligible, VersionUnavailable,
};
use kernel::prelude::entity::MasterKeyVersionId;
use kernel::KernelError;
use std::future::Future;
use zeroize::Zeroizing;

/// Attempts of one key write (G6).
pub const WRITE_ATTEMPTS: usize = 3;

/// The version a new key is written under and its password.
pub struct WriteTicket {
    pub version: MasterKeyVersionId,
    pub password: Zeroizing<Vec<u8>>,
}

fn version_unavailable(message: &str) -> Report<KernelError> {
    Report::new(KernelError::Timeout)
        .attach(VersionUnavailable)
        .attach_printable(message.to_string())
}

fn not_eligible() -> Report<KernelError> {
    Report::new(KernelError::Concurrency)
        .attach(NotEligible)
        .attach_printable("this process has no valid, current master key observation (O2)")
}

/// OB7 inside a transaction: fails with `NotEligible` unless this process's latest observation is
/// valid and at the current generation. Call it after the key row is written and before commit.
pub async fn ensure_eligible<D: KeyObserving>(
    deps: &D,
    executor: &mut <<D as DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
) -> error_stack::Result<(), KernelError> {
    let eligible = deps
        .master_key_repository()
        .is_eligible(executor, deps.key_runtime().boot_id())
        .await?;
    if eligible {
        Ok(())
    } else {
        Err(not_eligible())
    }
}

/// Whether this process may write key material now, read inside a transaction: the write version
/// is set, this process's observation is valid and current (OB7), and it can see the password of
/// the write version. Nothing is locked or written (an emergency rotation asks this at its start,
/// E1-0 2.2 R6).
pub async fn can_write_in<D: KeyObserving>(
    deps: &D,
    executor: &mut <<D as DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
) -> error_stack::Result<bool, KernelError> {
    let runtime = deps.key_runtime();
    let repository = deps.master_key_repository();
    let Some(version) = repository.state(executor).await?.write_version else {
        return Ok(false);
    };
    if !repository.is_eligible(executor, runtime.boot_id()).await? {
        return Ok(false);
    }
    Ok(runtime.ring().password_for(version).is_some())
}

/// The write version and its password, if this process may write now.
pub async fn write_ticket<D: KeyObserving>(
    deps: &D,
) -> error_stack::Result<WriteTicket, KernelError> {
    let runtime = deps.key_runtime();
    let repository = deps.master_key_repository();
    let mut conn = deps.database_connection().connection().await?;
    let state = repository.state(&mut conn).await?;
    let Some(version) = state.write_version else {
        return Err(version_unavailable(
            "the master key write version is not initialised",
        ));
    };
    if !repository.is_eligible(&mut conn, runtime.boot_id()).await? {
        return Err(not_eligible());
    }
    let Some(password) = runtime.ring().password_for(version) else {
        return Err(version_unavailable(
            "the master key password of the write version is not visible to this process",
        ));
    };
    Ok(WriteTicket { version, password })
}

fn retryable(report: &Report<KernelError>) -> bool {
    is_write_version_changed(report) || is_not_eligible(report) || is_version_unavailable(report)
}

/// Runs `attempt` with a fresh [`WriteTicket`] until it succeeds or the attempts are used up. An
/// attempt that fails because the write version changed or the process was not eligible is redone
/// after a new observation; any other error is returned as it is.
pub async fn retry_key_write<D, T, F, Fut>(
    deps: &D,
    mut attempt: F,
) -> error_stack::Result<T, KernelError>
where
    D: KeyObserving,
    F: FnMut(WriteTicket) -> Fut,
    Fut: Future<Output = error_stack::Result<T, KernelError>>,
{
    let mut last = None;
    for number in 0..WRITE_ATTEMPTS {
        if number > 0 {
            observe_once(deps).await?;
        }
        let outcome = match write_ticket(deps).await {
            Ok(ticket) => attempt(ticket).await,
            Err(report) => Err(report),
        };
        match outcome {
            Ok(value) => return Ok(value),
            Err(report) if retryable(&report) => {
                tracing::warn!(attempt = number + 1, "key write attempt rejected; retrying");
                last = Some(report);
            }
            Err(report) => return Err(report),
        }
    }
    let mut report = version_unavailable("the key write was rejected in every attempt");
    if let Some(last) = last {
        report = report.attach_printable(format!("last rejection: {last:?}"));
    }
    Err(report)
}
