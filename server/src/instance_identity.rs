//! Start-up step of the instance identity (P1 post-relay, K1).
//!
//! Runs after the migrations and the master key versions are set up, before any worker or listener
//! is started: the identity and the first key are created only when neither exists, and a
//! structurally inconsistent state (a different `PUBLIC_BASE_URL`, an unparsable key, a key that
//! does not match its public key) stops the start-up instead of being repaired by generating a new
//! key. A key that cannot be decrypted, or a master key version this process cannot see, does not
//! stop it: the process starts degraded and nothing is regenerated.

use crate::handler::AppModule;
use application::instance_identity::{EnsureInstanceIdentityUseCase, InstanceIdentityReport};
use kernel::KernelError;
use std::time::Duration;

pub async fn provision_instance_identity(
    app: &AppModule,
) -> error_stack::Result<InstanceIdentityReport, KernelError> {
    let report = app.ensure_instance_identity().await?;
    if report.deferred {
        tracing::warn!(
            "creating the instance identity is deferred until a master key version is visible"
        );
    } else if report.created {
        tracing::info!(key_id = %report.key_id_uri, "created the instance identity and its signing key");
    } else {
        tracing::info!(key_id = %report.key_id_uri, "the instance identity is unchanged; nothing generated");
    }
    Ok(report)
}

/// A deferred W4 (E1-P IN6) is repeated until a master key version is visible and the identity
/// exists. Until then instance signing fails with `NoActiveKey`.
pub fn spawn_deferred_instance_identity(app: AppModule) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            match app.ensure_instance_identity().await {
                Ok(report) if !report.deferred => {
                    tracing::info!(
                        created = report.created,
                        "the deferred instance identity is in place"
                    );
                    return;
                }
                Ok(_) => {}
                Err(report) => {
                    tracing::warn!(
                        ?report,
                        "the deferred instance identity could not be created yet"
                    )
                }
            }
        }
    })
}
