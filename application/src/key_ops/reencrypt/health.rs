//! What E2 needs to show the state of the master key (E1-P A2.11, OB10): the live processes and
//! what each can see, the unfinished re-encryptions with the reason they stopped and what they wait
//! for, the number of rows by class and the open notifications.

use crate::key_ops::observer::{ALIVE_SECS, NT_DEGRADED, NT_VERSION_UNAVAILABLE};
use crate::key_ops::rotation::KeyRotating;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::repository::{KeyOpsRepository, MasterKeyRepository};
use kernel::KernelError;
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessHealth {
    pub boot_id: String,
    pub versions: Vec<i64>,
    pub degraded: bool,
    pub current_slot: bool,
    pub next_slot: bool,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OperationHealth {
    pub id: i64,
    pub kind: &'static str,
    pub phase: Option<&'static str>,
    pub state: &'static str,
    pub interrupt_reason: Option<String>,
    pub causes: serde_json::Value,
    pub confirm_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct KeyHealth {
    pub write_version: Option<i64>,
    pub gen: i64,
    pub processes: Vec<ProcessHealth>,
    /// OB10: every live process with a valid result is degraded (C-32).
    pub all_degraded: bool,
    pub operations: Vec<OperationHealth>,
    pub aead: i64,
    pub version_lost: i64,
    pub pending: i64,
    pub notifications: Vec<(String, String, String)>,
}

pub async fn key_health<D: KeyRotating>(deps: &D) -> error_stack::Result<KeyHealth, KernelError> {
    let mut conn = deps.database_connection().connection().await?;
    let master = deps.master_key_repository();
    let repository = deps.key_ops_repository();
    let state = master.state(&mut conn).await?;
    let processes: Vec<ProcessHealth> = master
        .live_observations(&mut conn, ALIVE_SECS)
        .await?
        .into_iter()
        .map(|observation| {
            let result = observation.result;
            ProcessHealth {
                boot_id: observation.boot_id,
                versions: result
                    .as_ref()
                    .map(|result| {
                        result
                            .versions
                            .iter()
                            .map(|version| version.get())
                            .collect()
                    })
                    .unwrap_or_default(),
                degraded: result.as_ref().is_some_and(|result| result.degraded),
                current_slot: result.as_ref().is_some_and(|result| result.slots_current),
                next_slot: result.as_ref().is_some_and(|result| result.slots_next),
                verified: result.is_some(),
            }
        })
        .collect();
    let all_degraded = !processes.is_empty()
        && processes
            .iter()
            .all(|process| process.verified && process.degraded);
    let operations = repository
        .unfinished_operations(&mut conn)
        .await?
        .into_iter()
        .filter(|operation| operation.kind == kernel::prelude::entity::OperationKind::Reencrypt)
        .map(|operation| OperationHealth {
            id: operation.id,
            kind: operation.kind.as_str(),
            phase: operation.phase.map(|phase| phase.as_str()),
            state: operation.state.as_str(),
            interrupt_reason: operation.interrupt_reason,
            causes: operation.interrupt_causes,
            confirm_epoch: operation.confirm_epoch,
        })
        .collect();
    let (aead, version_lost, pending) = repository
        .remaining_key_counts(&mut conn, state.write_version)
        .await?;
    let mut notifications = Vec::new();
    for kind in [
        NT_DEGRADED,
        NT_VERSION_UNAVAILABLE,
        "key_undecryptable",
        "key_lost_declared",
        "key_self_repaired",
    ] {
        for (target, reason) in master.open_notifications(&mut conn, kind).await? {
            notifications.push((kind.to_string(), target, reason));
        }
    }
    Ok(KeyHealth {
        write_version: state.write_version.map(|version| version.get()),
        gen: state.gen,
        processes,
        all_degraded,
        operations,
        aead,
        version_lost,
        pending,
        notifications,
    })
}
