//! The runner of a re-encryption (E1-P RE1, RB2; E1-0 5.4): one lease, three kinds of work.
//!
//! * the requests of R4 (a marked key to rebuild): P and the switch of E1-R, as in a rebuild;
//! * the conversion of the rows that are not under the write version (RE1);
//! * nothing else: the confirmation (O3) and every decision to interrupt belong to
//!   [`control_pass`], which any process may run.
//!
//! A process takes the lease only when it can do some of this work (E1-0 5.4): it is eligible (O2),
//! sees the write version, and there is a request, a row whose version it sees, or nothing left but
//! the confirmation.

use super::control::{control_pass, Control};
use super::password_for;
use crate::key_ops::rotation::runner::{
    enter, prepare_step, random_token, switch_step, DriveOutcome, Lease, Step,
};
use crate::key_ops::rotation::switch::SwitchKind;
use crate::key_ops::rotation::{Conn, KeyRotating, RotationConfig};
use crate::key_ops::write::ensure_eligible;
use kernel::interfaces::crypto::{is_aead_failed, EncryptedPrivateKey, KeyEncryptor};
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{KeyOpsRepository, LockMode, MasterKeyRepository};
use kernel::prelude::entity::{
    CasOutcome, KeyOwner, KeyRecord, KeyRef, KeyStateClass, MasterKeyVersionId, Operation,
    OperationState, UndecryptableReason, UnitStage,
};
use kernel::KernelError;
use time::OffsetDateTime;

/// How many passes over the stages one call makes at most.
const MAX_PASSES: usize = 1024;

pub async fn drive_reencrypt<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<DriveOutcome, KernelError> {
    for _ in 0..MAX_PASSES {
        match control_pass(deps, operation_id).await? {
            Control::Finished => {
                deps.key_runtime().drop_held(operation_id, None);
                return Ok(DriveOutcome::Finished);
            }
            Control::Interrupted(_) => {
                deps.key_runtime().drop_held(operation_id, None);
                return Ok(DriveOutcome::Waiting(None));
            }
            Control::Running => {}
        }
        let lease = match acquire(deps, operation_id, worker, config).await? {
            Ok(lease) => lease,
            Err(outcome) => return Ok(outcome),
        };
        deps.key_runtime()
            .drop_held(operation_id, Some(lease.epoch));
        let operation = {
            let mut conn = deps.database_connection().connection().await?;
            deps.key_ops_repository()
                .find_operation(&mut conn, operation_id, LockMode::None)
                .await?
        };
        let Some(operation) = operation else {
            return Ok(DriveOutcome::Finished);
        };
        if operation.state == OperationState::Completed {
            return Ok(DriveOutcome::Finished);
        }
        let step = match request_step(deps, &lease, &operation, config).await? {
            Some(step) => step,
            None => convert_round(deps, &lease, &operation, config).await?,
        };
        match step {
            Step::Progressed => continue,
            Step::Lost => return Ok(DriveOutcome::Lost),
            Step::NotEligible => return Ok(DriveOutcome::NotEligible),
            Step::Waiting(at) => {
                // While the confirmation waits for the answers (nothing left to convert) the
                // lease stays with this runner: giving it back would make the next cycle look
                // like a takeover and raise `confirm_epoch` again (RE3), so the 60 seconds of
                // OB8 would never run out. A runner that dies is still replaced when the lease
                // expires, and that takeover raises the epoch.
                if operation.stage != "confirming" {
                    give_back(deps, &lease).await?;
                }
                return Ok(DriveOutcome::Waiting(at));
            }
        }
    }
    Ok(DriveOutcome::Waiting(None))
}

/// Gives the lease back when this process has nothing to do, so that a process that can do the
/// rest takes over without waiting for the lease to expire.
async fn give_back<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
) -> error_stack::Result<(), KernelError> {
    let (worker, operation_id, token) = (deps.clone(), lease.operation_id, lease.token.clone());
    deps.key_runtime().drop_held(operation_id, None);
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, token) = (worker.clone(), token.clone());
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                repository.lock_control(conn).await?;
                repository.release_lease(conn, operation_id, &token).await
            })
        })
        .await
}

/// Takes the lease when this process can do some of the work (E1-0 5.4). A confirmation stage that
/// is taken over gets a new `confirm_epoch` (RE3).
pub(crate) async fn acquire<D: KeyRotating>(
    deps: &D,
    operation_id: i64,
    worker: &str,
    config: &RotationConfig,
) -> error_stack::Result<Result<Lease, DriveOutcome>, KernelError> {
    let (tx_deps, worker, token, duration) = (
        deps.clone(),
        worker.to_string(),
        random_token(),
        config.lease,
    );
    deps.transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, worker, token) = (tx_deps.clone(), worker.clone(), token.clone());
            Box::pin(async move {
                let repository = deps.key_ops_repository();
                repository.lock_control(conn).await?;
                let Some(operation) = repository
                    .find_operation(conn, operation_id, LockMode::Update)
                    .await?
                    .filter(|operation| operation.state == OperationState::Running)
                else {
                    return Ok(Err(DriveOutcome::Waiting(None)));
                };
                if !deps
                    .master_key_repository()
                    .is_eligible(conn, deps.key_runtime().boot_id())
                    .await?
                {
                    return Ok(Err(DriveOutcome::NotEligible));
                }
                let Some(write_version) = operation.write_version else {
                    return Ok(Err(DriveOutcome::Waiting(None)));
                };
                if deps
                    .key_runtime()
                    .ring()
                    .password_for(write_version)
                    .is_none()
                {
                    return Ok(Err(DriveOutcome::Waiting(None)));
                }
                if !can_work(&deps, conn, &operation).await? {
                    return Ok(Err(DriveOutcome::Waiting(None)));
                }
                let Some(leased) = repository
                    .take_lease(conn, operation_id, &worker, &token, duration)
                    .await?
                else {
                    return Ok(Err(DriveOutcome::Lost));
                };
                if leased.lease_epoch != operation.lease_epoch && leased.stage == "confirming" {
                    let now = repository.now(conn).await?;
                    repository
                        .begin_confirmation(conn, operation_id, now)
                        .await?;
                }
                Ok(Ok(Lease {
                    operation_id,
                    token,
                    epoch: leased.lease_epoch,
                }))
            })
        })
        .await
}

/// Whether this process can run a stage now: a request, a row of a version it sees, or only the
/// confirmation left.
async fn can_work<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
) -> error_stack::Result<bool, KernelError> {
    let repository = deps.key_ops_repository();
    if repository
        .requests(conn, operation.id)
        .await?
        .iter()
        .any(|request| request.state == "open")
    {
        return Ok(true);
    }
    let write_version = operation.write_version;
    let rows = repository
        .remaining_keys(
            conn,
            write_version,
            Some(KeyStateClass::Pending),
            1_000_000,
            0,
        )
        .await?;
    if rows.is_empty() {
        return Ok(true);
    }
    Ok(rows.iter().any(|row| {
        row.pw_version.is_some_and(|version| {
            password_for(deps, operation.id, operation.lease_epoch, version).is_some()
        })
    }))
}

/// The open requests of R4: P for a unit without a key, then the switch (EP7).
async fn request_step<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    operation: &Operation,
    config: &RotationConfig,
) -> error_stack::Result<Option<Step>, KernelError> {
    let (requests, units) = {
        let mut conn = deps.database_connection().connection().await?;
        let repository = deps.key_ops_repository();
        (
            repository.requests(&mut conn, operation.id).await?,
            repository.units(&mut conn, operation.id).await?,
        )
    };
    for request in requests.iter().filter(|request| request.state == "open") {
        let Some(unit) = units.iter().find(|unit| unit.id == request.unit_id) else {
            continue;
        };
        match unit.stage {
            UnitStage::Pending => {
                return Ok(Some(prepare_step(deps, lease, unit, config).await?));
            }
            UnitStage::Prepared => {
                return Ok(Some(
                    switch_step(deps, lease, &[unit.id], SwitchKind::Rebuild, None, config).await?,
                ));
            }
            _ => {}
        }
    }
    Ok(None)
}

struct Item {
    key: KeyRef,
    owner: KeyOwner,
    revision: i64,
    from: MasterKeyVersionId,
    algorithm: kernel::interfaces::crypto::SigningAlgorithm,
    ciphertext: EncryptedPrivateKey,
}

enum Converted {
    Encrypted(EncryptedPrivateKey),
    Aead,
    Failed,
}

/// RE1: one round. Control transaction A reserves the owners and re-reads the rows under their
/// locks, the decryption and the encryption happen in the key pool outside any transaction, and
/// control transaction B writes all of the results at once (every key row (4) before the state row
/// (5), which the write gate takes itself).
pub(crate) async fn convert_round<D: KeyRotating>(
    deps: &D,
    lease: &Lease,
    operation: &Operation,
    config: &RotationConfig,
) -> error_stack::Result<Step, KernelError> {
    let runtime = deps.key_runtime();
    let Some(write_version) = operation.write_version else {
        return Ok(Step::Waiting(None));
    };
    let Some(write_password) = runtime.ring().password_for(write_version) else {
        return Ok(Step::Waiting(None));
    };
    let capacity = runtime.pools().key_capacity().max(1);
    let candidates: Vec<KeyRecord> = {
        let mut conn = deps.database_connection().connection().await?;
        deps.key_ops_repository()
            .remaining_keys(
                &mut conn,
                Some(write_version),
                Some(KeyStateClass::Pending),
                (capacity * 8) as i64,
                0,
            )
            .await?
    }
    .into_iter()
    .filter(|row| {
        row.pw_version
            .is_some_and(|version| password_for(deps, operation.id, lease.epoch, version).is_some())
    })
    .take(capacity)
    .collect();
    if candidates.is_empty() {
        return Ok(Step::Waiting(None));
    }

    // Control transaction A.
    let (tx_deps, tx_lease, tx_config, tx_candidates) =
        (deps.clone(), lease.clone(), *config, candidates);
    let outcome = deps
        .transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, lease, config, candidates) = (
                tx_deps.clone(),
                tx_lease.clone(),
                tx_config,
                tx_candidates.clone(),
            );
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, true, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(Err(step)),
                };
                let repository = deps.key_ops_repository();
                let now = repository.now(conn).await?;
                let mut items = Vec::new();
                for row in candidates {
                    let target = row.owner.target();
                    match repository.target_holder(conn, &target).await? {
                        Some(holder) if holder != operation.id => continue,
                        Some(_) => {}
                        None => {
                            if !repository
                                .acquire_target(conn, operation.id, "item", &target, None, now)
                                .await?
                            {
                                continue;
                            }
                        }
                    }
                    let locked = repository
                        .lock_keys(conn, std::slice::from_ref(&row.key))
                        .await?;
                    let usable = locked.first().filter(|record| {
                        record.has_ciphertext
                            && !record.is_marked()
                            && record.pw_version != operation.write_version
                    });
                    let stored = match usable {
                        Some(_) => repository.key_ciphertext(conn, &row.key).await?,
                        None => None,
                    };
                    let (Some(record), Some(stored)) = (locked.first(), stored) else {
                        repository
                            .release_target(conn, operation.id, &target, now)
                            .await?;
                        continue;
                    };
                    let Some(from) = stored.pw_version else {
                        continue;
                    };
                    items.push(Item {
                        key: record.key.clone(),
                        owner: record.owner.clone(),
                        revision: stored.revision,
                        from,
                        algorithm: record.algorithm,
                        ciphertext: stored.ciphertext,
                    });
                }
                Ok(Ok(items))
            })
        })
        .await?;
    let items = match outcome {
        Ok(items) => items,
        Err(step) => return Ok(step),
    };
    if items.is_empty() {
        return Ok(Step::Waiting(None));
    }

    // Decryption and encryption in the key pool, no transaction held.
    let mut tasks = tokio::task::JoinSet::new();
    for (index, item) in items.iter().enumerate() {
        let from_password = password_for(deps, operation.id, lease.epoch, item.from);
        let (worker, ciphertext, algorithm, new_password) = (
            deps.clone(),
            item.ciphertext.clone(),
            item.algorithm,
            write_password.clone(),
        );
        tasks.spawn(async move {
            let Some(from_password) = from_password else {
                return (index, Converted::Failed);
            };
            let pools = worker.key_runtime().pools().clone();
            let done = pools
                .run_key(move || {
                    let encryptor = worker.key_encryptor();
                    match encryptor.decrypt(&ciphertext, &from_password) {
                        Ok(pem) => match encryptor.encrypt(&pem, &new_password, algorithm) {
                            Ok(encrypted) => Converted::Encrypted(encrypted),
                            Err(_) => Converted::Failed,
                        },
                        Err(report) if is_aead_failed(&report) => Converted::Aead,
                        Err(_) => Converted::Failed,
                    }
                })
                .await
                .unwrap_or(Converted::Failed);
            (index, done)
        });
    }
    let mut results: Vec<Option<Converted>> = (0..items.len()).map(|_| None).collect();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((index, converted)) = joined {
            results[index] = Some(converted);
        }
    }

    // Control transaction B.
    let (tx_deps, tx_lease, tx_config) = (deps.clone(), lease.clone(), *config);
    let shared = std::sync::Arc::new((items, results));
    let step = deps
        .transaction_manager()
        .transaction(move |conn: &mut Conn<D>| {
            let (deps, lease, config, shared) =
                (tx_deps.clone(), tx_lease.clone(), tx_config, shared.clone());
            Box::pin(async move {
                let operation = match enter(&deps, conn, &lease, true, &config).await? {
                    Ok(operation) => operation,
                    Err(step) => return Ok(step),
                };
                write_results(&deps, conn, &operation, &shared.0, &shared.1).await?;
                Ok(Step::Progressed)
            })
        })
        .await?;
    Ok(step)
}

async fn write_results<D: KeyRotating>(
    deps: &D,
    conn: &mut Conn<D>,
    operation: &Operation,
    items: &[Item],
    results: &[Option<Converted>],
) -> error_stack::Result<(), KernelError> {
    let repository = deps.key_ops_repository();
    let master = deps.master_key_repository();
    let Some(write_version) = operation.write_version else {
        return Ok(());
    };
    let now = repository.now(conn).await?;
    let mut failed_owners: Vec<KeyOwner> = items
        .iter()
        .zip(results)
        .filter(|(_, result)| matches!(result, Some(Converted::Aead)))
        .map(|(item, _)| item.owner.clone())
        .collect();
    failed_owners.sort_by_key(|owner| (matches!(owner, KeyOwner::Instance), owner.id()));
    failed_owners.dedup();
    if !failed_owners.is_empty() {
        repository.lock_owner_states(conn, &failed_owners).await?;
    }
    let keys: Vec<KeyRef> = items.iter().map(|item| item.key.clone()).collect();
    repository.lock_keys(conn, &keys).await?;
    for (item, result) in items.iter().zip(results) {
        match result {
            Some(Converted::Encrypted(encrypted)) => {
                match repository
                    .reencrypt_cas(
                        conn,
                        &item.key,
                        item.revision,
                        item.from,
                        write_version,
                        encrypted,
                    )
                    .await?
                {
                    CasOutcome::Written
                    | CasOutcome::Erased
                    | CasOutcome::AlreadyWritten
                    | CasOutcome::Marked
                    | CasOutcome::RevisionChanged
                    | CasOutcome::NotFound => {}
                }
            }
            Some(Converted::Aead) => {
                if repository
                    .mark_key(
                        conn,
                        &item.key,
                        item.revision,
                        UndecryptableReason::Aead,
                        now,
                    )
                    .await?
                {
                    master
                        .open_notification(
                            conn,
                            "key_undecryptable",
                            &notification_target(&item.key),
                            UndecryptableReason::Aead.as_str(),
                        )
                        .await?;
                }
            }
            Some(Converted::Failed) | None => {}
        }
    }
    ensure_eligible(deps, conn).await?;
    let mut released: Vec<String> = Vec::new();
    for item in items {
        let target = item.owner.target();
        if !released.contains(&target) {
            repository
                .release_target(conn, operation.id, &target, now)
                .await?;
            released.push(target);
        }
    }
    Ok(())
}

pub(crate) fn notification_target(key: &KeyRef) -> String {
    match key {
        KeyRef::Profile(_) => format!("profile:{}", key.text()),
        KeyRef::Instance(_) => format!("instance:{}", key.text()),
    }
}

#[allow(dead_code)]
fn _unused(_: OffsetDateTime) {}
