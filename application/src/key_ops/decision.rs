//! The permission to send a claimed delivery job (E1-R B5 G1 to G9, OC1 to OC3; E1-0 D1 to D4).
//!
//! The signature is made outside any transaction (SG1). This transaction then decides, with the
//! owner's state row (lock point 3) held FOR SHARE and the job row (7) FOR UPDATE, whether the send
//! may start. Nothing is signed or decrypted in it. A switch, a lock or a mark commits under (3) FOR
//! UPDATE, so a permission either sees it or finishes before it starts (E1-V P-2).

use super::signing::{unavailable, KeySigning, SigningUnavailable};
use error_stack::Report;
use kernel::interfaces::database::{DependOnTransactionManager, TransactionManager};
use kernel::interfaces::repository::{
    DependOnKeyOpsRepository, DependOnProfileDeliveryJobRepository, KeyOpsRepository, LockMode,
    MasterKeyRepository, ProfileDeliveryJobRepository,
};
use kernel::prelude::entity::{
    ClaimedProfileDeliveryJob, DeliveryActivityType, KeyOwner, KeyRef, KeyState, OperationMode,
};
use kernel::KernelError;
use time::{Duration, OffsetDateTime};

/// How long a job that cannot be signed now waits before it is due again (no attempt is counted).
pub const UNCLAIM_DELAY: Duration = Duration::seconds(10);

/// What signing the request came to (outside the transaction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningInput {
    Signed {
        key: KeyRef,
        revision: i64,
    },
    Unavailable {
        reason: SigningUnavailable,
        retry_after: Option<OffsetDateTime>,
    },
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// G1: the lease is not the caller's any more. Nothing was written, nothing is sent.
    LeaseLost,
    /// G2: the fixed Update reached an end (the reason is the cancel reason; no signature again).
    Cancelled(&'static str),
    /// G3 to G6: the job was given back without counting an attempt.
    Unclaimed,
    /// G7: the signature could not be made for a reason that counts (a transient failure).
    SigningFailed,
    /// G8: another key is active now; sign again and decide again.
    Resign,
    /// G9: the send may start. The lease is extended and the signing key recorded.
    Permit,
}

pub const REASON_CUTOFF: &str = "key_rotation_cutoff";
pub const REASON_KEY_MARKED: &str = "key_marked";
pub const REASON_OPERATION_ENDED: &str = "operation_ended";
pub const REASON_SUPERSEDED: &str = "superseded";

/// The fixed Update's end condition (OC1), `None` while it may still be sent.
#[allow(clippy::too_many_arguments)]
fn fixed_update_end(
    mode: OperationMode,
    now: OffsetDateTime,
    deadline: Option<OffsetDateTime>,
    owner_gen: i64,
    job_gen: i64,
    lock_operation: Option<i64>,
    job_operation: i64,
    signing_key: Option<(KeyState, i64, bool)>,
    job_key_revision: i64,
) -> Option<&'static str> {
    let key_still_usable = signing_key.is_some_and(|(state, revision, marked)| {
        state == KeyState::Active && revision == job_key_revision && !marked
    });
    match mode {
        OperationMode::Normal => {
            if deadline.is_some_and(|deadline| now >= deadline) {
                Some(REASON_CUTOFF)
            } else if !key_still_usable {
                Some(REASON_KEY_MARKED)
            } else if lock_operation != Some(job_operation) || owner_gen != job_gen {
                Some(REASON_OPERATION_ENDED)
            } else {
                None
            }
        }
        OperationMode::Immediate => {
            if !key_still_usable || owner_gen != job_gen {
                Some(REASON_SUPERSEDED)
            } else {
                None
            }
        }
    }
}

type Conn<D> = <<D as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as kernel::interfaces::database::DatabaseConnection>::Connection;

/// The decision transaction. `lease_extension` is the lease a permitted send runs under; `can_resign`
/// says whether G8 may ask for another signature (it is asked at most twice by the caller).
pub async fn decide_send<D>(
    deps: &D,
    claim: &ClaimedProfileDeliveryJob,
    signing: &SigningInput,
    lease_extension: Duration,
    can_resign: bool,
) -> error_stack::Result<Decision, KernelError>
where
    D: KeySigning + DependOnProfileDeliveryJobRepository,
{
    let worker = deps.clone();
    let claim = claim.clone();
    let signing = signing.clone();
    deps.transaction_manager()
        .transaction(move |executor: &mut Conn<D>| {
            Box::pin(async move {
                decide_in_transaction(
                    &worker,
                    executor,
                    &claim,
                    &signing,
                    lease_extension,
                    can_resign,
                )
                .await
            })
        })
        .await
}

async fn decide_in_transaction<D>(
    deps: &D,
    conn: &mut Conn<D>,
    claim: &ClaimedProfileDeliveryJob,
    signing: &SigningInput,
    lease_extension: Duration,
    can_resign: bool,
) -> error_stack::Result<Decision, KernelError>
where
    D: KeySigning + DependOnProfileDeliveryJobRepository,
{
    let ops = deps.key_ops_repository();
    let owner = KeyOwner::Profile(claim.sender.clone());

    // (3) FOR SHARE, then (4) read, then (7) FOR UPDATE (E1-0 1.5, D1).
    let owner_state = ops.owner_state(conn, &owner, LockMode::Share).await?;
    let keys = ops.owner_keys(conn, &owner, LockMode::None).await?;
    let job = ops.lock_job_for_decision(conn, *claim.id.as_ref()).await?;
    let now = ops.now(conn).await?;

    // G1.
    let held = job.as_ref().is_some_and(|job| {
        job.state == "in_flight"
            && job.lease_token.as_deref() == Some(claim.lease_token.as_str())
            && job.attempt_count == claim.attempt_no
            && job.lease_expires_at.is_some_and(|at| at > now)
    });
    let Some(job) = job.filter(|_| held) else {
        return Ok(Decision::LeaseLost);
    };

    // G2: a fixed Update that reached an end is cancelled here and never signed again.
    if let (
        Some(operation_id),
        Some(unit_id),
        Some(signing_key_id),
        Some(revision),
        Some(job_gen),
    ) = (
        job.operation_id,
        job.unit_id,
        job.signing_key_id.as_deref(),
        job.signing_key_revision,
        job.owner_gen,
    ) {
        let operation = ops
            .find_operation(conn, operation_id, LockMode::None)
            .await?;
        let unit = ops.find_unit(conn, unit_id).await?;
        if let (Some(operation), Some(unit), Some(state)) = (operation, unit, owner_state.as_ref())
        {
            let deadline = ops
                .batches(conn, operation_id)
                .await?
                .into_iter()
                .find(|batch| batch.id == unit.batch_id)
                .and_then(|batch| batch.deadline);
            let record = keys.iter().find(|key| key.key.text() == signing_key_id);
            let reason = fixed_update_end(
                operation.mode,
                now,
                deadline,
                state.gen,
                job_gen,
                state.lock_op_id,
                operation_id,
                record.map(|key| (key.state(), key.revision, key.is_marked())),
                revision,
            );
            if let Some(reason) = reason {
                ops.cancel_job(conn, *claim.id.as_ref(), reason, now)
                    .await?;
                return Ok(Decision::Cancelled(reason));
            }
        }
    }

    // The owner row is created before the first key of an owner (a trigger). Without it nothing is
    // permitted.
    let Some(owner_state) = owner_state else {
        return give_back(deps, conn, claim, now, UNCLAIM_DELAY).await;
    };
    // G3: a degraded process sends nothing and counts no attempt.
    let visible = deps.key_runtime().ring().visible_versions();
    if deps
        .master_key_repository()
        .is_degraded(conn, &visible)
        .await?
    {
        return give_back(deps, conn, claim, now, UNCLAIM_DELAY).await;
    }
    // G4: the owner Account is restricted.
    if ops.owner_restricted(conn, &claim.sender).await? {
        return give_back(deps, conn, claim, now, UNCLAIM_DELAY).await;
    }
    // G5: locked by a rotation, and this job is not that rotation's Update.
    if owner_state
        .lock_op_id
        .is_some_and(|lock| job.operation_id != Some(lock))
    {
        return give_back(deps, conn, claim, now, UNCLAIM_DELAY).await;
    }
    match signing {
        // G6.
        SigningInput::Unavailable {
            reason:
                SigningUnavailable::Locked
                | SigningUnavailable::Degraded
                | SigningUnavailable::VersionUnavailable,
            retry_after,
        } => {
            let delay = retry_after
                .map(|at| (at - now).max(UNCLAIM_DELAY))
                .unwrap_or(UNCLAIM_DELAY);
            give_back(deps, conn, claim, now, delay).await
        }
        // G7: the existing signing failure (a transient failure that counts).
        SigningInput::Unavailable { .. } | SigningInput::Internal => Ok(Decision::SigningFailed),
        SigningInput::Signed { key, revision } => {
            // G8: a normal job signed with a key that is not the active one any more.
            if job.unit_id.is_none() {
                let active = keys.iter().find(|record| {
                    record.state() == KeyState::Active && record.scheme == super::signing::SCHEME
                });
                if active.map(|record| (record.key.clone(), record.revision))
                    != Some((key.clone(), *revision))
                {
                    return if can_resign {
                        Ok(Decision::Resign)
                    } else {
                        give_back(deps, conn, claim, now, UNCLAIM_DELAY).await
                    };
                }
            }
            // G9.
            ops.permit_send(
                conn,
                *claim.id.as_ref(),
                lease_extension,
                key,
                *revision,
                now,
            )
            .await?;
            Ok(Decision::Permit)
        }
    }
}

/// Gives the job back without counting an attempt.
async fn give_back<D>(
    deps: &D,
    conn: &mut Conn<D>,
    claim: &ClaimedProfileDeliveryJob,
    now: OffsetDateTime,
    delay: Duration,
) -> error_stack::Result<Decision, KernelError>
where
    D: KeySigning + DependOnProfileDeliveryJobRepository,
{
    deps.profile_delivery_job_repository()
        .defer_uncounted(conn, claim, now, delay)
        .await?;
    Ok(Decision::Unclaimed)
}

/// What kind of delivery the job is (a rotation's Update or a relationship activity).
pub fn is_key_update(claim: &ClaimedProfileDeliveryJob) -> bool {
    claim.activity_type == DeliveryActivityType::Update && claim.key_update.is_some()
}

/// Classifies a signing error for [`decide_send`].
pub fn signing_input_of(error: &Report<KernelError>) -> SigningInput {
    match unavailable(error) {
        Some(reason) => SigningInput::Unavailable {
            reason,
            retry_after: super::signing::locked_until(error),
        },
        None => SigningInput::Internal,
    }
}

#[allow(unused_imports)]
use DependOnKeyOpsRepository as _;
#[allow(unused_imports)]
use DependOnTransactionManager as _;
