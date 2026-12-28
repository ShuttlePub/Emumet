use super::auth_mail::AuthMailUseCase;
use super::registration_gate::{RecordRegistrationEnforcementUseCase, RegistrationGateView};
use error_stack::Report;
use kernel::interfaces::database::{DatabaseConnection, TransactionManager};
use kernel::interfaces::repository::{
    apply_gate_observation, DependOnRegistrationEnforcementProbeClient,
    DependOnRegistrationEnforcementProbeRepository, EnforcementCanary, EnforcementProbeEvidence,
    EnforcementProbeId, EnforcementProbeMode, RegistrationEnforcementProbeClient,
    RegistrationEnforcementProbeRepository, RegistrationGateRepository,
};
use kernel::KernelError;
use rand::RngCore;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use time::OffsetDateTime;
use tokio::time::Instant;

/// One cycle, with all its paths, must end within this. The worker abandons it afterwards.
pub const ENFORCEMENT_PROBE_CYCLE_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
const CODE_WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);
const CODE_POLL: std::time::Duration = std::time::Duration::from_millis(200);

fn probe_id() -> EnforcementProbeId {
    let mut bytes = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    EnforcementProbeId::parse(&bytes.iter().map(|b| format!("{b:02x}")).collect::<String>())
        .expect("generated lowercase hex")
}

pub trait RegistrationEnforcementMonitorUseCase:
    RecordRegistrationEnforcementUseCase
    + DependOnRegistrationEnforcementProbeRepository
    + DependOnRegistrationEnforcementProbeClient
    + AuthMailUseCase
{
    /// Check persisted business evidence under the gate lock. A provider update cannot heal it.
    fn refresh_registration_enforcement(
        &self,
    ) -> impl Future<Output = error_stack::Result<RegistrationGateView, KernelError>> + Send {
        async move {
            let deps = self.clone();
            let state = self
                .transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        let mut observation = deps
                            .registration_gate_repository()
                            .load_for_update(executor)
                            .await?
                            .observation;
                        let evidence = deps
                            .registration_enforcement_probe_repository()
                            .evidence(executor)
                            .await?;
                        observation.enforcement_verified = evidence.is_some_and(|e| {
                            !deps
                                .registration_enforcement_probe_client()
                                .target_keys()
                                .is_empty()
                                && e.is_current(
                                    deps.registration_enforcement_probe_client().generation(),
                                    OffsetDateTime::now_utc(),
                                )
                        });
                        apply_gate_observation(
                            deps.registration_gate_repository(),
                            executor,
                            observation,
                            OffsetDateTime::now_utc(),
                        )
                        .await
                    })
                })
                .await?;
            Ok(RegistrationGateView::new(state))
        }
    }

    /// This acknowledges only a pre-created random probe bound to its real flow.
    /// Every reserved canary is denied, including malformed/unregistered probes.
    fn receive_registration_enforcement_canary(
        &self,
        id: Option<&str>,
        flow_id: &str,
        email: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send {
        async move {
            let Some(id) = id.and_then(EnforcementProbeId::parse) else {
                return Ok(false);
            };
            if id.email() != email.to_ascii_lowercase() {
                return Ok(false);
            }
            let mut executor = self.database_connection().connection().await?;
            self.registration_enforcement_probe_repository()
                .receive(&mut executor, &id, flow_id, OffsetDateTime::now_utc())
                .await
        }
    }

    fn invalidate_registration_enforcement(
        &self,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send {
        async move {
            // Persist stop/notification before cleanup or any further external I/O.
            let deps = self.clone();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        let at = OffsetDateTime::now_utc();
                        let mut observation = deps
                            .registration_gate_repository()
                            .load_for_update(executor)
                            .await?
                            .observation;
                        deps.registration_enforcement_probe_repository()
                            .save_evidence(
                                executor,
                                &EnforcementProbeEvidence {
                                    generation: deps
                                        .registration_enforcement_probe_client()
                                        .generation()
                                        .to_string(),
                                    verified: false,
                                    checked_at: at,
                                    valid_until: at,
                                },
                            )
                            .await?;
                        observation.enforcement_verified = false;
                        apply_gate_observation(
                            deps.registration_gate_repository(),
                            executor,
                            observation,
                            at,
                        )
                        .await?;
                        Ok(())
                    })
                })
                .await
        }
    }

    fn run_registration_enforcement_probe(
        &self,
        interval: time::Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send {
        async move {
            if interval < time::Duration::seconds(1) || interval > time::Duration::minutes(5) {
                return Err(Report::new(KernelError::Validation));
            }
            let deps = self.clone();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        let began = OffsetDateTime::now_utc();
                        let deadline = Instant::now() + ENFORCEMENT_PROBE_CYCLE_LIMIT;
                        if !deps
                            .registration_enforcement_probe_repository()
                            .begin_cycle(executor, began, interval)
                            .await?
                        {
                            return Ok(false);
                        }
                        let client = deps.registration_enforcement_probe_client();
                        let targets = client.target_keys();
                        let mut verified = !targets.is_empty();
                        let mut connection = deps.database_connection().connection().await?;
                        let pending = deps
                            .registration_enforcement_probe_repository()
                            .pending_cleanup(&mut connection, began)
                            .await?;
                        drop(connection);
                        if pending.len() > 512 {
                            deps.invalidate_registration_enforcement().await?;
                            return Err(Report::new(KernelError::Internal));
                        }
                        for canary in pending {
                            if !cleanup(&deps, &canary).await? {
                                verified = false;
                            }
                        }
                        // The paths run concurrently inside this future: dropping the cycle
                        // stops all of them. None holds a connection while it waits.
                        let failed = AtomicBool::new(!verified);
                        let paths = targets.iter().flat_map(|target| {
                            [EnforcementProbeMode::Api, EnforcementProbeMode::Browser]
                                .map(|mode| probe_path(&deps, target, mode, deadline, &failed))
                        });
                        let results = futures::future::join_all(paths).await;
                        let verified = !targets.is_empty() && !failed.load(Ordering::SeqCst);
                        let mut connection = deps.database_connection().connection().await?;
                        deps.registration_enforcement_probe_repository()
                            .save_evidence(
                                &mut connection,
                                &EnforcementProbeEvidence {
                                    generation: client.generation().to_string(),
                                    verified,
                                    checked_at: began,
                                    valid_until: began + interval * 2,
                                },
                            )
                            .await?;
                        drop(connection);
                        deps.refresh_registration_enforcement().await?;
                        results
                            .into_iter()
                            .collect::<error_stack::Result<(), _>>()?;
                        Ok(true)
                    })
                })
                .await
        }
    }
}

/// One (target, mode): a canary registration with the mailed code must be denied by the guard. The
/// first problem of any path persists the stop before anything else of that path happens.
async fn probe_path<T: RegistrationEnforcementMonitorUseCase>(
    deps: &T,
    target: &str,
    mode: EnforcementProbeMode,
    deadline: Instant,
    failed: &AtomicBool,
) -> error_stack::Result<(), KernelError> {
    let result = probe_canary(deps, target, mode, deadline, failed).await;
    if result.is_err() {
        stop(deps, failed).await?;
    }
    result
}

async fn stop<T: RegistrationEnforcementMonitorUseCase>(
    deps: &T,
    failed: &AtomicBool,
) -> error_stack::Result<(), KernelError> {
    failed.store(true, Ordering::SeqCst);
    deps.invalidate_registration_enforcement().await
}

async fn probe_canary<T: RegistrationEnforcementMonitorUseCase>(
    deps: &T,
    target: &str,
    mode: EnforcementProbeMode,
    deadline: Instant,
    failed: &AtomicBool,
) -> error_stack::Result<(), KernelError> {
    let client = deps.registration_enforcement_probe_client();
    let Ok(flow) = client.initialize(target, mode).await else {
        return stop(deps, failed).await;
    };
    let canary = EnforcementCanary {
        id: probe_id(),
        target_key: target.to_string(),
        flow_id: flow.flow_id.clone(),
        created_at: OffsetDateTime::now_utc(),
    };
    let mut connection = deps.database_connection().connection().await?;
    deps.registration_enforcement_probe_repository()
        .prepare(&mut connection, &canary)
        .await?;
    drop(connection);

    let code = if client
        .request_code(&flow, &canary.id)
        .await
        .unwrap_or(false)
    {
        captured_code(deps, &canary.id, deadline).await?
    } else {
        None
    };
    let denied = match code {
        Some(code) => client
            .submit_code(&flow, &canary.id, &code)
            .await
            .unwrap_or(false),
        None => false,
    };
    if !denied {
        stop(deps, failed).await?;
    }
    let mut connection = deps.database_connection().connection().await?;
    let received = deps
        .registration_enforcement_probe_repository()
        .was_received(&mut connection, &canary.id)
        .await?;
    drop(connection);
    if !received {
        stop(deps, failed).await?;
    }
    let clear = cleanup(deps, &canary).await?;
    if denied && received && clear {
        let mut connection = deps.database_connection().connection().await?;
        deps.registration_enforcement_probe_repository()
            .settle(&mut connection, &canary.id)
            .await?;
    } else {
        failed.store(true, Ordering::SeqCst);
    }
    Ok(())
}

/// The code Kratos mailed to the canary, taken once from the auth mail courier's capture. The code
/// stays in memory only.
async fn captured_code<T: RegistrationEnforcementMonitorUseCase>(
    deps: &T,
    id: &EnforcementProbeId,
    deadline: Instant,
) -> error_stack::Result<Option<String>, KernelError> {
    let until = deadline.min(Instant::now() + CODE_WAIT_LIMIT);
    loop {
        if let Some(code) = deps.take_auth_mail_captured_code(id).await? {
            return Ok(Some(code));
        }
        if Instant::now() >= until {
            return Ok(None);
        }
        tokio::time::sleep(CODE_POLL).await;
    }
}

async fn cleanup<T: RegistrationEnforcementMonitorUseCase>(
    deps: &T,
    canary: &EnforcementCanary,
) -> error_stack::Result<bool, KernelError> {
    let client = deps.registration_enforcement_probe_client();
    let identities = match client
        .created_identities(&canary.target_key, &canary.id)
        .await
    {
        Ok(ids) => ids,
        Err(_) => {
            deps.invalidate_registration_enforcement().await?;
            return Err(Report::new(KernelError::Internal));
        }
    };
    if identities.is_empty() {
        return Ok(true);
    }
    deps.invalidate_registration_enforcement().await?;
    for identity_id in identities {
        client
            .delete_identity(&canary.target_key, &canary.id, &identity_id)
            .await?;
    }
    Ok(false)
}

impl<T> RegistrationEnforcementMonitorUseCase for T where
    T: RecordRegistrationEnforcementUseCase
        + DependOnRegistrationEnforcementProbeRepository
        + DependOnRegistrationEnforcementProbeClient
        + AuthMailUseCase
{
}
