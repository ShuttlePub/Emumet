//! Link management use cases (flow B): list, private setting and unlink, with the best-effort
//! Hydra revocation that may follow an unlink. See docs/home-links.md.
use error_stack::Report;
use kernel::interfaces::database::{DependOnTransactionManager, TransactionManager};
use kernel::interfaces::link_management::{
    DependOnLinkGrantRevoker, DependOnLinkManagementStore, GrantPair, LinkGrantRevoker, LinkItem,
    LinkListView, LinkManagementStore, ManageResult,
};
use kernel::interfaces::login_consent::UpstreamError;
use kernel::prelude::entity::AuthAccountId;
use kernel::KernelError;

const ATTEMPTS: usize = 3;

pub trait LinkManagementUseCase:
    DependOnLinkManagementStore
    + DependOnLinkGrantRevoker
    + DependOnTransactionManager
    + Clone
    + 'static
{
    fn list_profile_links(
        &self,
        auth: &AuthAccountId,
        nanoid: &str,
    ) -> impl std::future::Future<
        Output = error_stack::Result<ManageResult<LinkListView>, KernelError>,
    > + Send {
        let deps = self.clone();
        let auth = auth.clone();
        let nanoid = nanoid.to_owned();
        async move {
            retried(|| {
                let (worker, auth, nanoid) = (deps.clone(), auth.clone(), nanoid.clone());
                deps.transaction_manager().transaction(move |c| {
                    Box::pin(
                        async move { worker.link_management_store().list(c, &auth, &nanoid).await },
                    )
                })
            })
            .await
        }
    }

    fn set_profile_link_private(
        &self,
        auth: &AuthAccountId,
        nanoid: &str,
        link_id: &str,
        enabled: bool,
    ) -> impl std::future::Future<Output = error_stack::Result<ManageResult<LinkItem>, KernelError>> + Send
    {
        let deps = self.clone();
        let auth = auth.clone();
        let nanoid = nanoid.to_owned();
        let link_id = link_id.to_owned();
        async move {
            retried(|| {
                let (worker, auth, nanoid, link_id) =
                    (deps.clone(), auth.clone(), nanoid.clone(), link_id.clone());
                deps.transaction_manager().transaction(move |c| {
                    Box::pin(async move {
                        worker
                            .link_management_store()
                            .set_private(c, &auth, &nanoid, &link_id, enabled)
                            .await
                    })
                })
            })
            .await
        }
    }

    /// Unlinks once. After the commit, and only when this unlink took its `(grant_subject,
    /// client_id)` pair from one active link to none, asks Hydra to revoke the pair (best effort:
    /// a failure is logged and never changes the answer).
    fn unlink_profile_link(
        &self,
        auth: &AuthAccountId,
        nanoid: &str,
        link_id: &str,
    ) -> impl std::future::Future<Output = error_stack::Result<ManageResult<()>, KernelError>> + Send
    {
        let deps = self.clone();
        let auth = auth.clone();
        let nanoid = nanoid.to_owned();
        let link_id = link_id.to_owned();
        async move {
            let done = retried(|| {
                let (worker, auth, nanoid, link_id) =
                    (deps.clone(), auth.clone(), nanoid.clone(), link_id.clone());
                deps.transaction_manager().transaction(move |c| {
                    Box::pin(async move {
                        worker
                            .link_management_store()
                            .unlink(c, &auth, &nanoid, &link_id)
                            .await
                    })
                })
            })
            .await?;
            let done = match done {
                Ok(done) => done,
                Err(denied) => return Ok(Err(denied)),
            };
            if let Some(pair) = done.revoke {
                revoke_if_not_regranted(&deps, &done.link_id, pair).await;
            }
            Ok(Ok(()))
        }
    }
}

impl<T> LinkManagementUseCase for T where
    T: DependOnLinkManagementStore
        + DependOnLinkGrantRevoker
        + DependOnTransactionManager
        + Clone
        + 'static
{
}

/// A fresh transaction re-discovers the owner when it changed meanwhile; never an out-of-order gate.
async fn retried<T, F, Fut>(mut run: F) -> error_stack::Result<T, KernelError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = error_stack::Result<T, KernelError>>,
{
    let mut attempt = 1;
    loop {
        let result = run().await;
        if attempt < ATTEMPTS
            && matches!(&result, Err(e) if matches!(e.current_context(), KernelError::Concurrency))
        {
            attempt += 1;
            continue;
        }
        return result;
    }
}

/// After the unlink's commit, outside the business transaction. The unlink decided to revoke
/// because no active link of the pair was left. A grant created since (a re-link of the pair on any
/// Profile) must not be revoked with it, and one created while the revocation is in flight must not
/// be either, so the pair lock (the one a consent commit takes before it creates a grant for the
/// pair) is held, in a transaction that does nothing else, from the re-check across the Hydra call:
/// a consent commit for the pair is serialized to before the re-check (the revocation is skipped) or
/// after the Hydra call (its grant is newer than the revocation). The wait of both sides is bounded.
async fn revoke_if_not_regranted<T: LinkManagementUseCase>(
    deps: &T,
    link_id: &str,
    pair: GrantPair,
) {
    #[cfg(any(test, feature = "test-mode"))]
    test_hooks::at(link_id, "before_revoke_check").await;
    #[cfg(feature = "test-mode")]
    super::link_consent::test_stop("mgmt_before_revoke_check").await;
    let outcome = {
        let worker = deps.clone();
        let pair = pair.clone();
        let _hook_id = link_id.to_owned();
        deps.transaction_manager()
            .transaction(move |c| {
                Box::pin(async move {
                    worker.link_management_store().lock_pair(c, &pair).await?;
                    if worker
                        .link_management_store()
                        .has_active_grant(c, &pair)
                        .await?
                    {
                        return Ok(RevokeOutcome::Regranted);
                    }
                    #[cfg(any(test, feature = "test-mode"))]
                    test_hooks::at(&_hook_id, "before_revoke_call").await;
                    let revoked = worker
                        .link_grant_revoker()
                        .revoke(&pair.subject, &pair.client_id)
                        .await;
                    Ok(match revoked {
                        Ok(()) => RevokeOutcome::Revoked,
                        Err(e) => RevokeOutcome::Failed(e),
                    })
                })
            })
            .await
    };
    match outcome {
        Ok(RevokeOutcome::Revoked) => {}
        Ok(RevokeOutcome::Regranted) => {
            tracing::info!(
                link_id,
                "grant revocation skipped: the pair was linked again"
            );
        }
        Ok(RevokeOutcome::Failed(e)) => {
            let report = Report::new(e);
            tracing::warn!(link_id, error = ?report, "grant revocation at the authorization server failed (best effort)");
        }
        Err(e) => {
            tracing::warn!(link_id, error = ?e, "grant revocation skipped: the pair could not be locked and re-checked");
        }
    }
}

enum RevokeOutcome {
    Revoked,
    Regranted,
    Failed(UpstreamError),
}

/// Stop points between the unlink's commit and its revocation, compiled only into test builds
/// (`cargo test`, or the `test-mode` feature the dev-dependencies of the tests switch on), never
/// into the release binary. A test arms a point for one link; the unlink then waits there until the
/// test lets it go, so that another request can run in between.
#[cfg(any(test, feature = "test-mode"))]
pub mod test_hooks {
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;

    type Entry = (String, &'static str, Arc<Notify>, Arc<Notify>);
    static ARMED: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

    /// Returns (reached, proceed): `reached` fires when the unlink is at the point, it continues
    /// after `proceed.notify_one()`.
    pub fn arm(link_id: &str, point: &'static str) -> (Arc<Notify>, Arc<Notify>) {
        let (reached, proceed) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        ARMED
            .lock()
            .unwrap()
            .push((link_id.to_owned(), point, reached.clone(), proceed.clone()));
        (reached, proceed)
    }

    pub(super) async fn at(link_id: &str, point: &'static str) {
        let hit = {
            let mut armed = ARMED.lock().unwrap();
            armed
                .iter()
                .position(|e| e.0 == link_id && e.1 == point)
                .map(|i| armed.remove(i))
                .map(|e| (e.2, e.3))
        };
        if let Some((reached, proceed)) = hit {
            reached.notify_one();
            proceed.notified().await;
        }
    }
}
