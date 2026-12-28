//! 登録の送信で E5 が E4 に足す判定。契約の正本は `docs/auth-assurance.md`。

use super::AuthMailDeps;
use kernel::interfaces::database::TransactionManager;
use kernel::interfaces::repository::{AuthMailRepository, RegistrationSourceRepository};
use kernel::prelude::entity::{REGISTRATION_SOURCE_LIMIT, REGISTRATION_SOURCE_WINDOW};
use kernel::KernelError;
use std::future::Future;
use std::time::Duration;

pub trait RegistrationMailUseCase: AuthMailDeps {
    /// 送信元を直近 1 時間に `REGISTRATION_SOURCE_LIMIT` 件まで通す。通したときだけ 1 行書く。
    /// 判定と記録は送信元の lock を持つ 1 つの transaction で行う。
    fn pass_registration_source(
        &self,
        source_hash: &str,
        remaining: Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send {
        async move {
            let deps = self.clone();
            let source_hash = source_hash.to_string();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        deps.auth_mail_repository()
                            .set_local_timeouts(executor, remaining)
                            .await?;
                        let sources = deps.registration_source_repository();
                        let now = sources.lock_source(executor, &source_hash).await?;
                        let since = now - REGISTRATION_SOURCE_WINDOW;
                        let passes = sources.count_passes(executor, &source_hash, since).await?;
                        if passes >= REGISTRATION_SOURCE_LIMIT {
                            return Ok(false);
                        }
                        sources.insert_pass(executor, &source_hash, now).await?;
                        Ok(true)
                    })
                })
                .await
        }
    }
}

impl<T> RegistrationMailUseCase for T where T: AuthMailDeps {}
