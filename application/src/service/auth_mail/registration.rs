//! 登録の送信で E5 が E4 に足す判定。契約の正本は `docs/auth-assurance.md`。

use super::{recipient_hash, AuthMailDeps};
use error_stack::Report;
use kernel::interfaces::auth_assurance::{
    DependOnRegisteredIdentifierLookup, RegisteredIdentifierLookup,
};
use kernel::interfaces::database::TransactionManager;
use kernel::interfaces::repository::{
    AuthMailRepository, NewRegistrationNotice, OutboxInsert, RegistrationSourceRepository,
};
use kernel::prelude::entity::{
    permit_is_live, AuthMailPurpose, NormalizedEmail, PermitId, AUTH_MAIL_CODE_TTL,
    REGISTRATION_SOURCE_LIMIT, REGISTRATION_SOURCE_WINDOW,
};
use kernel::KernelError;
use std::future::Future;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeOutcome {
    /// 案内を積み、permit を使った。
    Notified,
    /// 宛先は登録されていない。何も書かない (permit はそのまま使える)。
    NotRegistered,
    /// permit がない、使用済み、宛先か用途が違う、または期限切れ。何も書かない。
    PermitRejected,
}

pub trait RegistrationMailUseCase: AuthMailDeps + DependOnRegisteredIdentifierLookup {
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

    /// 宛先が登録済みなら、permit を使ってコードの代わりの案内を積む。照会は transaction の外で
    /// 行い、照会の間は DB の lock を持たない。
    fn notify_registered(
        &self,
        permit_id: &str,
        recipient: &NormalizedEmail,
        remaining: Duration,
    ) -> impl Future<Output = error_stack::Result<NoticeOutcome, KernelError>> + Send {
        async move {
            let started = Instant::now();
            let registered = self
                .registered_identifier_lookup()
                .is_registered(recipient.as_str())
                .await
                .map_err(|error| {
                    tracing::warn!("Looking up a registered identifier failed: {error}");
                    Report::new(KernelError::Internal)
                })?;
            if !registered {
                return Ok(NoticeOutcome::NotRegistered);
            }
            let deps = self.clone();
            let recipient = recipient.clone();
            let permit_id = PermitId::parse(permit_id);
            let remaining = remaining.saturating_sub(started.elapsed());
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        let repository = deps.auth_mail_repository();
                        repository.set_local_timeouts(executor, remaining).await?;
                        let Some(permit_id) = permit_id else {
                            return Ok(NoticeOutcome::PermitRejected);
                        };
                        let Some(permit) =
                            repository.lock_permit(executor, permit_id.as_str()).await?
                        else {
                            return Ok(NoticeOutcome::PermitRejected);
                        };
                        let hash = recipient_hash(&recipient);
                        if permit.consumed_at.is_some()
                            || permit.purpose != AuthMailPurpose::Registration
                            || permit.recipient_hash != hash
                        {
                            return Ok(NoticeOutcome::PermitRejected);
                        }
                        // 期限は permit の行 lock を取った後の時刻で判定する。
                        let now = repository.clock_now(executor).await?;
                        if !permit_is_live(permit.created_at, now) {
                            return Ok(NoticeOutcome::PermitRejected);
                        }
                        let notice = NewRegistrationNotice {
                            permit_id: permit_id.as_str(),
                            recipient: recipient.as_str(),
                            recipient_hash: &hash,
                            expires_at: permit.created_at + AUTH_MAIL_CODE_TTL,
                            received_at: now,
                        };
                        if repository
                            .insert_registration_notice(executor, notice)
                            .await?
                            == OutboxInsert::Conflict
                        {
                            return Ok(NoticeOutcome::PermitRejected);
                        }
                        repository
                            .consume_permit(executor, permit_id.as_str(), now)
                            .await?;
                        Ok(NoticeOutcome::Notified)
                    })
                })
                .await
        }
    }
}

impl<T> RegistrationMailUseCase for T where T: AuthMailDeps + DependOnRegisteredIdentifierLookup {}
