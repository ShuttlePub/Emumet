//! 認証メールの配信 (E4 auth-mailer) の use case。契約の正本は `docs/auth-mail.md`。
//!
//! - permit (BFF が送信前に取る許可): 4 用途をまたいで 60 秒の間隔と 1 時間 15 通を判定する
//! - courier の到着 (Kratos → E4): permit と突き合わせて outbox に積む。204 は保存済み・重複・抑止・captured
//! - `enqueue_auth_code` (E6b が自分の transaction の中で呼ぶ) と `take_captured_code` (E3 の canary)
//! - 送信 worker の 1 件ぶんの処理 (lease → SMTP → 結果の書込み) と掃除
//!
//! 時刻の判定はすべて、宛先の lock または行 lock を取った後の DB 時刻 (`clock_timestamp()`) で行う。
//! コード・宛先・permit_id・hash はログに出さない。

pub mod registration;
pub mod template;

#[cfg(test)]
mod tests;

use crate::service::registration_protection::{
    RegistrationProtectionDeps, RegistrationProtectionReadinessUseCase,
};
use error_stack::Report;
use kernel::interfaces::database::{
    DatabaseConnection, DependOnDatabaseConnection, TransactionManager,
};
use kernel::interfaces::repository::{
    record_provider_result, AuthMailClass, AuthMailContent, AuthMailFinish, AuthMailRepository,
    AuthMailTransport, DependOnAuthMailRepository, DependOnAuthMailTransport,
    DependOnRegistrationSourceRepository, EnforcementProbeId, NewAuthMailOutbox, NewAuthMailPermit,
    NotAttempted, OutboxInsert, RegistrationGateRepository, RegistrationSourceRepository,
};
use kernel::prelude::entity::{
    auth_mail_backoff, decide_lease, evaluate, evaluate_permit, format_retry_at, is_six_digit_code,
    lease_next_attempt_at, retry_after_secs, start_window, AbandonReason, AuthMailPurpose,
    LeaseDecision, NormalizedEmail, OutboxStatus, PermitDecision, PermitId, Protection,
    ProviderOutcome, RegistrationDecision, SendLimit, SuppressReason, AUTH_MAIL_CLEANUP_BATCH,
    AUTH_MAIL_CODE_TTL, AUTH_MAIL_LEASE, AUTH_MAIL_MAX_ATTEMPTS,
};
use kernel::KernelError;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::future::Future;
use time::OffsetDateTime;

type Connection<T> =
    <<T as DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection;

/// この unit が使う依存の束 (blanket impl)。
pub trait AuthMailDeps:
    RegistrationProtectionDeps
    + DependOnAuthMailRepository
    + DependOnAuthMailTransport
    + DependOnRegistrationSourceRepository
{
}

impl<T> AuthMailDeps for T where
    T: RegistrationProtectionDeps
        + DependOnAuthMailRepository
        + DependOnAuthMailTransport
        + DependOnRegistrationSourceRepository
{
}

/// 宛先の hash。`hex(sha256("emumet/auth-mail/recipient:" ‖ normalized_email))`。
/// 平文の宛先を permit の表に置かず、照合にだけ使う。
pub fn recipient_hash(email: &NormalizedEmail) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"emumet/auth-mail/recipient:");
    hasher.update(email.as_str().as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn random_hex_16() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermitLimit {
    pub limit: SendLimit,
    pub retry_at: OffsetDateTime,
    pub retry_after_secs: i64,
}

impl PermitLimit {
    pub fn retry_at_rfc3339(&self) -> String {
        format_retry_at(self.retry_at)
    }
}

fn limited(release: OffsetDateTime, limit: SendLimit, now: OffsetDateTime) -> PermitLimit {
    PermitLimit {
        limit,
        retry_at: release,
        retry_after_secs: retry_after_secs(release, now),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermitOutcome {
    /// 許可。`permit_id` は BFF が Kratos へ渡す。
    Allowed {
        permit_id: String,
    },
    /// 予約アドレス、または registration で gate が受付中でない。permit は作らない。
    Denied,
    Limited(PermitLimit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// 許可して outbox に積んだ。`code_expires_at` を照合状態と同じ transaction に保存する。
    Enqueued {
        code_expires_at: OffsetDateTime,
    },
    Limited(PermitLimit),
}

/// courier が届けた 1 通 (コードを持つので Debug を実装しない)。
pub struct CourierMessage {
    pub template_type: String,
    pub recipient: NormalizedEmail,
    pub code: String,
    pub request_url: Option<String>,
    pub permit_id: Option<String>,
}

/// SMTP を始める前に lease を取った 1 件 (コードを持つので Debug を実装しない)。
pub struct LeasedAuthMail {
    pub id: i64,
    pub purpose: AuthMailPurpose,
    pub attempts: i16,
    lease_token: String,
    recipient: String,
    content: AuthMailContent,
    /// これを過ぎたら接続せずに終える (`exp − m` を `lease` の前に取った単調時計から求めた値)。
    start_before: std::time::Instant,
}

pub enum LeaseOutcome {
    /// 取れる行がない、または送信できない設定。
    Idle,
    /// 期限切れ・回数超過で終わらせた (すぐ次の行を見てよい)。
    Settled,
    Leased(LeasedAuthMail),
}

/// 判定 3・4 だけを行う共通部。呼び出し側が lock を取った後の時刻 `now` を渡す。
async fn evaluate_for_recipient<R: AuthMailRepository>(
    repository: &R,
    executor: &mut R::Connection,
    hash: &str,
    now: OffsetDateTime,
) -> error_stack::Result<PermitDecision, KernelError> {
    let times = repository.recent_permit_times(executor, hash, now).await?;
    Ok(evaluate_permit(&times, now))
}

/// E6b が自分の transaction の中で呼ぶ。transaction でない executor には何も書かずに `Err`。
/// `code` は ASCII 数字 6 桁、`ttl` は 600 秒だけを受け付ける (それ以外は lock も取らず `Err`)。
/// commit の前に止まれば、メールも照合状態も残らない。呼んだ後は外部への I/O をせずすぐに commit する
/// (宛先の advisory lock は呼び出し側の commit まで持たれる)。
pub async fn enqueue_auth_code<R: AuthMailRepository>(
    repository: &R,
    executor: &mut R::Connection,
    recipient: &NormalizedEmail,
    code: &str,
    ttl: time::Duration,
) -> error_stack::Result<EnqueueOutcome, KernelError> {
    if !is_six_digit_code(code) || ttl != AUTH_MAIL_CODE_TTL {
        return Err(Report::new(KernelError::Validation)
            .attach_printable("auth mail code must be six ASCII digits with the fixed ttl"));
    }
    repository.require_transaction(executor)?;
    let hash = recipient_hash(recipient);
    let now = repository.lock_recipient(executor, &hash).await?;
    match evaluate_for_recipient(repository, executor, &hash, now).await? {
        PermitDecision::Limited { limit, release } => {
            Ok(EnqueueOutcome::Limited(limited(release, limit, now)))
        }
        PermitDecision::Allowed => {
            let permit_id = random_hex_16();
            repository
                .insert_permit(
                    executor,
                    &NewAuthMailPermit {
                        permit_id: permit_id.clone(),
                        recipient_hash: hash.clone(),
                        purpose: AuthMailPurpose::EmailChange,
                        created_at: now,
                        consumed: true,
                    },
                )
                .await?;
            let code_expires_at = now + AUTH_MAIL_CODE_TTL;
            repository
                .insert_outbox(
                    executor,
                    &NewAuthMailOutbox {
                        permit_id: Some(permit_id),
                        purpose: Some(AuthMailPurpose::EmailChange),
                        status: OutboxStatus::Pending,
                        reason: None,
                        recipient: Some(recipient.as_str().to_string()),
                        code: Some(code.to_string()),
                        recipient_hash: hash,
                        code_expires_at: Some(code_expires_at),
                        next_attempt_at: Some(now),
                        received_at: now,
                    },
                )
                .await?;
            Ok(EnqueueOutcome::Enqueued { code_expires_at })
        }
    }
}

async fn issue_permit_in<T: AuthMailDeps>(
    deps: &T,
    executor: &mut Connection<T>,
    purpose: AuthMailPurpose,
    recipient: &NormalizedEmail,
    remaining: std::time::Duration,
) -> error_stack::Result<PermitOutcome, KernelError> {
    let repository = deps.auth_mail_repository();
    repository.set_local_timeouts(executor, remaining).await?;
    if purpose == AuthMailPurpose::Registration {
        let state = deps.registration_gate_repository().load(executor).await?;
        if !matches!(evaluate(&state), RegistrationDecision::Accept { .. }) {
            return Ok(PermitOutcome::Denied);
        }
    }
    let hash = recipient_hash(recipient);
    let now = repository.lock_recipient(executor, &hash).await?;
    match evaluate_for_recipient(repository, executor, &hash, now).await? {
        PermitDecision::Limited { limit, release } => {
            Ok(PermitOutcome::Limited(limited(release, limit, now)))
        }
        PermitDecision::Allowed => {
            let permit_id = random_hex_16();
            repository
                .insert_permit(
                    executor,
                    &NewAuthMailPermit {
                        permit_id: permit_id.clone(),
                        recipient_hash: hash,
                        purpose,
                        created_at: now,
                        consumed: false,
                    },
                )
                .await?;
            Ok(PermitOutcome::Allowed { permit_id })
        }
    }
}

/// 到着 1 通の処理 (C1-4 の b〜h)。呼び出し側が 5 秒の期限で包む。
async fn receive_in<T: AuthMailDeps>(
    deps: &T,
    executor: &mut Connection<T>,
    message: &CourierMessage,
    remaining: std::time::Duration,
) -> error_stack::Result<(), KernelError> {
    let repository = deps.auth_mail_repository();
    repository.set_local_timeouts(executor, remaining).await?;
    let hash = recipient_hash(&message.recipient);
    let suppress = |reason: SuppressReason| {
        tracing::warn!(reason = reason.as_str(), "auth mail suppressed");
    };

    // b: 知らない template
    let Some(purpose) =
        AuthMailPurpose::from_courier(&message.template_type, message.request_url.as_deref())
    else {
        let at = repository.clock_now(executor).await?;
        repository
            .insert_outbox(
                executor,
                &NewAuthMailOutbox::suppressed(
                    SuppressReason::UnknownTemplate,
                    None,
                    None,
                    hash,
                    at,
                ),
            )
            .await?;
        suppress(SuppressReason::UnknownTemplate);
        return Ok(());
    };

    // c: 予約アドレス (canary)。permit は使わない。
    if EnforcementProbeId::is_reserved_email(message.recipient.as_str()) {
        repository
            .insert_captured(executor, &hash, &message.code, AUTH_MAIL_CODE_TTL)
            .await?;
        return Ok(());
    }

    // d: permit_id がない
    let Some(raw_permit_id) = message.permit_id.as_deref() else {
        let at = repository.clock_now(executor).await?;
        repository
            .insert_outbox(
                executor,
                &NewAuthMailOutbox::suppressed(
                    SuppressReason::NoPermitMissing,
                    None,
                    Some(purpose),
                    hash,
                    at,
                ),
            )
            .await?;
        suppress(SuppressReason::NoPermitMissing);
        return Ok(());
    };
    let permit_id = PermitId::parse(raw_permit_id);

    // e: 同じ permit_id の行がすでにある
    if let Some(permit_id) = &permit_id {
        if repository
            .outbox_has_permit(executor, permit_id.as_str())
            .await?
        {
            tracing::debug!("auth mail duplicate arrival ignored");
            return Ok(());
        }
    }

    // f: permit を引く (形式の不正・ない permit は unknown)
    let permit = match &permit_id {
        Some(permit_id) => repository.lock_permit(executor, permit_id.as_str()).await?,
        None => None,
    };
    let (Some(permit_id), Some(permit)) = (permit_id, permit) else {
        let at = repository.clock_now(executor).await?;
        repository
            .insert_outbox(
                executor,
                &NewAuthMailOutbox::suppressed(
                    SuppressReason::NoPermitUnknown,
                    None,
                    Some(purpose),
                    hash,
                    at,
                ),
            )
            .await?;
        suppress(SuppressReason::NoPermitUnknown);
        return Ok(());
    };
    if permit.consumed_at.is_some() {
        // 消費済みは mismatch より先に重複として扱う (T8)。
        tracing::debug!("auth mail duplicate arrival ignored");
        return Ok(());
    }
    if permit.recipient_hash != hash || permit.purpose != purpose {
        let at = repository.clock_now(executor).await?;
        repository
            .insert_outbox(
                executor,
                &NewAuthMailOutbox::suppressed(
                    SuppressReason::NoPermitMismatch,
                    None,
                    Some(purpose),
                    hash,
                    at,
                ),
            )
            .await?;
        suppress(SuppressReason::NoPermitMismatch);
        return Ok(());
    }

    // g・h: 行 lock の後の時刻で期限を判定する。
    let now = repository.clock_now(executor).await?;
    let code_expires_at = permit.created_at + AUTH_MAIL_CODE_TTL;
    let row = if now >= code_expires_at {
        suppress(SuppressReason::Expired);
        NewAuthMailOutbox::suppressed(
            SuppressReason::Expired,
            Some(permit_id.as_str().to_string()),
            Some(purpose),
            hash,
            now,
        )
    } else {
        NewAuthMailOutbox {
            permit_id: Some(permit_id.as_str().to_string()),
            purpose: Some(purpose),
            status: OutboxStatus::Pending,
            reason: None,
            recipient: Some(message.recipient.as_str().to_string()),
            code: Some(message.code.clone()),
            recipient_hash: hash,
            code_expires_at: Some(code_expires_at),
            next_attempt_at: Some(now),
            received_at: now,
        }
    };
    if repository.insert_outbox(executor, &row).await? == OutboxInsert::Inserted {
        repository
            .consume_permit(executor, permit_id.as_str(), now)
            .await?;
    }
    Ok(())
}

async fn lease_in<T: AuthMailDeps>(
    deps: &T,
    executor: &mut Connection<T>,
) -> error_stack::Result<LeaseStep, KernelError> {
    let repository = deps.auth_mail_repository();
    let Some(candidate) = repository.lease_candidate(executor).await? else {
        return Ok(LeaseStep::Idle);
    };
    let now = repository.clock_now(executor).await?;
    match decide_lease(
        candidate.status,
        candidate.attempts,
        candidate.code_expires_at,
        now,
    ) {
        LeaseDecision::Abandon(reason) => {
            repository
                .abandon(executor, candidate.id, reason, now)
                .await?;
            Ok(LeaseStep::Settled)
        }
        LeaseDecision::Lease { attempt } => {
            let token = random_hex_16();
            let lease_until = now + AUTH_MAIL_LEASE;
            repository
                .start_lease(
                    executor,
                    candidate.id,
                    attempt,
                    &token,
                    lease_until,
                    lease_next_attempt_at(attempt, lease_until),
                )
                .await?;
            Ok(LeaseStep::Leased {
                id: candidate.id,
                purpose: candidate.purpose,
                attempts: attempt,
                lease_token: token,
                recipient: candidate.recipient,
                content: candidate.content,
                window: start_window(candidate.code_expires_at, now),
            })
        }
    }
}

enum LeaseStep {
    Idle,
    Settled,
    Leased {
        id: i64,
        purpose: AuthMailPurpose,
        attempts: i16,
        lease_token: String,
        recipient: String,
        content: AuthMailContent,
        window: time::Duration,
    },
}

/// lease を 1 件取る。SMTP の query の前に単調時計 `t0` を取り、`exp − m − T_s` を足して
/// `start_before` にする (`t0` は `T_s` より前なので、安全側に倒れる)。
pub async fn lease_next_auth_mail<T: AuthMailDeps>(
    deps: &T,
) -> error_stack::Result<LeaseOutcome, KernelError> {
    if !deps.auth_mail_transport().usable() {
        return Ok(LeaseOutcome::Idle);
    }
    let t0 = tokio::time::Instant::now();
    let tx_deps = deps.clone();
    let step = deps
        .transaction_manager()
        .transaction(move |executor| Box::pin(async move { lease_in(&tx_deps, executor).await }))
        .await?;
    Ok(match step {
        LeaseStep::Idle => LeaseOutcome::Idle,
        LeaseStep::Settled => LeaseOutcome::Settled,
        LeaseStep::Leased {
            id,
            purpose,
            attempts,
            lease_token,
            recipient,
            content,
            window,
        } => {
            let window = std::time::Duration::try_from(window).unwrap_or_default();
            LeaseOutcome::Leased(LeasedAuthMail {
                id,
                purpose,
                attempts,
                lease_token,
                recipient,
                content,
                start_before: (t0 + window).into_std(),
            })
        }
    })
}

/// lease を取った 1 件を送り、結果を fencing 付きで書く。
pub async fn deliver_leased_auth_mail<T: AuthMailDeps>(
    deps: &T,
    leased: LeasedAuthMail,
) -> error_stack::Result<(), KernelError> {
    let transport = deps.auth_mail_transport();
    let delivery = match transport.site_host() {
        Some(host) => {
            let mail = match &leased.content {
                AuthMailContent::Code(code) => template::render(leased.purpose, code, &host),
                AuthMailContent::RegistrationExists => template::render_registration_exists(&host),
            };
            transport
                .send_auth_mail(&leased.recipient, &mail, leased.start_before)
                .await
        }
        None => kernel::interfaces::repository::AuthMailDelivery::without_readiness(
            AuthMailClass::NotAttempted(NotAttempted::Unusable),
        ),
    };
    if let Some(diagnostic) = delivery.diagnostic {
        // E4-OBS: 行の id・分類・失敗した段だけ。宛先・コード・応答本文は出さない。
        tracing::warn!(
            outbox_id = leased.id,
            reason = ?diagnostic.reason,
            stage = ?diagnostic.stage,
            "auth mail delivery attempt failed"
        );
    }
    let attempts = leased.attempts;
    let id = leased.id;
    let token = leased.lease_token.clone();
    let tx_deps = deps.clone();
    let recorded = deps
        .transaction_manager()
        .transaction(move |executor| {
            Box::pin(
                async move { finish_in(&tx_deps, executor, id, &token, attempts, delivery).await },
            )
        })
        .await?;
    if recorded {
        deps.sync_registration_observation_at(OffsetDateTime::now_utc())
            .await?;
    }
    Ok(())
}

/// 結果を書く。fencing が成立し、SMTP の対話の後の障害だったときだけ readiness に記録する。
/// 記録したら `true` (呼び出し側が commit の後に同期する)。
async fn finish_in<T: AuthMailDeps>(
    deps: &T,
    executor: &mut Connection<T>,
    id: i64,
    lease_token: &str,
    attempts: i16,
    delivery: kernel::interfaces::repository::AuthMailDelivery,
) -> error_stack::Result<bool, KernelError> {
    let repository = deps.auth_mail_repository();
    let now = repository.clock_now(executor).await?;
    let outcome = match delivery.class {
        AuthMailClass::Accepted => Some(AuthMailFinish::Sent),
        AuthMailClass::Permanent => Some(AuthMailFinish::Abandoned(AbandonReason::Permanent)),
        AuthMailClass::Temporary | AuthMailClass::Unknown => {
            if attempts < AUTH_MAIL_MAX_ATTEMPTS {
                Some(AuthMailFinish::RetryWait {
                    next_attempt_at: now + auth_mail_backoff(attempts),
                })
            } else {
                Some(AuthMailFinish::Abandoned(AbandonReason::Attempts))
            }
        }
        AuthMailClass::NotAttempted(NotAttempted::Expired) => {
            Some(AuthMailFinish::Abandoned(AbandonReason::Expired))
        }
        // 送信の設定が使えない: lease の消失と同じに扱う (行は次の取り直しを待つ)。
        AuthMailClass::NotAttempted(NotAttempted::Unusable) => None,
    };
    let Some(outcome) = outcome else {
        return Ok(false);
    };
    if !repository
        .finish(executor, id, lease_token, outcome, now)
        .await?
    {
        return Ok(false);
    }
    let Some(result) = delivery.readiness else {
        return Ok(false);
    };
    if !matches!(
        result.outcome,
        ProviderOutcome::ConfigurationInvalid | ProviderOutcome::TemporarilyUnavailable
    ) {
        return Ok(false);
    }
    let snapshot = deps.protection_snapshot(Protection::Email);
    let policy = deps.readiness_policy();
    record_provider_result(
        deps.registration_protection_repository(),
        executor,
        &snapshot,
        &result,
        now,
        &policy,
    )
    .await?;
    Ok(true)
}

/// captured のコードを 1 回だけ返す (E3 の canary 用)。期限は行 lock の後の DB 時刻で判定する。
pub async fn take_captured_code<T: AuthMailDeps>(
    deps: &T,
    probe: &EnforcementProbeId,
) -> error_stack::Result<Option<String>, KernelError> {
    let email =
        NormalizedEmail::parse(&probe.email()).map_err(|_| Report::new(KernelError::Validation))?;
    let hash = recipient_hash(&email);
    let tx_deps = deps.clone();
    deps.transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                tx_deps
                    .auth_mail_repository()
                    .take_captured(executor, &hash)
                    .await
            })
        })
        .await
}

/// 掃除。5 つの処理は、それぞれ 1 transaction で最大 `AUTH_MAIL_CLEANUP_BATCH` 件を扱い、
/// その件数ちょうどなら続けて次を処理する (周期ごとの上限ではない)。`stop` が真なら中断する。
pub async fn run_auth_mail_cleanup<T: AuthMailDeps>(
    deps: &T,
    stop: impl Fn() -> bool,
) -> error_stack::Result<u64, KernelError> {
    let mut total = 0;
    for step in [
        CleanupStep::AbandonOverdue,
        CleanupStep::ExpireCaptured,
        CleanupStep::PurgePermits,
        CleanupStep::PurgeOutbox,
        CleanupStep::PurgeSources,
    ] {
        loop {
            let tx_deps = deps.clone();
            let processed = deps
                .transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        let repository = tx_deps.auth_mail_repository();
                        match step {
                            CleanupStep::AbandonOverdue => {
                                repository
                                    .abandon_overdue(executor, AUTH_MAIL_CLEANUP_BATCH)
                                    .await
                            }
                            CleanupStep::ExpireCaptured => {
                                repository
                                    .expire_captured_codes(executor, AUTH_MAIL_CLEANUP_BATCH)
                                    .await
                            }
                            CleanupStep::PurgePermits => {
                                repository
                                    .purge_permits(executor, AUTH_MAIL_CLEANUP_BATCH)
                                    .await
                            }
                            CleanupStep::PurgeOutbox => {
                                repository
                                    .purge_outbox(executor, AUTH_MAIL_CLEANUP_BATCH)
                                    .await
                            }
                            CleanupStep::PurgeSources => {
                                tx_deps
                                    .registration_source_repository()
                                    .purge_passes(executor, AUTH_MAIL_CLEANUP_BATCH)
                                    .await
                            }
                        }
                    })
                })
                .await?;
            total += processed;
            if processed < AUTH_MAIL_CLEANUP_BATCH as u64 || stop() {
                break;
            }
        }
    }
    Ok(total)
}

#[derive(Clone, Copy)]
enum CleanupStep {
    AbandonOverdue,
    ExpireCaptured,
    PurgePermits,
    PurgeOutbox,
    PurgeSources,
}

pub trait AuthMailUseCase: AuthMailDeps {
    /// BFF が送信前に取る許可。`remaining` は要求を受けてから 5 秒までの残り時間 (`SET LOCAL` の補助)。
    fn issue_auth_mail_permit(
        &self,
        purpose: AuthMailPurpose,
        recipient: &NormalizedEmail,
        remaining: std::time::Duration,
    ) -> impl Future<Output = error_stack::Result<PermitOutcome, KernelError>> + Send {
        async move {
            if EnforcementProbeId::is_reserved_email(recipient.as_str()) {
                return Ok(PermitOutcome::Denied);
            }
            let deps = self.clone();
            let recipient = recipient.clone();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        issue_permit_in(&deps, executor, purpose, &recipient, remaining).await
                    })
                })
                .await
        }
    }

    /// courier の 1 通を受ける。`Ok` は 204 (保存済み・重複・抑止・captured のどれか。区別しない)。
    fn receive_auth_mail_courier_message(
        &self,
        message: CourierMessage,
        remaining: std::time::Duration,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send {
        async move {
            let deps = self.clone();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move { receive_in(&deps, executor, &message, remaining).await })
                })
                .await
        }
    }

    fn take_auth_mail_captured_code(
        &self,
        probe: &EnforcementProbeId,
    ) -> impl Future<Output = error_stack::Result<Option<String>, KernelError>> + Send {
        async move { take_captured_code(self, probe).await }
    }

    /// E6b が自分の transaction の中で呼ぶ (呼び出し側が begin・commit する)。
    fn enqueue_auth_code(
        &self,
        executor: &mut Connection<Self>,
        recipient: &NormalizedEmail,
        code: &str,
        ttl: time::Duration,
    ) -> impl Future<Output = error_stack::Result<EnqueueOutcome, KernelError>> + Send {
        async move {
            enqueue_auth_code(self.auth_mail_repository(), executor, recipient, code, ttl).await
        }
    }
}

impl<T> AuthMailUseCase for T where T: AuthMailDeps {}
