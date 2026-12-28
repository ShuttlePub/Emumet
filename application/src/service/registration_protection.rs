//! 登録保護の readiness 観測の use case (D15)。
//!
//! - 実 verification の business 結果を generation に束縛して記録し、鮮度期限付きで評価して
//!   E15a の観測入力 (`RecordRegistrationObservationUseCase`) へ反映する
//! - 管理者の readiness 取得と実検証の即時実行
//!
//! 継続 probe の周期実行と hook 時評価は E15d の所有。ここは「1 回の probe を実行して記録する」
//! use case と、時刻を引数に取る評価 (`*_at`) を提供する。

use crate::permission::{check_permission, instance_administrate};
use crate::service::registration_gate::{
    RecordRegistrationObservationUseCase, RegistrationGateView,
};
use error_stack::Report;
use kernel::interfaces::database::{
    DatabaseConnection, DependOnDatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::permission::DependOnPermissionChecker;
use kernel::interfaces::repository::{
    record_provider_result, BotTokenCheck, DependOnEmailTransport,
    DependOnRegistrationGateRepository, DependOnRegistrationProtectionPolicy,
    DependOnRegistrationProtectionRepository, DependOnTurnstileVerifier, EmailTransport,
    RegistrationProtectionRepository, SendPurpose, TurnstileVerifier,
};
use kernel::prelude::entity::{
    evaluate_readiness, observation_from_readiness, AuthAccountId, ConfigGeneration,
    EffectiveReadiness, NormalizedEmail, Protection, ProtectionConfigSnapshot, ProtectionProvider,
    ProviderOutcome, ProviderResult, ReadinessRecord, ReasonCode, RegistrationObservation,
    TransportClass,
};
use kernel::KernelError;
use rand::RngCore;
use std::future::Future;
use time::OffsetDateTime;

/// PostgreSQL の timestamptz に合わせてマイクロ秒へ丸める (保存前後で値が一致する)。
fn now() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(now.nanosecond() / 1000 * 1000)
        .unwrap_or(now)
}

const CODE_DIGITS: usize = 8;

/// 8 桁の数字 code。剰余バイアスを避けるため u64 の rejection sampling で一様にする。
fn random_code() -> String {
    let limit = 10u64.pow(CODE_DIGITS as u32);
    let zone = u64::MAX - (u64::MAX % limit);
    let mut rng = rand::rngs::OsRng;
    loop {
        let value = rng.next_u64();
        if value < zone {
            return format!("{:0width$}", value % limit, width = CODE_DIGITS);
        }
    }
}

/// 管理者に見せる保護ごとの readiness (secret・token・proof・メールアドレスを含まない)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionReadinessView {
    pub protection: Protection,
    pub provider: ProtectionProvider,
    pub enabled: bool,
    pub generation: ConfigGeneration,
    pub fingerprint: String,
    /// 現在時刻・現在設定での評価 (これが E15a の観測入力の根拠)。
    pub effective: EffectiveReadiness,
    pub last_check: Option<LastCheckView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastCheckView {
    pub checked_at: OffsetDateTime,
    pub outcome: ProviderOutcome,
    pub reason: ReasonCode,
    pub transport: TransportClass,
    pub last_success_at: Option<OffsetDateTime>,
    pub success_valid_until: Option<OffsetDateTime>,
    /// 記録された検証が現在の設定世代のものか (false なら旧設定の記録)。
    pub generation_matches: bool,
}

fn build_view(
    snapshot: &ProtectionConfigSnapshot,
    record: Option<&ReadinessRecord>,
    effective: EffectiveReadiness,
) -> ProtectionReadinessView {
    ProtectionReadinessView {
        protection: snapshot.protection,
        provider: snapshot.provider,
        enabled: snapshot.enabled,
        generation: snapshot.generation.clone(),
        fingerprint: snapshot.fingerprint.clone(),
        effective,
        last_check: record.map(|record| LastCheckView {
            checked_at: record.checked_at,
            outcome: record.check_outcome,
            reason: record.check_reason,
            transport: record.check_transport,
            last_success_at: record.last_success_at,
            success_valid_until: record.success_valid_until,
            generation_matches: record.generation == snapshot.generation,
        }),
    }
}

/// この unit が使う依存の束 (blanket impl)。
pub trait RegistrationProtectionDeps:
    'static
    + Sync
    + Send
    + Clone
    + DependOnDatabaseConnection
    + DependOnTransactionManager
    + DependOnRegistrationProtectionRepository
    + DependOnRegistrationGateRepository
    + DependOnTurnstileVerifier
    + DependOnEmailTransport
    + DependOnRegistrationProtectionPolicy
{
    fn protection_snapshot(&self, protection: Protection) -> ProtectionConfigSnapshot {
        match protection {
            Protection::Email => self.email_transport().snapshot(),
            Protection::Bot => self.turnstile_verifier().snapshot(),
        }
    }
}

impl<T> RegistrationProtectionDeps for T where
    T: 'static
        + Sync
        + Send
        + Clone
        + DependOnDatabaseConnection
        + DependOnTransactionManager
        + DependOnRegistrationProtectionRepository
        + DependOnRegistrationGateRepository
        + DependOnTurnstileVerifier
        + DependOnEmailTransport
        + DependOnRegistrationProtectionPolicy
{
}

async fn load_views<T: RegistrationProtectionDeps>(
    deps: &T,
    at: OffsetDateTime,
) -> error_stack::Result<[ProtectionReadinessView; 2], KernelError> {
    let policy = deps.readiness_policy();
    let mut connection = deps.database_connection().connection().await?;
    let repository = deps.registration_protection_repository();
    let mut views = Vec::with_capacity(2);
    for protection in Protection::ALL {
        let snapshot = deps.protection_snapshot(protection);
        let record = repository.find(&mut connection, protection).await?;
        let effective = evaluate_readiness(&snapshot, record.as_ref(), at, &policy);
        views.push(build_view(&snapshot, record.as_ref(), effective));
    }
    let bot = views
        .pop()
        .ok_or_else(|| Report::new(KernelError::Internal))?;
    let email = views
        .pop()
        .ok_or_else(|| Report::new(KernelError::Internal))?;
    Ok([email, bot])
}

async fn record_result<T: RegistrationProtectionDeps>(
    deps: &T,
    protection: Protection,
    result: ProviderResult,
    at: OffsetDateTime,
) -> error_stack::Result<bool, KernelError> {
    let snapshot = deps.protection_snapshot(protection);
    let policy = deps.readiness_policy();
    let transaction_deps = deps.clone();
    let recorded = deps
        .transaction_manager()
        .transaction(move |executor| {
            Box::pin(async move {
                record_provider_result(
                    transaction_deps.registration_protection_repository(),
                    executor,
                    &snapshot,
                    &result,
                    at,
                    &policy,
                )
                .await
            })
        })
        .await?;
    Ok(recorded.is_some())
}

/// 両保護を現在の readiness から評価し、E15a の観測入力へ反映する。
/// 一方の `configuration_invalid` で他方の観測を巻き込まない (保護ごとに独立に導く)。
async fn sync_observation<T>(
    deps: &T,
    at: OffsetDateTime,
) -> error_stack::Result<RegistrationGateView, KernelError>
where
    T: RegistrationProtectionDeps,
{
    let [email, bot] = load_views(deps, at).await?;
    let observation = observation_from_readiness(&email.effective, &bot.effective);
    deps.record_registration_observation(observation).await
}

/// Periodic successful API evidence renews a generation that has completed initial bootstrap.
/// SMTP requires DATA (MAIL FROM is insufficient); Turnstile requires an interpreted business
/// response. This never converts a failure or a public recipient attempt into provider health.
async fn renew_bootstrapped_readiness<T: RegistrationProtectionDeps>(
    deps: &T,
    protection: Protection,
    mut result: ProviderResult,
) -> error_stack::Result<ProviderResult, KernelError> {
    if result.outcome != ProviderOutcome::Accepted
        || result.stage != Some(kernel::prelude::entity::CheckStage::Data)
    {
        return Ok(result);
    }
    let snapshot = deps.protection_snapshot(protection);
    let mut connection = deps.database_connection().connection().await?;
    if deps
        .registration_protection_repository()
        .find(&mut connection, protection)
        .await?
        .is_some_and(|record| {
            record.generation == snapshot.generation && record.last_success_at.is_some()
        })
    {
        result.outcome = ProviderOutcome::BusinessSuccess;
        result.reason = ReasonCode::BusinessSuccess;
    }
    Ok(result)
}

/// 検証 API が実際に応答したこと (`Accepted`: BOT は secret が有効という業務応答、メールは DATA 受理) を
/// 当該 generation の business success へ昇格する。証拠 (段階・開始時刻) はそのまま残す。
/// 障害・拒否・接続だけの受理 (`MAIL FROM` まで) は変えない。管理者の検証だけが使う。
fn promote_to_business_success(mut result: ProviderResult) -> ProviderResult {
    if result.outcome == ProviderOutcome::Accepted
        && result.stage == Some(kernel::prelude::entity::CheckStage::Data)
    {
        result.outcome = ProviderOutcome::BusinessSuccess;
        result.reason = ReasonCode::BusinessSuccess;
    }
    result
}

pub trait RegistrationProtectionReadinessUseCase: RegistrationProtectionDeps {
    /// 現在の readiness (評価のみ。何も書き込まない)。
    fn registration_protection_readiness_at(
        &self,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<[ProtectionReadinessView; 2], KernelError>> + Send
    {
        async move { load_views(self, at).await }
    }

    /// 時刻・generation を引数に readiness から導いた観測入力 (副作用なし)。
    fn registration_observation_at(
        &self,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<RegistrationObservation, KernelError>> + Send
    {
        async move {
            let [email, bot] = load_views(self, at).await?;
            Ok(observation_from_readiness(&email.effective, &bot.effective))
        }
    }

    /// 観測入力を E15a へ反映する (`RecordRegistrationObservationUseCase` 経由のみ)。
    fn sync_registration_observation_at(
        &self,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<RegistrationGateView, KernelError>> + Send {
        async move { sync_observation(self, at).await }
    }

    fn sync_registration_observation(
        &self,
    ) -> impl Future<Output = error_stack::Result<RegistrationGateView, KernelError>> + Send {
        async move { sync_observation(self, now()).await }
    }

    /// 1 回の probe を実行して結果を記録し、観測入力を反映する。
    /// BOT: secret の負の probe (business success にはならない)。
    /// メール: 接続・認証 probe (メールは送らない。SMTP 受理は business success にならない)。
    fn run_registration_protection_probe_at(
        &self,
        protection: Protection,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<ProviderResult, KernelError>> + Send {
        async move {
            let result = match protection {
                Protection::Bot => self.turnstile_verifier().probe_secret().await,
                Protection::Email => self.email_transport().probe_connection().await,
            };
            if record_result(self, protection, result, at).await? {
                sync_observation(self, at).await?;
            }
            Ok(result)
        }
    }

    fn run_registration_protection_probe(
        &self,
        protection: Protection,
    ) -> impl Future<Output = error_stack::Result<ProviderResult, KernelError>> + Send {
        async move {
            self.run_registration_protection_probe_at(protection, now())
                .await
        }
    }

    /// Fixed approved mailbox only. DATA acceptance clears covered delivery faults and renews
    /// business freshness after initial generation bootstrap; it cannot bootstrap a new generation.
    fn revalidate_registration_email_delivery(
        &self,
    ) -> impl Future<Output = error_stack::Result<ProviderResult, KernelError>> + Send {
        async move {
            let transport = self.email_transport();
            let result = match transport.canary_address() {
                Some(address) if NormalizedEmail::parse(&address).is_ok() => {
                    transport
                        .send_code(&address, &random_code(), SendPurpose::Canary)
                        .await
                }
                _ => return Ok(ProviderResult::accepted(TransportClass::None).without_evidence()),
            };
            let result = renew_bootstrapped_readiness(self, Protection::Email, result).await?;
            let at = now();
            if record_result(self, Protection::Email, result, at).await? {
                sync_observation(self, at).await?;
            }
            Ok(result)
        }
    }

    /// Global persistent due time plus transaction-scoped exclusion. The outer transaction owns
    /// only the schedule lock; short readiness/gate transactions are separate. Cancellation or
    /// process death releases the lock and rolls back the reservation. No provider verdict is cached.
    fn run_registration_protection_maintenance(
        &self,
        interval: time::Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send {
        async move {
            if interval <= time::Duration::ZERO
                || interval >= self.readiness_policy().probe_max_age / 2
            {
                return Err(Report::new(KernelError::Validation).attach_printable(
                    "Maintenance interval must be positive and less than half probe_max_age",
                ));
            }
            let deps = self.clone();
            self.transaction_manager()
                .transaction(move |executor| {
                    Box::pin(async move {
                        if !deps
                            .registration_protection_repository()
                            .begin_maintenance_cycle(executor, now(), interval)
                            .await?
                        {
                            return Ok(false);
                        }
                        deps.run_registration_protection_probe(Protection::Email)
                            .await?;
                        let bot_result = deps.turnstile_verifier().probe_secret().await;
                        let bot_result =
                            renew_bootstrapped_readiness(&deps, Protection::Bot, bot_result)
                                .await?;
                        record_result(&deps, Protection::Bot, bot_result, now()).await?;
                        deps.revalidate_registration_email_delivery().await?;
                        // Always sync, even when no provider result was recorded: expired business
                        // evidence and generation changes must be visible without an incoming request.
                        deps.sync_registration_observation().await?;
                        Ok(true)
                    })
                })
                .await
        }
    }

    /// 登録者の BOT token を検証する (hook から呼ぶ内部 use case)。business success は当該 generation
    /// の readiness に記録され、provider 起因の失敗 (設定不正・一時障害) も記録される。
    /// 利用者の不正 token (`attempt_rejected`) は readiness を変えない。
    fn verify_registration_bot_token(
        &self,
        token: &str,
        remote_ip: Option<&str>,
    ) -> impl Future<Output = error_stack::Result<BotTokenVerdict, KernelError>> + Send {
        let token = token.to_string();
        let remote_ip = remote_ip.map(str::to_string);
        async move {
            let result = self
                .turnstile_verifier()
                .verify(&BotTokenCheck {
                    token: &token,
                    remote_ip: remote_ip.as_deref(),
                })
                .await;
            let at = now();
            if record_result(self, Protection::Bot, result, at).await? {
                sync_observation(self, at).await?;
            }
            Ok(BotTokenVerdict::from_result(&result))
        }
    }
}

impl<T> RegistrationProtectionReadinessUseCase for T where T: RegistrationProtectionDeps {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BotTokenVerdict {
    Verified,
    /// 当該 token だけの拒否 (provider 全体の障害ではない)。
    Rejected(ReasonCode),
    /// provider 側の問題 (設定不正・一時障害)。登録を許可する根拠にならない。
    ProviderFailure(ProviderOutcome, ReasonCode),
}

impl BotTokenVerdict {
    fn from_result(result: &ProviderResult) -> Self {
        match result.outcome {
            ProviderOutcome::BusinessSuccess => Self::Verified,
            ProviderOutcome::AttemptRejected => Self::Rejected(result.reason),
            // 負の probe の `Accepted` は token の検証成功ではない。
            outcome => Self::ProviderFailure(outcome, result.reason),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyDisposition {
    /// 結果を記録した (記録しない `attempt_rejected` を含む)。
    Completed,
    /// 承認済み canary mailbox が未設定。メールは unverified のまま。
    CanaryNotConfigured,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminVerifyReport {
    /// business 結果と transport 分類。
    pub result: ProviderResult,
    /// readiness へ記録したか (`attempt_rejected` は記録しない)。
    pub recorded: bool,
    pub disposition: VerifyDisposition,
    pub readiness: ProtectionReadinessView,
}

pub trait AdminRegistrationProtectionUseCase:
    RegistrationProtectionDeps + DependOnPermissionChecker
{
    fn list_registration_protections<'a>(
        &'a self,
        admin: &'a AuthAccountId,
    ) -> impl Future<Output = error_stack::Result<[ProtectionReadinessView; 2], KernelError>> + Send + 'a
    {
        async move {
            check_permission(self, admin, &instance_administrate()).await?;
            load_views(self, now()).await
        }
    }

    /// 実検証の即時実行 (初回 bootstrap・再検証)。入力は取らない (d15-q05: 設定が有効なだけでは
    /// 足りず、有効な保護について実際に検証 API が応答することを確認して初めて準備済み)。
    ///
    /// - BOT: 有効でないダミー token で Siteverify を呼び、**secret が有効** (`invalid-input-response`
    ///   など token 起因の拒否) と応答したときだけ business success。`invalid-input-secret` /
    ///   `missing-input-secret` は設定不正、429/5xx/timeout/不正応答は一時障害で、HTTP 200 だけでは成功にしない。
    /// - メール: 固定の canary 宛へ実送信し、SMTP の **DATA 受理** を business success とする。
    ///   RCPT/DATA を含む各段階の失敗は障害として分類・記録する。
    ///
    /// 成功は generation に束縛され、SMTP の対話の段階・開始時刻を証拠として持つ
    /// (既知の障害を解除できるのは、それを覆う段階の、障害より後の証拠だけ)。
    /// 周期実行 (`renew_bootstrapped_readiness`) は新しい generation を bootstrap できない。
    fn verify_registration_protection<'a>(
        &'a self,
        admin: &'a AuthAccountId,
        protection: Protection,
    ) -> impl Future<Output = error_stack::Result<AdminVerifyReport, KernelError>> + Send + 'a {
        async move {
            check_permission(self, admin, &instance_administrate()).await?;
            let at = now();
            let (result, disposition) = match protection {
                Protection::Bot => (
                    promote_to_business_success(self.turnstile_verifier().probe_secret().await),
                    VerifyDisposition::Completed,
                ),
                Protection::Email => self.verify_canary_delivery().await?,
            };
            let recorded = record_result(self, protection, result, at).await?;
            if recorded {
                sync_observation(self, at).await?;
            }
            let views = load_views(self, at).await?;
            let readiness = match protection {
                Protection::Email => views[0].clone(),
                Protection::Bot => views[1].clone(),
            };
            Ok(AdminVerifyReport {
                result,
                recorded,
                disposition,
                readiness,
            })
        }
    }

    /// メール: 承認済み canary mailbox への実送信。DATA 受理が business success になる。
    /// canary が未設定なら接続 probe の結果だけを記録し、メールは unverified のまま。
    /// 宛先は固定で、登録者の入力を宛先にしない。
    fn verify_canary_delivery<'a>(
        &'a self,
    ) -> impl Future<Output = error_stack::Result<(ProviderResult, VerifyDisposition), KernelError>>
           + Send
           + 'a {
        async move {
            let transport = self.email_transport();
            let Some(canary) = transport.canary_address() else {
                let probe = transport.probe_connection().await;
                // 接続・認証の失敗はその分類で報告する。canary 未設定は接続が受理されたときだけ。
                let disposition = if probe.outcome == ProviderOutcome::Accepted {
                    VerifyDisposition::CanaryNotConfigured
                } else {
                    VerifyDisposition::Completed
                };
                return Ok((probe, disposition));
            };
            let Ok(email) = NormalizedEmail::parse(&canary) else {
                return Ok((
                    ProviderResult::configuration_invalid(
                        ReasonCode::InvalidConfiguration,
                        TransportClass::None,
                    ),
                    VerifyDisposition::Completed,
                ));
            };
            let sent = transport
                .send_code(email.as_str(), &random_code(), SendPurpose::Canary)
                .await;
            Ok((
                promote_to_business_success(sent),
                VerifyDisposition::Completed,
            ))
        }
    }
}

impl<T> AdminRegistrationProtectionUseCase for T where
    T: RegistrationProtectionDeps + DependOnPermissionChecker
{
}

#[cfg(test)]
mod tests;
