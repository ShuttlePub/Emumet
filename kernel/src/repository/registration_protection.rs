use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::entity::{
    apply_provider_result, Protection, ProtectionConfigSnapshot, ProviderResult, ReadinessPolicy,
    ReadinessRecord,
};
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

/// readiness 記録の永続化ポート (保護ごとに 1 行)。
pub trait RegistrationProtectionRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// Reserve a due maintenance cycle and hold its exclusive lock until this transaction ends.
    /// A false result must not perform any provider calls.
    fn begin_maintenance_cycle(
        &self,
        executor: &mut Self::Connection,
        at: OffsetDateTime,
        interval: time::Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    fn find(
        &self,
        executor: &mut Self::Connection,
        protection: Protection,
    ) -> impl Future<Output = error_stack::Result<Option<ReadinessRecord>, KernelError>> + Send;

    /// 行ロック付きで読む (read-modify-write は transaction 内でこちらを使う)。
    fn find_for_update(
        &self,
        executor: &mut Self::Connection,
        protection: Protection,
    ) -> impl Future<Output = error_stack::Result<Option<ReadinessRecord>, KernelError>> + Send;

    fn upsert(
        &self,
        executor: &mut Self::Connection,
        record: &ReadinessRecord,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;
}

pub trait DependOnRegistrationProtectionRepository:
    Sync + Send + DependOnDatabaseConnection
{
    type RegistrationProtectionRepository: RegistrationProtectionRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn registration_protection_repository(&self) -> &Self::RegistrationProtectionRepository;
}

/// BOT token の検証要求。token は検証 provider へ送るだけで保存・ログ出力しない。
pub struct BotTokenCheck<'a> {
    pub token: &'a str,
    pub remote_ip: Option<&'a str>,
}

/// Turnstile Siteverify adapter のポート。
pub trait TurnstileVerifier: Sync + Send + 'static {
    /// 現在の設定のスナップショット (generation・fingerprint は secret を含まない)。
    fn snapshot(&self) -> ProtectionConfigSnapshot;

    /// 登録者の token を検証する。`success:true` + hostname/action/期限/一回性 の照合まで行い、
    /// business success のときだけ `BusinessSuccess` を返す。HTTP 200 の `success:false` は失敗。
    fn verify(&self, check: &BotTokenCheck<'_>) -> impl Future<Output = ProviderResult> + Send;

    /// 負の probe: 有効な token を持たずに secret が受理されていることだけを確認する
    /// (`invalid-input-response` 等 → `Accepted`)。business success ではないので operational の
    /// 根拠にはならない。
    fn probe_secret(&self) -> impl Future<Output = ProviderResult> + Send;
}

pub trait DependOnTurnstileVerifier: Sync + Send {
    type TurnstileVerifier: TurnstileVerifier;

    fn turnstile_verifier(&self) -> &Self::TurnstileVerifier;
}

/// メール送信の目的。送信失敗を readiness の根拠にしてよいかが目的で変わる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendPurpose {
    /// 公開要求の登録者宛て。宛先を提示した後 (RCPT 以降) の失敗は宛先に依存し得るので、観測の根拠にしない
    /// (`attempt_rejected`)。公開応答から先行宛先の状態を判別させないため。
    Registration,
    /// 管理者の canary (固定の承認済み宛先)。宛先は固定で攻撃者が選べないので、RCPT/DATA/timeout を含む
    /// 配送失敗を provider の障害 (一時障害/設定不正) として扱う。
    Canary,
}

/// メール送信 (SMTP) adapter のポート。
pub trait EmailTransport: Sync + Send + 'static {
    fn snapshot(&self) -> ProtectionConfigSnapshot;

    /// 承認済み canary mailbox (設定されていれば)。
    fn canary_address(&self) -> Option<String>;

    /// code を含むメールを送る。成功は `Accepted` (SMTP 受理) までで所有確認ではない。
    /// 失敗の分類は送信の目的 (`SendPurpose`) で分かれる:
    /// - `Registration` (公開要求): 宛先提示前 (接続・STARTTLS・認証・MAIL FROM) の失敗は provider の障害
    ///   (`TemporarilyUnavailable` / `ConfigurationInvalid`)、**宛先提示後 (RCPT 以降) の失敗はコードや timeout を
    ///   問わずすべて `AttemptRejected`** (観測から除外し、公開応答から宛先の状態を判別させない)
    /// - `Canary` (管理者・固定宛先): RCPT/DATA/timeout/切断を含む全段階の失敗を provider の障害として分類する
    ///   (4xx・timeout・切断は `TemporarilyUnavailable`、認証失敗・5xx は `ConfigurationInvalid`)
    ///
    /// code・本文・secret はログに出さない。
    fn send_code(
        &self,
        to: &str,
        code: &str,
        purpose: SendPurpose,
    ) -> impl Future<Output = ProviderResult> + Send;

    /// メールを送らずに接続・認証だけ確認する probe (成功は `Accepted`)。
    fn probe_connection(&self) -> impl Future<Output = ProviderResult> + Send;
}

pub trait DependOnEmailTransport: Sync + Send {
    type EmailTransport: EmailTransport;

    fn email_transport(&self) -> &Self::EmailTransport;
}

/// 現在の readiness 評価ポリシー (サーバー設定から構築)。
pub trait DependOnRegistrationProtectionPolicy: Sync + Send {
    fn readiness_policy(&self) -> crate::entity::ReadinessPolicy;
}

/// 検証結果を readiness 記録へ畳み込んで保存する。transaction 内で呼ぶこと。
/// `attempt_rejected` は何も保存しない (`None`)。保存したときは新しい記録を返す。
pub async fn record_provider_result<R: RegistrationProtectionRepository>(
    repository: &R,
    executor: &mut R::Connection,
    config: &ProtectionConfigSnapshot,
    result: &ProviderResult,
    at: OffsetDateTime,
    policy: &ReadinessPolicy,
) -> error_stack::Result<Option<ReadinessRecord>, KernelError> {
    let existing = repository
        .find_for_update(executor, config.protection)
        .await?;
    let record = apply_provider_result(existing.as_ref(), config, result, at, policy);
    if let Some(record) = &record {
        repository.upsert(executor, record).await?;
    }
    Ok(record)
}

/// 定数時間の文字列比較 (hash の hex 同士を比べる)。長さが違えば false。
pub fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (l, r)| acc | (l ^ r))
        == 0
}
