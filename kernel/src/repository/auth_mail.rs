//! 認証メール (E4) の repository と送信の port。transaction の所有者は呼び出し側で、
//! repository は begin・commit をしない。時刻はすべて DB の `clock_timestamp()` を使う。

use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::entity::{
    AbandonReason, AuthMailPurpose, CheckStage, OutboxStatus, ProviderResult, ReasonCode,
    SuppressReason,
};
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

/// permit の保存。`consumed` なら `consumed_at = created_at` で作る (`enqueue_auth_code`)。
#[derive(Debug, Clone)]
pub struct NewAuthMailPermit {
    pub permit_id: String,
    pub recipient_hash: String,
    pub purpose: AuthMailPurpose,
    pub created_at: OffsetDateTime,
    pub consumed: bool,
}

#[derive(Debug, Clone)]
pub struct AuthMailPermitRecord {
    pub recipient_hash: String,
    pub purpose: AuthMailPurpose,
    pub created_at: OffsetDateTime,
    pub consumed_at: Option<OffsetDateTime>,
}

/// outbox への新しい行 (コードを持つので Debug を実装しない)。
pub struct NewAuthMailOutbox {
    pub permit_id: Option<String>,
    pub purpose: Option<AuthMailPurpose>,
    pub status: OutboxStatus,
    pub reason: Option<&'static str>,
    pub recipient: Option<String>,
    pub code: Option<String>,
    pub recipient_hash: String,
    pub code_expires_at: Option<OffsetDateTime>,
    pub next_attempt_at: Option<OffsetDateTime>,
    pub received_at: OffsetDateTime,
}

impl NewAuthMailOutbox {
    pub fn suppressed(
        reason: SuppressReason,
        permit_id: Option<String>,
        purpose: Option<AuthMailPurpose>,
        recipient_hash: String,
        received_at: OffsetDateTime,
    ) -> Self {
        Self {
            permit_id,
            purpose,
            status: OutboxStatus::Suppressed,
            reason: Some(reason.as_str()),
            recipient: None,
            code: None,
            recipient_hash,
            code_expires_at: None,
            next_attempt_at: None,
            received_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxInsert {
    Inserted,
    /// `permit_id` の一意制約にぶつかった (同じ permit の並行する到着)。
    Conflict,
}

/// 送るメールの中身。コードを持つので Debug を実装しない。
pub enum AuthMailContent {
    Code(String),
    /// 登録済みのアドレスでの新規登録への案内。コードを持たない。
    RegistrationExists,
}

/// `insert_registration_notice` が積む行。
pub struct NewRegistrationNotice<'a> {
    pub permit_id: &'a str,
    pub recipient: &'a str,
    pub recipient_hash: &'a str,
    pub expires_at: OffsetDateTime,
    pub received_at: OffsetDateTime,
}

/// lease を取る対象 (行 lock 済み)。コードを持つので Debug を実装しない。
pub struct AuthMailLeaseCandidate {
    pub id: i64,
    pub status: OutboxStatus,
    pub purpose: AuthMailPurpose,
    pub recipient: String,
    pub content: AuthMailContent,
    pub attempts: i16,
    pub code_expires_at: OffsetDateTime,
}

/// 結果の書込み (fencing 付き)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMailFinish {
    Sent,
    Abandoned(AbandonReason),
    RetryWait { next_attempt_at: OffsetDateTime },
}

pub trait AuthMailRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// transaction でない executor には `Err`。
    fn require_transaction(
        &self,
        executor: &Self::Connection,
    ) -> error_stack::Result<(), KernelError>;

    /// 残り時間で `lock_timeout` と `statement_timeout` を設定する (`SET LOCAL`)。
    fn set_local_timeouts(
        &self,
        executor: &mut Self::Connection,
        remaining: std::time::Duration,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// 宛先ごとの advisory lock (transaction の終わりまで) を取る。取った後の時刻を返す (`T_p`)。
    fn lock_recipient(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
    ) -> impl Future<Output = error_stack::Result<OffsetDateTime, KernelError>> + Send;

    /// 行 lock・advisory lock の後の DB 時刻。
    fn clock_now(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<OffsetDateTime, KernelError>> + Send;

    /// `created_at > now − 1h` の許可を新しい順に最大 15 件 (4 用途をまたぐ)。
    fn recent_permit_times(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<Vec<OffsetDateTime>, KernelError>> + Send;

    fn insert_permit(
        &self,
        executor: &mut Self::Connection,
        permit: &NewAuthMailPermit,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn outbox_has_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// `FOR UPDATE` で permit を引く。
    fn lock_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
    ) -> impl Future<Output = error_stack::Result<Option<AuthMailPermitRecord>, KernelError>> + Send;

    fn consume_permit(
        &self,
        executor: &mut Self::Connection,
        permit_id: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn insert_outbox(
        &self,
        executor: &mut Self::Connection,
        row: &NewAuthMailOutbox,
    ) -> impl Future<Output = error_stack::Result<OutboxInsert, KernelError>> + Send;

    /// 登録済みの案内をすぐ送れる状態で積む。`permit_id` の一意制約にぶつかれば何も書かない。
    fn insert_registration_notice(
        &self,
        executor: &mut Self::Connection,
        notice: NewRegistrationNotice<'_>,
    ) -> impl Future<Output = error_stack::Result<OutboxInsert, KernelError>> + Send;

    /// 予約アドレスの captured。`code_expires_at` は INSERT の文の中の `clock_timestamp() + ttl`。
    /// 一意 (L-1) の競合なら何も書かず `false`。
    fn insert_captured(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
        code: &str,
        ttl: time::Duration,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// captured のコードを 1 回だけ取り出す。行 lock を取った後の DB 時刻で期限を判定する。
    fn take_captured(
        &self,
        executor: &mut Self::Connection,
        recipient_hash: &str,
    ) -> impl Future<Output = error_stack::Result<Option<String>, KernelError>> + Send;

    /// `FOR UPDATE SKIP LOCKED` で期限の来た行を 1 件 lock する。
    fn lease_candidate(
        &self,
        executor: &mut Self::Connection,
    ) -> impl Future<Output = error_stack::Result<Option<AuthMailLeaseCandidate>, KernelError>> + Send;

    fn abandon(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        reason: AbandonReason,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    fn start_lease(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        attempt: i16,
        lease_token: &str,
        lease_until: OffsetDateTime,
        next_attempt_at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// `id`・`lease_token`・`status='sending'` で書く。書けたら `true` (fencing)。
    fn finish(
        &self,
        executor: &mut Self::Connection,
        id: i64,
        lease_token: &str,
        outcome: AuthMailFinish,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// 掃除。いずれも 1 transaction で最大 `limit` 件を処理し、処理した件数を返す。
    fn purge_permits(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    fn purge_outbox(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    fn expire_captured_codes(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;

    /// lease を取っていない期限切れ (`exp − m ≤ now`) と、回数を使い切った `sending` を終わらせる。
    fn abandon_overdue(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;
}

pub trait DependOnAuthMailRepository: Sync + Send + DependOnDatabaseConnection {
    type AuthMailRepository: AuthMailRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn auth_mail_repository(&self) -> &Self::AuthMailRepository;
}

/// 送信するメール (件名・text・html)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMail {
    pub subject: String,
    pub text: String,
    pub html: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAttempted {
    /// 接続の直前に開始期限を過ぎていた。
    Expired,
    /// 送信の設定が使えない。
    Unusable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMailClass {
    /// 本文の後の最終応答が 2xx。
    Accepted,
    Temporary,
    Permanent,
    /// 本文を送った後に、受理も拒否も確定しない (時間切れ・切断・3xx)。
    Unknown,
    NotAttempted(NotAttempted),
}

/// SMTP の失敗の診断 (E4-OBS)。分類 (`ReasonCode`) と失敗した段だけで、宛先・コード・応答本文は含まない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthMailFailureDiagnostic {
    pub reason: ReasonCode,
    pub stage: CheckStage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthMailDelivery {
    pub class: AuthMailClass,
    /// SMTP との対話を始めた後に失敗したときだけ `Some` (readiness に記録する候補)。
    pub readiness: Option<ProviderResult>,
    /// SMTP の失敗があったときの診断 (ログに 1 行出す)。
    pub diagnostic: Option<AuthMailFailureDiagnostic>,
}

impl AuthMailDelivery {
    pub fn without_readiness(class: AuthMailClass) -> Self {
        Self {
            class,
            readiness: None,
            diagnostic: None,
        }
    }
}

pub trait AuthMailTransport: Sync + Send + 'static {
    /// SMTP の session、From、有効な `AUTH_MAIL_SITE_HOST` がすべてそろっているか。
    fn usable(&self) -> bool;

    /// template に渡すコード入力画面の host。
    fn site_host(&self) -> Option<String>;

    /// 1 回の送信全体の期限 (SMTP の時間切れ)。
    fn send_deadline(&self) -> std::time::Duration;

    /// `start_before` を過ぎていたら接続せずに `NotAttempted(Expired)` を返す。
    /// kernel は Tokio に依存しないので `std::time::Instant` で受ける。
    fn send_auth_mail(
        &self,
        to: &str,
        mail: &RenderedMail,
        start_before: std::time::Instant,
    ) -> impl Future<Output = AuthMailDelivery> + Send;
}

pub trait DependOnAuthMailTransport: Sync + Send {
    type AuthMailTransport: AuthMailTransport;

    fn auth_mail_transport(&self) -> &Self::AuthMailTransport;
}
