//! 登録の送信元の数え (E5) の port。契約の正本は `docs/auth-assurance.md`。transaction の所有者は
//! 呼び出し側で、時刻はすべて DB の `clock_timestamp()` を使う。

use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

pub trait RegistrationSourceRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// 送信元の lock を transaction の終わりまで取り、lock の後の DB 時刻を返す。
    fn lock_source(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
    ) -> impl Future<Output = error_stack::Result<OffsetDateTime, KernelError>> + Send;

    /// `since` より後に通した件数。
    fn count_passes(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
        since: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<i64, KernelError>> + Send;

    fn insert_pass(
        &self,
        executor: &mut Self::Connection,
        source_hash: &str,
        at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// 保持期間を過ぎた行を最大 `limit` 件消し、件数を返す。
    fn purge_passes(
        &self,
        executor: &mut Self::Connection,
        limit: i64,
    ) -> impl Future<Output = error_stack::Result<u64, KernelError>> + Send;
}

pub trait DependOnRegistrationSourceRepository: Sync + Send + DependOnDatabaseConnection {
    type RegistrationSourceRepository: RegistrationSourceRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn registration_source_repository(&self) -> &Self::RegistrationSourceRepository;
}
