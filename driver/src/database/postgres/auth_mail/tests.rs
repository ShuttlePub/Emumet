//! 認証メールの repository と migration の試験 (実 PostgreSQL。`DATABASE_URL` がなければ skip)。

use super::*;
use crate::database::postgres::isolated_db::IsolatedDatabase;
use kernel::interfaces::database::{
    DatabaseConnection, Transaction, TransactionalDatabaseConnection,
};
use std::time::Duration;

const AUTH_MAIL_MIGRATION: i64 = 20261223000001;
const REGISTRATION_NOTICE_MIGRATION: i64 = 20261226000002;
const HASH: &str = "hash-for-tests";

async fn captured(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM auth_mail_outbox WHERE status = 'captured'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_migration_applies_after_every_other_migration() {
    // E4 の migration (とその表を変更する後続) だけを後から適用する (他の migration は適用済みの DB)。
    let iso = IsolatedDatabase::create_without_migrations(&[
        AUTH_MAIL_MIGRATION,
        REGISTRATION_NOTICE_MIGRATION,
    ])
    .await;
    sqlx::query("SELECT 1 FROM auth_mail_outbox LIMIT 1")
        .execute(&iso.pool)
        .await
        .expect_err("the table does not exist before the migration");
    iso.apply_reset().await;
    for table in ["auth_mail_permits", "auth_mail_outbox"] {
        let rows: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_one(&iso.pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
    }
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1 AND success)",
    )
    .bind(AUTH_MAIL_MIGRATION)
    .fetch_one(&iso.pool)
    .await
    .unwrap();
    assert!(applied);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_schema_rejects_states_the_design_forbids() {
    let iso = IsolatedDatabase::create().await;
    let bad = [
        // 待機中の行は recipient と code が必須。
        "INSERT INTO auth_mail_outbox (status, recipient_hash, received_at) \
         VALUES ('pending', 'h', now())",
        // 終わった行は recipient と code を持たない。
        "INSERT INTO auth_mail_outbox (status, recipient, code, recipient_hash, received_at) \
         VALUES ('sent', 'a@b.example', '123456', 'h', now())",
        // captured は recipient を持たない。
        "INSERT INTO auth_mail_outbox (status, recipient, code, recipient_hash, received_at) \
         VALUES ('captured', 'a@b.example', '123456', 'h', now())",
        // lease は sending のときだけ。
        "INSERT INTO auth_mail_outbox (status, recipient, code, recipient_hash, received_at, lease_token, lease_until) \
         VALUES ('pending', 'a@b.example', '123456', 'h', now(), 't', now())",
        // reason は suppressed・abandoned だけ。値も状態ごとに決まっている。
        "INSERT INTO auth_mail_outbox (status, recipient_hash, received_at, reason) \
         VALUES ('consumed', 'h', now(), 'expired')",
        "INSERT INTO auth_mail_outbox (status, recipient_hash, received_at, reason) \
         VALUES ('suppressed', 'h', now(), 'attempts')",
        // attempts は 0〜5。
        "INSERT INTO auth_mail_outbox (status, recipient, code, recipient_hash, received_at, attempts) \
         VALUES ('pending', 'a@b.example', '123456', 'h', now(), 6)",
        // permit_id の形式と用途。
        "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) \
         VALUES ('NOT-HEX', 'h', 'login', now())",
        "INSERT INTO auth_mail_permits (permit_id, recipient_hash, purpose, created_at) \
         VALUES ('00000000000000000000000000000000', 'h', 'unknown', now())",
    ];
    for sql in bad {
        assert!(
            sqlx::query(sql).execute(&iso.pool).await.is_err(),
            "must be rejected: {sql}"
        );
    }
    // 2 つの表の間に FK はない: permit のない permit_id を持つ行も入る (掃除が独立に消せる)。
    sqlx::query(
        "INSERT INTO auth_mail_outbox (permit_id, status, reason, recipient_hash, received_at) \
         VALUES ('00000000000000000000000000000001', 'suppressed', 'expired', 'h', now())",
    )
    .execute(&iso.pool)
    .await
    .unwrap();
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_captured_is_one_per_recipient_and_taken_once() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let repository = PostgresAuthMailRepository;
    let mut tx = db.get_transaction().await.unwrap();
    assert!(repository
        .insert_captured(
            tx.connection(),
            HASH,
            "246810",
            time::Duration::seconds(600)
        )
        .await
        .unwrap());
    // 同じ宛先に 2 回届いても行は 1 つ (L-1)。
    assert!(!repository
        .insert_captured(
            tx.connection(),
            HASH,
            "135790",
            time::Duration::seconds(600)
        )
        .await
        .unwrap());
    tx.commit().await.unwrap();
    assert_eq!(captured(&iso.pool).await, 1);

    let mut tx = db.get_transaction().await.unwrap();
    assert_eq!(
        repository
            .take_captured(tx.connection(), HASH)
            .await
            .unwrap(),
        Some("246810".to_string())
    );
    tx.commit().await.unwrap();
    let mut tx = db.get_transaction().await.unwrap();
    assert_eq!(
        repository
            .take_captured(tx.connection(), HASH)
            .await
            .unwrap(),
        None
    );
    tx.commit().await.unwrap();
    // 取得した後は consumed で、code は NULL。同じ宛先の新しい captured も入らない (L-1)。
    let code: Option<String> =
        sqlx::query_scalar("SELECT code FROM auth_mail_outbox WHERE status = 'consumed'")
            .fetch_one(&iso.pool)
            .await
            .unwrap();
    assert!(code.is_none());
    let mut tx = db.get_transaction().await.unwrap();
    assert!(!repository
        .insert_captured(
            tx.connection(),
            HASH,
            "111111",
            time::Duration::seconds(600)
        )
        .await
        .unwrap());
    tx.commit().await.unwrap();
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_take_captured_returns_none_after_expiry_even_before_cleanup() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let repository = PostgresAuthMailRepository;
    let mut tx = db.get_transaction().await.unwrap();
    repository
        .insert_captured(
            tx.connection(),
            HASH,
            "246810",
            time::Duration::milliseconds(300),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut tx = db.get_transaction().await.unwrap();
    assert_eq!(
        repository
            .take_captured(tx.connection(), HASH)
            .await
            .unwrap(),
        None
    );
    tx.commit().await.unwrap();
    // 期限が過ぎた行は変わらない (掃除が code を消すまで captured のまま)。
    assert_eq!(captured(&iso.pool).await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_take_captured_rechecks_expiry_after_waiting_for_the_row_lock() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let repository = PostgresAuthMailRepository;
    let mut tx = db.get_transaction().await.unwrap();
    repository
        .insert_captured(
            tx.connection(),
            HASH,
            "246810",
            time::Duration::milliseconds(1500),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // 別の接続が行 lock を持ったまま期限をまたぎ、行を変えずに放す。
    let mut holder = iso.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM auth_mail_outbox WHERE status = 'captured' FOR UPDATE")
        .fetch_all(&mut *holder)
        .await
        .unwrap();
    let waiting = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.get_transaction().await.unwrap();
            let taken = PostgresAuthMailRepository
                .take_captured(tx.connection(), HASH)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            taken
        })
    };
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert!(
        !waiting.is_finished(),
        "the taker is blocked on the row lock"
    );
    holder.rollback().await.unwrap();
    assert_eq!(waiting.await.unwrap(), None);
    assert_eq!(captured(&iso.pool).await, 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_take_captured_lets_one_of_two_concurrent_takers_win() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let mut tx = db.get_transaction().await.unwrap();
    PostgresAuthMailRepository
        .insert_captured(
            tx.connection(),
            HASH,
            "246810",
            time::Duration::seconds(600),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let take = || {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.get_transaction().await.unwrap();
            let taken = PostgresAuthMailRepository
                .take_captured(tx.connection(), HASH)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            taken
        })
    };
    let (a, b) = (take(), take());
    let results = [a.await.unwrap(), b.await.unwrap()];
    assert_eq!(results.iter().filter(|r| r.is_some()).count(), 1);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_repository_requires_a_caller_owned_transaction() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let repository = PostgresAuthMailRepository;
    let mut plain = db.connection().await.unwrap();
    assert!(repository.require_transaction(&plain).is_err());
    assert!(repository.take_captured(&mut plain, HASH).await.is_err());
    let mut tx = db.get_transaction().await.unwrap();
    assert!(repository.require_transaction(tx.connection()).is_ok());
    tx.commit().await.unwrap();
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn auth_mail_lock_recipient_blocks_the_same_recipient_until_commit() {
    let iso = IsolatedDatabase::create().await;
    let db = &iso.database;
    let repository = PostgresAuthMailRepository;
    let mut first = db.get_transaction().await.unwrap();
    repository
        .lock_recipient(first.connection(), HASH)
        .await
        .unwrap();
    let second = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.get_transaction().await.unwrap();
            PostgresAuthMailRepository
                .lock_recipient(tx.connection(), HASH)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!second.is_finished());
    // 別の宛先は待たない。
    let mut other = db.get_transaction().await.unwrap();
    repository
        .lock_recipient(other.connection(), "another-hash")
        .await
        .unwrap();
    other.commit().await.unwrap();
    first.commit().await.unwrap();
    second.await.unwrap();
}
