//! SS-2a: the repository of first registrations, on an isolated database at fixed times.

use super::*;
use crate::database::isolated_db::IsolatedDatabase;
use time::macros::datetime;
use time::Duration;
use FirstRegistrationMethod::{Passkey, Totp};

const T0: OffsetDateTime = datetime!(2027-01-01 09:00:00 UTC);
const UNTIL: OffsetDateTime = datetime!(2027-01-01 09:15:00 UTC);

fn pending<'a>(
    identity_id: &'a str,
    session_id: &'a str,
    flow_id: &'a str,
    method: FirstRegistrationMethod,
    as_admin: bool,
) -> PendingFirstRegistration<'a> {
    PendingFirstRegistration {
        identity_id,
        session_id,
        flow_id,
        method,
        as_admin,
        expires_at: UNTIL,
    }
}

struct Records {
    iso: IsolatedDatabase,
    executor: PostgresConnection,
}

impl Records {
    async fn new() -> Self {
        let iso = IsolatedDatabase::create().await;
        let executor = iso.database.connection().await.unwrap();
        Self { iso, executor }
    }

    async fn insert(&mut self, pending: PendingFirstRegistration<'_>, now: OffsetDateTime) {
        PostgresFirstRegistrationRepository
            .insert_pending(&mut self.executor, &pending, now)
            .await
            .unwrap();
    }

    async fn register(
        &mut self,
        identity_id: &str,
        session_id: &str,
        flow_id: &str,
        method: FirstRegistrationMethod,
    ) -> bool {
        PostgresFirstRegistrationRepository
            .mark_registered(&mut self.executor, identity_id, session_id, flow_id, method)
            .await
            .unwrap()
    }

    async fn registered(
        &mut self,
        identity_id: &str,
        session_id: &str,
        usage: FirstRegistrationUse,
        now: OffsetDateTime,
    ) -> bool {
        PostgresFirstRegistrationRepository
            .is_registered(&mut self.executor, identity_id, session_id, usage, now)
            .await
            .unwrap()
    }

    /// `(identity, session, flow, method, as_admin, state)` of every row.
    async fn rows(&self) -> Vec<(String, String, String, String, bool, String)> {
        sqlx::query_as(
            "SELECT identity_id, kratos_session_id, flow_id, method, as_admin, state \
             FROM auth_first_registrations ORDER BY identity_id, kratos_session_id, flow_id",
        )
        .fetch_all(&self.iso.pool)
        .await
        .unwrap()
    }
}

fn row(
    identity: &str,
    session: &str,
    flow: &str,
    method: &str,
    as_admin: bool,
    state: &str,
) -> (String, String, String, String, bool, String) {
    (
        identity.into(),
        session.into(),
        flow.into(),
        method.into(),
        as_admin,
        state.into(),
    )
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn only_the_pending_row_that_matches_in_every_part_becomes_registered() {
    let mut records = Records::new().await;
    records
        .insert(pending("i1", "s1", "f1", Passkey, true), T0)
        .await;
    assert_eq!(
        records.rows().await,
        [row("i1", "s1", "f1", "passkey", true, "pending")]
    );
    let admin = FirstRegistrationUse::AdminEntry;
    assert!(!records.registered("i1", "s1", admin, T0).await, "pending");

    for (identity, session, flow, method) in [
        ("i2", "s1", "f1", Passkey),
        ("i1", "s2", "f1", Passkey),
        ("i1", "s1", "f2", Passkey),
        ("i1", "s1", "f1", Totp),
    ] {
        assert!(
            !records.register(identity, session, flow, method).await,
            "{identity} {session} {flow} {method:?}"
        );
    }
    assert!(records.register("i1", "s1", "f1", Passkey).await);
    assert!(!records.register("i1", "s1", "f1", Passkey).await, "again");
    assert_eq!(
        records.rows().await,
        [row("i1", "s1", "f1", "passkey", true, "registered")]
    );

    // The same flow submitted again starts over.
    records
        .insert(pending("i1", "s1", "f1", Totp, false), T0)
        .await;
    assert_eq!(
        records.rows().await,
        [row("i1", "s1", "f1", "totp", false, "pending")]
    );
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn each_use_reads_only_its_own_rows_of_the_session_until_they_expire() {
    let mut records = Records::new().await;
    for (session, method, as_admin) in [
        ("admin-passkey", Passkey, true),
        ("general-passkey", Passkey, false),
        ("admin-totp", Totp, true),
        ("general-totp", Totp, false),
    ] {
        records
            .insert(pending("i1", session, "f", method, as_admin), T0)
            .await;
        assert!(records.register("i1", session, "f", method).await);
    }
    for (session, admin_entry, totp, passkey) in [
        ("admin-passkey", true, false, true),
        ("general-passkey", false, false, true),
        ("admin-totp", true, true, false),
        ("general-totp", false, true, false),
        ("unknown", false, false, false),
    ] {
        for (usage, expected) in [
            (FirstRegistrationUse::AdminEntry, admin_entry),
            (FirstRegistrationUse::Method(Totp), totp),
            (FirstRegistrationUse::Method(Passkey), passkey),
        ] {
            assert_eq!(
                records.registered("i1", session, usage, T0).await,
                expected,
                "{session} {usage:?}"
            );
        }
    }
    let admin = FirstRegistrationUse::AdminEntry;
    assert!(
        !records.registered("i2", "admin-passkey", admin, T0).await,
        "another identity"
    );
    let last = UNTIL - Duration::milliseconds(1);
    assert!(records.registered("i1", "admin-totp", admin, last).await);
    assert!(!records.registered("i1", "admin-totp", admin, UNTIL).await);
    let totp = FirstRegistrationUse::Method(Totp);
    assert!(records.registered("i1", "general-totp", totp, last).await);
    assert!(!records.registered("i1", "general-totp", totp, UNTIL).await);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn the_assurance_records_admit_only_the_session_that_registered_as_an_admin() {
    let mut records = Records::new().await;
    let now = OffsetDateTime::now_utc();
    for (session, as_admin, expires_at) in [
        ("admin", true, now + Duration::minutes(15)),
        ("general", false, now + Duration::minutes(15)),
        ("expired", true, now - Duration::seconds(1)),
    ] {
        let mut row = pending("i1", session, "f", Passkey, as_admin);
        row.expires_at = expires_at;
        // Written at a time before every expiry, so that no row removes another.
        records.insert(row, now - Duration::hours(1)).await;
        assert!(records.register("i1", session, "f", Passkey).await);
    }
    let reader = PostgresAssuranceRecords::new(records.iso.database.clone());
    for (session, expected) in [
        ("admin", AdminEntryRecord::Valid),
        ("general", AdminEntryRecord::Absent),
        ("expired", AdminEntryRecord::Absent),
        ("unknown", AdminEntryRecord::Absent),
    ] {
        assert_eq!(
            reader.permit_record("i1", session).await.unwrap(),
            expected,
            "{session}"
        );
    }
    assert_eq!(reader.totp_change("i1").await.unwrap(), TotpChange::None);
}

#[test_with::env(DATABASE_URL)]
#[tokio::test]
async fn writing_removes_expired_rows_and_deleting_removes_every_session() {
    let mut records = Records::new().await;
    records
        .insert(pending("i1", "old", "f", Passkey, true), T0)
        .await;
    records
        .insert(pending("i2", "old", "f", Passkey, true), T0)
        .await;
    let mut later = pending("i1", "new", "f", Passkey, true);
    later.expires_at = UNTIL + Duration::minutes(15);
    records.insert(later, UNTIL).await;
    assert_eq!(
        records.rows().await,
        [
            row("i1", "new", "f", "passkey", true, "pending"),
            row("i2", "old", "f", "passkey", true, "pending"),
        ],
        "only the expired rows of the identity that writes"
    );

    records
        .insert(pending("i1", "other", "f", Totp, true), T0)
        .await;
    PostgresFirstRegistrationRepository
        .delete_by_identity(&mut records.executor, "i1")
        .await
        .unwrap();
    assert_eq!(
        records.rows().await,
        [row("i2", "old", "f", "passkey", true, "pending")]
    );
}
