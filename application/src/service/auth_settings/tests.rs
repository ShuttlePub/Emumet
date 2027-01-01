//! SP-1 (the rules) and the order of the passkey list. Fixed clock, production window of 900 seconds.

use super::*;
use crate::service::auth_assurance::{evaluate_assurance, AssuranceInput};
use driver::kratos::assurance_session_from_whoami;
use kernel::interfaces::auth_assurance::{
    AdminEntryRecord, IdentityCredentials, ReauthWindow, TotpChange,
};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::macros::datetime;
use time::Duration;

const T0: OffsetDateTime = datetime!(2027-01-01 09:00:00 UTC);

/// Whether a passkey may be changed `age` after `methods` authenticated, one second apart.
fn allowed(
    methods: &[&str],
    credentials: IdentityCredentials,
    is_admin: bool,
    age: Duration,
) -> bool {
    let history: Vec<Value> = methods
        .iter()
        .enumerate()
        .map(|(index, method)| {
            let completed_at = T0 - Duration::seconds((methods.len() - 1 - index) as i64);
            json!({"method": method, "completed_at": completed_at.format(&Rfc3339).unwrap()})
        })
        .collect();
    let session = assurance_session_from_whoami(json!({
        "id": "session-1",
        "active": true,
        "authenticated_at": T0.format(&Rfc3339).unwrap(),
        "authentication_methods": history,
        "identity": {"id": "identity-1", "traits": {}}
    }))
    .unwrap();
    let assurance = evaluate_assurance(AssuranceInput {
        session: &session,
        credentials,
        is_admin,
        admin_entry_record: AdminEntryRecord::Absent,
        totp_change: TotpChange::None,
        now: T0 + age,
        window: ReauthWindow::default(),
    })
    .unwrap();
    passkey_change_allowed(&assurance, T0 + age)
}

fn nothing() -> IdentityCredentials {
    IdentityCredentials::default()
}

fn totp() -> IdentityCredentials {
    IdentityCredentials {
        has_totp: true,
        ..Default::default()
    }
}

fn passkey() -> IdentityCredentials {
    IdentityCredentials {
        has_passkey: true,
        ..Default::default()
    }
}

#[test]
fn a_verification_allows_the_change_until_the_window_ends() {
    for (age, expected) in [
        (Duration::milliseconds(899_999), true),
        (Duration::milliseconds(900_000), false),
    ] {
        assert_eq!(allowed(&["code"], nothing(), false, age), expected, "{age}");
    }
}

#[test]
fn a_code_alone_does_not_allow_it_where_more_is_required() {
    let age = Duration::seconds(1);
    for (name, methods, credentials, is_admin, expected) in [
        (
            "general with a passkey, code",
            &["code"][..],
            passkey(),
            false,
            true,
        ),
        (
            "general with a second step, code only",
            &["code"],
            totp(),
            false,
            false,
        ),
        (
            "general with a second step, both",
            &["code", "totp"],
            totp(),
            false,
            true,
        ),
        ("admin, passkey", &["passkey"], passkey(), true, true),
        (
            "admin, code and totp",
            &["code", "totp"],
            totp(),
            true,
            true,
        ),
        (
            "admin with only a passkey, code",
            &["code"],
            passkey(),
            true,
            false,
        ),
        ("admin setup, code", &["code"], nothing(), true, false),
    ] {
        assert_eq!(
            allowed(methods, credentials, is_admin, age),
            expected,
            "{name}"
        );
    }
}

fn credential(
    id: &[u8],
    display_name: Option<&str>,
    added_at: Option<OffsetDateTime>,
) -> PasskeyCredential {
    PasskeyCredential {
        id: PasskeyCredentialId::from_bytes(id).unwrap(),
        display_name: display_name.map(str::to_string),
        added_at,
    }
}

#[test]
fn passkeys_are_named_and_ordered_oldest_first() {
    let later = T0 + Duration::seconds(1);
    let credentials = vec![
        credential(b"z-undated", Some("Security key"), None),
        credential(b"b", Some(""), Some(later)),
        credential(b"named", Some("ignored"), Some(later)),
        credential(b"oldest", None, Some(T0)),
        credential(b"a", Some("Laptop"), Some(later)),
    ];
    let id = |bytes: &[u8]| PasskeyCredentialId::from_bytes(bytes).unwrap();
    let stored = vec![
        (id(b"named").as_str().to_string(), "Phone".to_string()),
        (id(b"gone").as_str().to_string(), "Orphan".to_string()),
    ];

    let entries = named_passkeys(credentials, stored);

    let mut same_instant = vec![
        (id(b"a"), "Laptop"),
        (id(b"b"), "passkey"),
        (id(b"named"), "Phone"),
    ];
    same_instant.sort();
    let mut expected = vec![(id(b"oldest"), "passkey")];
    expected.extend(same_instant);
    expected.push((id(b"z-undated"), "Security key"));
    assert_eq!(
        entries
            .iter()
            .map(|entry| (entry.credential_id.clone(), entry.name.as_str()))
            .collect::<Vec<_>>(),
        expected
    );
}
