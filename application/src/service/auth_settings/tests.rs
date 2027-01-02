//! SP-1, SS-1a and SS-1b (the rules) and the order of the passkey list. Fixed clock, production
//! window of 900 seconds.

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

/// The judgement `age` after `methods` authenticated, one second apart, the last one at [`T0`].
fn assurance(
    methods: &[&str],
    credentials: IdentityCredentials,
    is_admin: bool,
    age: Duration,
) -> Assurance {
    let history: Vec<(&str, OffsetDateTime)> = methods
        .iter()
        .enumerate()
        .map(|(index, method)| {
            let completed_at = T0 - Duration::seconds((methods.len() - 1 - index) as i64);
            (*method, completed_at)
        })
        .collect();
    judged(&history, credentials, is_admin, T0 + age)
}

/// The judgement at `now` of a session last authenticated at [`T0`], with each method of `history`
/// completed at its own time.
fn judged(
    history: &[(&str, OffsetDateTime)],
    credentials: IdentityCredentials,
    is_admin: bool,
    now: OffsetDateTime,
) -> Assurance {
    let history: Vec<Value> = history
        .iter()
        .map(|(method, completed_at)| {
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
    evaluate_assurance(AssuranceInput {
        session: &session,
        credentials,
        is_admin,
        admin_entry_record: AdminEntryRecord::Absent,
        totp_change: TotpChange::None,
        now,
        window: ReauthWindow::default(),
    })
    .unwrap()
}

/// Whether a recent verification allows a passkey change, as a removal asks.
fn allowed(
    methods: &[&str],
    credentials: IdentityCredentials,
    is_admin: bool,
    age: Duration,
) -> bool {
    passkey_change_allowed(&assurance(methods, credentials, is_admin, age), T0 + age)
}

/// Whether a passkey may be added then.
fn add_rule(
    methods: &[&str],
    credentials: IdentityCredentials,
    is_admin: bool,
    age: Duration,
) -> AddRule {
    judge_passkey_add(
        &assurance(methods, credentials, is_admin, age),
        T0,
        ReauthWindow::default(),
        T0 + age,
    )
}

const VERIFIED: AddRule = AddRule::Allow {
    first_registration: None,
};
const FIRST: AddRule = AddRule::Allow {
    first_registration: Some(datetime!(2027-01-01 09:15:00 UTC)),
};

#[test]
fn the_first_passkey_of_an_admin_is_allowed_until_the_window_ends() {
    let last = Duration::milliseconds(899_999);
    let over = Duration::seconds(900);
    for methods in [
        &["code"][..],
        // The last passkey was removed after the session signed in with it.
        &["passkey"],
    ] {
        assert_eq!(
            add_rule(methods, nothing(), true, last),
            FIRST,
            "{methods:?}"
        );
        assert_eq!(
            add_rule(methods, nothing(), true, over),
            AddRule::ReloginRequired,
            "{methods:?}"
        );
    }
}

#[test]
fn only_an_admin_without_any_credential_has_a_first_registration() {
    let age = Duration::seconds(1);
    let used_up = IdentityCredentials {
        unused_lookup_codes: Some(0),
        ..Default::default()
    };
    for (name, methods, credentials, is_admin, expected) in [
        ("general", &["code"][..], nothing(), false, VERIFIED),
        (
            "admin with a passkey, passkey",
            &["passkey"],
            passkey(),
            true,
            VERIFIED,
        ),
        (
            "admin with a passkey, code",
            &["code"],
            passkey(),
            true,
            AddRule::ReauthRequired,
        ),
        (
            "admin with totp, code",
            &["code"],
            totp(),
            true,
            AddRule::ReauthRequired,
        ),
        (
            "admin with used up codes, code",
            &["code"],
            used_up,
            true,
            AddRule::ReauthRequired,
        ),
    ] {
        assert_eq!(
            add_rule(methods, credentials, is_admin, age),
            expected,
            "{name}"
        );
    }
    // A general identity is never told to log in again.
    assert_eq!(
        add_rule(&["code"], nothing(), false, Duration::seconds(900)),
        AddRule::ReauthRequired
    );
}

/// U-4: the window runs from the session's last authentication, not from its login.
#[test]
fn an_admin_who_removed_the_last_passkey_may_add_one_until_the_window_of_the_refresh_ends() {
    // A passkey login at T0 - 20 min, a passkey refresh at T0.
    let history = [("passkey", T0 - Duration::minutes(20)), ("passkey", T0)];
    let add = |age| {
        let now = T0 + age;
        let assurance = judged(&history, nothing(), true, now);
        judge_passkey_add(&assurance, T0, ReauthWindow::default(), now)
    };
    // T0 + 1 min: the last passkey is removed.
    let removal = T0 + Duration::minutes(1);
    assert!(passkey_change_allowed(
        &judged(&history, passkey(), true, removal),
        removal
    ));
    assert_eq!(add(Duration::minutes(2)), FIRST);
    assert_eq!(add(Duration::minutes(15)), AddRule::ReloginRequired);
}

#[test]
fn the_last_passkey_of_an_admin_is_removed_only_when_verified() {
    let age = Duration::seconds(1);
    assert!(allowed(&["passkey"], passkey(), true, age));
    assert!(!allowed(&["code"], passkey(), true, age));
    assert!(!allowed(
        &["passkey"],
        passkey(),
        true,
        Duration::seconds(900)
    ));
}

#[test]
fn a_freeze_holds_until_just_before_its_end() {
    assert!(frozen_at(Some(T0 + Duration::milliseconds(1)), T0));
    assert!(!frozen_at(Some(T0), T0));
    assert!(!frozen_at(None, T0));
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

// ---- SS-1b: the rules of the second step. ----

/// Whether an authenticator app may be added then.
fn totp_rule(
    methods: &[&str],
    credentials: IdentityCredentials,
    is_admin: bool,
    age: Duration,
) -> AddRule {
    judge_totp_add(
        &assurance(methods, credentials, is_admin, age),
        T0,
        ReauthWindow::default(),
        T0 + age,
    )
}

fn codes(unused: u32) -> IdentityCredentials {
    IdentityCredentials {
        unused_lookup_codes: Some(unused),
        ..Default::default()
    }
}

#[test]
fn the_first_authenticator_app_is_allowed_until_the_window_ends() {
    let last = Duration::milliseconds(899_999);
    let over = Duration::seconds(900);
    assert_eq!(totp_rule(&["code"], nothing(), true, last), FIRST);
    assert_eq!(
        totp_rule(&["code"], nothing(), true, over),
        AddRule::ReloginRequired
    );
    // A general identity without a second step, also when it has a passkey and when it has just
    // removed the second step it signed in with, which no longer verifies it.
    for (methods, credentials) in [
        (&["code"][..], nothing()),
        (&["code"], passkey()),
        (&["code", "totp"], nothing()),
    ] {
        assert_eq!(
            totp_rule(methods, credentials, false, last),
            FIRST,
            "{methods:?} {credentials:?}"
        );
        assert_eq!(
            totp_rule(methods, credentials, false, over),
            AddRule::ReauthRequired,
            "{methods:?} {credentials:?}"
        );
    }
}

#[test]
fn another_authenticator_app_needs_a_verification_and_a_present_one_stops_it() {
    let age = Duration::seconds(1);
    for (name, methods, credentials, is_admin, expected) in [
        (
            "admin with only a passkey, passkey",
            &["passkey"][..],
            passkey(),
            true,
            VERIFIED,
        ),
        (
            "admin with only a passkey, code",
            &["code"],
            passkey(),
            true,
            AddRule::ReauthRequired,
        ),
        (
            "admin with used up codes, code",
            &["code"],
            codes(0),
            true,
            AddRule::ReauthRequired,
        ),
        (
            "general with codes only, code",
            &["code"],
            codes(12),
            false,
            AddRule::ReauthRequired,
        ),
        (
            "general with codes only, both",
            &["code", "lookup_secret"],
            codes(11),
            false,
            VERIFIED,
        ),
        (
            "general with the app",
            &["code", "totp"],
            totp(),
            false,
            AddRule::AlreadySet,
        ),
        (
            "admin with the app",
            &["code", "totp"],
            totp(),
            true,
            AddRule::AlreadySet,
        ),
    ] {
        assert_eq!(
            totp_rule(methods, credentials, is_admin, age),
            expected,
            "{name}"
        );
    }
}

/// `registered`: the session holds the record of having registered the app (R_totp). A passkey
/// record and the record of another session are not one.
#[test]
fn the_first_recovery_codes_follow_the_registration_of_the_app() {
    let age = Duration::seconds(1);
    let app_and_codes = IdentityCredentials {
        has_totp: true,
        unused_lookup_codes: Some(12),
        ..Default::default()
    };
    let app_and_used_up = IdentityCredentials {
        unused_lookup_codes: Some(0),
        ..app_and_codes
    };
    for (name, methods, credentials, is_admin, registered, expected) in [
        (
            "verified",
            &["code", "totp"][..],
            totp(),
            false,
            false,
            true,
        ),
        ("registered the app", &["code"], totp(), false, true, true),
        (
            "admin that registered it",
            &["code"],
            totp(),
            true,
            true,
            true,
        ),
        (
            "not registered here",
            &["code"],
            totp(),
            false,
            false,
            false,
        ),
        (
            "codes already there",
            &["code"],
            app_and_codes,
            false,
            true,
            false,
        ),
        (
            "codes used up",
            &["code"],
            app_and_used_up,
            false,
            true,
            false,
        ),
        (
            "codes there, verified",
            &["code", "lookup_secret"],
            app_and_codes,
            false,
            false,
            true,
        ),
        (
            "the app is gone again",
            &["code"],
            nothing(),
            true,
            true,
            false,
        ),
    ] {
        let assurance = assurance(methods, credentials, is_admin, age);
        assert_eq!(
            recovery_codes_allowed(&assurance, registered, T0 + age),
            expected,
            "{name}"
        );
    }
    for (credentials, expected) in [
        (nothing(), false),
        (passkey(), false),
        (totp(), true),
        (codes(0), true),
    ] {
        assert_eq!(
            has_second_step(&assurance(&["code"], credentials, false, age)),
            expected,
            "{credentials:?}"
        );
    }
}

#[test]
fn only_a_verified_general_identity_removes_its_second_step() {
    let age = Duration::seconds(1);
    let admin = Err(SettingsChangeError::AdminSecondStepRequired);
    for (name, methods, credentials, is_admin, expected) in [
        (
            "admin, verified",
            &["code", "totp"][..],
            totp(),
            true,
            admin,
        ),
        ("admin without one", &["passkey"], passkey(), true, admin),
        ("app", &["code", "totp"], totp(), false, Ok(())),
        (
            "codes only",
            &["code", "lookup_secret"],
            codes(11),
            false,
            Ok(()),
        ),
        (
            "app, code alone",
            &["code"],
            totp(),
            false,
            Err(SettingsChangeError::ReauthRequired),
        ),
        (
            "nothing to remove",
            &["code"],
            nothing(),
            false,
            Err(SettingsChangeError::StateChanged),
        ),
    ] {
        let assurance = assurance(methods, credentials, is_admin, age);
        assert_eq!(
            judge_second_step_removal(&assurance, T0 + age),
            expected,
            "{name}"
        );
    }
}
