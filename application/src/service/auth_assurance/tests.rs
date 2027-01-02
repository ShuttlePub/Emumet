//! EA-1. The sessions are whoami bodies in the shape observed from Kratos v1.3.1 (phase P, X-P1),
//! read by the production parser, at fixed times.

use super::*;
use driver::kratos::assurance_session_from_whoami;
use kernel::interfaces::login_consent::UpstreamError;
use kernel::KernelError;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::macros::datetime;
use AuthenticationMethod::{Code, LookupSecret, Passkey, Totp};

const T0: OffsetDateTime = datetime!(2026-12-29 17:00:00.5 UTC);

fn at(seconds: i64) -> OffsetDateTime {
    T0 + Duration::seconds(seconds)
}

fn rfc3339(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap()
}

fn name(method: AuthenticationMethod) -> &'static str {
    match method {
        Code => "code",
        Passkey => "passkey",
        Totp => "totp",
        LookupSecret => "lookup_secret",
        AuthenticationMethod::Unknown => "password",
    }
}

fn whoami(authenticated_at: OffsetDateTime, history: &[(AuthenticationMethod, i64)]) -> Value {
    let methods: Vec<Value> = history
        .iter()
        .map(|(method, seconds)| {
            let aal = if matches!(method, Totp | LookupSecret) {
                "aal2"
            } else {
                "aal1"
            };
            json!({"method": name(*method), "aal": aal, "completed_at": rfc3339(at(*seconds))})
        })
        .collect();
    json!({
        "id": "session-1",
        "active": true,
        "authenticated_at": rfc3339(authenticated_at),
        "authenticator_assurance_level": "aal2",
        "authentication_methods": methods,
        "identity": {"id": "identity-1", "traits": {"email": "person@example.com"}}
    })
}

/// A session whose `authenticated_at` is its latest record, a few milliseconds later as Kratos
/// writes it.
fn session(history: &[(AuthenticationMethod, i64)]) -> AssuranceSession {
    let latest = history.iter().map(|(_, seconds)| *seconds).max().unwrap();
    let authenticated_at = at(latest) + Duration::milliseconds(9);
    assurance_session_from_whoami(whoami(authenticated_at, history)).unwrap()
}

fn no_second_step() -> IdentityCredentials {
    IdentityCredentials::default()
}

fn totp() -> IdentityCredentials {
    IdentityCredentials {
        has_totp: true,
        ..Default::default()
    }
}

fn lookup(unused: u32) -> IdentityCredentials {
    IdentityCredentials {
        unused_lookup_codes: Some(unused),
        ..Default::default()
    }
}

fn passkey() -> IdentityCredentials {
    IdentityCredentials {
        has_passkey: true,
        ..Default::default()
    }
}

struct Case {
    session: AssuranceSession,
    credentials: IdentityCredentials,
    is_admin: bool,
    record: AdminEntryRecord,
    totp_change: TotpChange,
    now: OffsetDateTime,
}

/// Judged one second after `authenticated_at` unless a test says otherwise.
fn case(history: &[(AuthenticationMethod, i64)], credentials: IdentityCredentials) -> Case {
    let session = session(history);
    let now = session.authenticated_at.unwrap() + Duration::seconds(1);
    Case {
        session,
        credentials,
        is_admin: false,
        record: AdminEntryRecord::Absent,
        totp_change: TotpChange::None,
        now,
    }
}

impl Case {
    fn admin(mut self) -> Self {
        self.is_admin = true;
        self
    }

    fn evaluate(&self) -> Result<Assurance, Indeterminate> {
        evaluate_assurance(AssuranceInput {
            session: &self.session,
            credentials: self.credentials,
            is_admin: self.is_admin,
            admin_entry_record: self.record,
            totp_change: self.totp_change,
            now: self.now,
            window: ReauthWindow::default(),
        })
    }

    fn judged(&self) -> Assurance {
        self.evaluate().expect("judgeable")
    }
}

#[test]
fn a_code_alone_completes_a_login_without_a_second_step_but_is_not_strong() {
    // (a)
    let result = case(&[(Code, 0)], no_second_step()).judged();
    assert!(result.login_satisfied);
    assert!(!result.strong_satisfied);
    assert!(!result.second_step_configured);
    assert!(!result.second_step_pending);
    assert_eq!(result.login_next(), LoginNext::Authorize);
    assert_eq!(result.reauth_methods, vec![ReauthMethod::Code]);
    assert_eq!(result.recovery_codes_left, None);
    assert_eq!(result.admin_entry, None);
}

#[test]
fn a_code_alone_does_not_complete_a_login_with_totp() {
    // (b)
    let result = case(&[(Code, 0)], totp()).judged();
    assert!(!result.login_satisfied);
    assert!(result.second_step_pending);
    assert_eq!(result.second_step_methods, vec![SecondStepMethod::Totp]);
    assert_eq!(result.login_next(), LoginNext::SecondStep);
    assert_eq!(result.verified_until, None);
    assert_eq!(result.reauth_methods, vec![ReauthMethod::CodeSecondStep]);
}

#[test]
fn a_second_step_after_a_code_is_strong() {
    // (c)
    let both = IdentityCredentials {
        has_totp: true,
        unused_lookup_codes: Some(11),
        ..Default::default()
    };
    for history in [
        &[(Code, 0), (Totp, 5)][..],
        &[(Code, 0), (LookupSecret, 5)],
        &[(Code, 0), (Totp, 5), (LookupSecret, 9)],
    ] {
        let result = case(history, both).judged();
        assert!(result.login_satisfied, "{history:?}");
        assert!(result.strong_satisfied, "{history:?}");
        assert!(!result.second_step_pending, "{history:?}");
        assert_eq!(result.recovery_codes_left, Some(11));
    }
}

#[test]
fn a_passkey_is_strong_on_its_own() {
    // (d)
    let result = case(&[(Passkey, 0)], totp()).judged();
    assert!(result.login_satisfied);
    assert!(result.strong_satisfied);
    // A second step after a passkey keeps the passkey chain however late it is.
    let late = case(&[(Passkey, 0), (Totp, 5_000)], totp()).judged();
    assert!(late.strong_satisfied);
}

#[test]
fn only_the_current_chain_counts() {
    // (e) a passkey before a refresh by code does not count
    let result = case(&[(Passkey, 0), (Code, 100)], totp()).judged();
    assert!(!result.strong_satisfied);
    assert!(!result.login_satisfied);
    // (f) neither does the second step of an earlier code
    let result = case(&[(Code, 0), (Totp, 10), (Code, 100)], totp()).judged();
    assert!(!result.strong_satisfied);
    assert!(result.second_step_pending);
}

#[test]
fn a_second_step_without_a_first_step_cannot_be_judged() {
    // (g)
    assert_eq!(case(&[(Totp, 0)], totp()).evaluate(), Err(Indeterminate));
}

#[test]
fn enrolling_in_settings_adds_no_record() {
    // (h) After setting TOTP up the history still holds only the code.
    let result = case(&[(Code, 0)], totp()).judged();
    assert!(!result.strong_satisfied);
}

#[test]
fn a_removed_totp_is_not_configured_although_the_history_keeps_it() {
    // (i)
    let result = case(&[(Code, 0), (Totp, 5)], no_second_step()).judged();
    assert!(!result.second_step_configured);
    assert!(result.second_step_methods.is_empty());
    assert!(result.login_satisfied);
    assert_eq!(result.verified_until, None, "the login does not verify");
}

#[test]
fn the_verification_lasts_until_just_before_fifteen_minutes() {
    // (j)
    let mut verified = case(&[(Passkey, 0)], passkey());
    let authenticated_at = verified.session.authenticated_at.unwrap();
    verified.now = authenticated_at;
    let result = verified.judged();
    assert_eq!(
        result.verified_until,
        Some(authenticated_at + Duration::seconds(900))
    );
    assert!(result.verified_at(authenticated_at + Duration::milliseconds(899_999)));
    assert!(!result.verified_at(authenticated_at + Duration::seconds(900)));
}

#[test]
fn every_admin_entry_value() {
    // (k)
    let enter = case(&[(Passkey, 0)], passkey()).admin().judged();
    assert_eq!(enter.admin_entry, Some(AdminEntry::Enter));

    let mut permitted = case(&[(Code, 0)], passkey()).admin();
    permitted.record = AdminEntryRecord::Valid;
    let permitted = permitted.judged();
    assert_eq!(permitted.admin_entry, Some(AdminEntry::Enter));
    assert_eq!(permitted.verified_until, None, "a permit only admits");

    let mut nothing_to_enter_with = case(&[(Code, 0)], no_second_step()).admin();
    nothing_to_enter_with.record = AdminEntryRecord::Valid;
    assert_eq!(
        nothing_to_enter_with.judged().admin_entry,
        Some(AdminEntry::Setup)
    );

    let setup = case(&[(Code, 0)], no_second_step()).admin().judged();
    assert_eq!(setup.admin_entry, Some(AdminEntry::Setup));

    let reauth = case(&[(Code, 0)], totp()).admin().judged();
    assert_eq!(reauth.admin_entry, Some(AdminEntry::Reauth));

    let unavailable = case(&[(Code, 0)], lookup(0)).admin().judged();
    assert_eq!(unavailable.admin_entry, Some(AdminEntry::Unavailable));
}

#[test]
fn an_admin_who_removed_the_last_passkey_sets_up_although_the_history_is_strong() {
    // The last passkey was removed after the session signed in with it.
    let removed = case(&[(Passkey, 0)], no_second_step()).admin().judged();
    assert_eq!(removed.admin_entry, Some(AdminEntry::Setup));
    assert!(removed.verified_until.is_some(), "still verified");
}

#[test]
fn a_second_step_counts_only_within_fifteen_minutes_of_its_code() {
    // (l)
    let within = case(&[(Code, 0), (Totp, 900)], totp()).judged();
    assert!(within.strong_satisfied);
    assert!(within.login_satisfied);

    let late = case(&[(Code, 0), (Totp, 901)], totp()).judged();
    assert!(!late.strong_satisfied);
    assert!(!late.login_satisfied);
    assert!(!late.second_step_pending);
    assert_eq!(late.login_next(), LoginNext::Restart);
    assert_eq!(late.verified_until, None);

    // The code itself stays pending for fifteen minutes.
    let mut pending = case(&[(Code, 0)], totp());
    pending.now = at(900);
    assert!(pending.judged().second_step_pending);
    pending.now = at(900) + Duration::milliseconds(1);
    assert!(!pending.judged().second_step_pending);
    assert_eq!(pending.judged().login_next(), LoginNext::Restart);
}

#[test]
fn the_gap_is_measured_from_the_latest_code() {
    // (m) code, TOTP, then a re-authentication by code and TOTP.
    let history = |second: i64| [(Code, 0), (Totp, 60), (Code, 2_000), (Totp, second)];
    assert!(
        !case(&history(2_901), totp()).judged().strong_satisfied,
        "T1 + 901"
    );
    assert!(
        case(&history(2_900), totp()).judged().strong_satisfied,
        "T1 + 900"
    );
}

#[test]
fn admin_and_general_identities_without_a_usable_second_step() {
    // (n) nothing set up: set up first
    let setup = case(&[(Code, 0)], no_second_step()).admin().judged();
    assert_eq!(setup.admin_entry, Some(AdminEntry::Setup));
    assert!(setup.reauth_methods.is_empty());

    // a passkey only, signed in by code
    let by_code = case(&[(Code, 0)], passkey()).admin().judged();
    assert_eq!(by_code.admin_entry, Some(AdminEntry::Reauth));
    assert_eq!(by_code.reauth_methods, vec![ReauthMethod::Passkey]);

    // the recovery codes are used up, no TOTP, no passkey
    let last_code = case(&[(Code, 0), (LookupSecret, 5)], lookup(0))
        .admin()
        .judged();
    assert_eq!(last_code.admin_entry, Some(AdminEntry::Enter));
    let code_only = case(&[(Code, 0)], lookup(0)).admin().judged();
    assert_eq!(code_only.admin_entry, Some(AdminEntry::Unavailable));
    assert!(code_only.reauth_methods.is_empty());

    let general = case(&[(Code, 0)], lookup(0)).judged();
    assert!(general.second_step_configured);
    assert!(general.second_step_unavailable);
    assert_eq!(general.login_next(), LoginNext::Unavailable);
    assert_eq!(general.recovery_codes_left, Some(0));

    let without_second_step = case(&[(Code, 0)], no_second_step()).judged();
    assert_eq!(without_second_step.login_next(), LoginNext::Authorize);
}

#[test]
fn a_totp_change_in_progress_counts_as_configured() {
    // (o)
    let mut changing = case(&[(Code, 0)], no_second_step());
    changing.totp_change = TotpChange::InProgress;
    let result = changing.judged();
    assert!(result.second_step_configured);
    assert!(!result.login_satisfied);
}

#[test]
fn histories_that_cannot_be_judged() {
    let none = assurance_session_from_whoami(json!({
        "id": "s", "active": true, "authenticated_at": rfc3339(T0),
        "identity": {"id": "identity-1"}
    }))
    .unwrap();
    let skewed =
        assurance_session_from_whoami(whoami(at(1) + Duration::milliseconds(1), &[(Code, 0)]))
            .unwrap();
    let unknown = session(&[(AuthenticationMethod::Unknown, 0), (Code, 5)]);
    let mut inactive = session(&[(Code, 0)]);
    inactive.active = false;
    let mut undated = session(&[(Code, 0)]);
    undated.authenticated_at = None;
    for broken in [none, skewed, unknown, inactive, undated] {
        let mut judged = case(&[(Code, 0)], no_second_step());
        judged.session = broken;
        judged.now = at(10);
        assert_eq!(
            judged.evaluate(),
            Err(Indeterminate),
            "{:?}",
            judged.session
        );
    }

    // `authenticated_at` may run ahead of the clock by one minute, no more.
    let mut ahead = case(&[(Code, 0)], no_second_step());
    ahead.now = ahead.session.authenticated_at.unwrap() - Duration::seconds(60);
    assert!(ahead.evaluate().is_ok());
    ahead.now -= Duration::milliseconds(1);
    assert_eq!(ahead.evaluate(), Err(Indeterminate));
}

#[test]
fn only_a_single_session_cookie_is_accepted() {
    assert_eq!(
        single_session_cookie("a=1; ory_kratos_session=tok; b=2"),
        Some("ory_kratos_session=tok")
    );
    assert_eq!(
        single_session_cookie("ory_kratos_session=one; ory_kratos_session=two"),
        None
    );
    assert_eq!(single_session_cookie("ory_kratos_session_x=tok"), None);
    assert_eq!(single_session_cookie(""), None);
}

/// Fails to read one of its own records, or neither.
struct FailingRecords {
    totp_change_fails: bool,
    permit_record_fails: bool,
}

fn records_failure() -> error_stack::Report<KernelError> {
    error_stack::Report::new(KernelError::Internal)
}

impl AssuranceRecords for FailingRecords {
    async fn permit_record(
        &self,
        _: &str,
        _: &str,
    ) -> error_stack::Result<AdminEntryRecord, KernelError> {
        if self.permit_record_fails {
            return Err(records_failure());
        }
        Ok(AdminEntryRecord::Absent)
    }

    async fn totp_change(&self, _: &str) -> error_stack::Result<TotpChange, KernelError> {
        if self.totp_change_fails {
            return Err(records_failure());
        }
        Ok(TotpChange::None)
    }
}

/// A working identity provider in front of the records under test.
struct Deps<R = FailingRecords>(R);

impl<R: Send + Sync + 'static> AssuranceSessionReader for Deps<R> {
    async fn read_session(&self, _: &str) -> Result<Option<AssuranceSession>, UpstreamError> {
        Ok(None)
    }
}

impl<R: Send + Sync + 'static> IdentityCredentialReader for Deps<R> {
    async fn read_credentials(&self, _: &str) -> Result<IdentityCredentials, UpstreamError> {
        Ok(passkey())
    }
}

impl<R: Send + Sync + 'static> DependOnAssuranceSessionReader for Deps<R> {
    type AssuranceSessionReader = Self;
    fn assurance_session_reader(&self) -> &Self {
        self
    }
}

impl<R: Send + Sync + 'static> DependOnIdentityCredentialReader for Deps<R> {
    type IdentityCredentialReader = Self;
    fn identity_credential_reader(&self) -> &Self {
        self
    }
}

impl<R: AssuranceRecords> DependOnAssuranceRecords for Deps<R> {
    type AssuranceRecords = R;
    fn assurance_records(&self) -> &R {
        &self.0
    }
}

impl<R: Send + Sync> DependOnReauthWindow for Deps<R> {
    fn reauth_window(&self) -> ReauthWindow {
        ReauthWindow::default()
    }
}

/// Admits one session of one identity.
struct OneSession;

impl AssuranceRecords for OneSession {
    async fn permit_record(
        &self,
        identity_id: &str,
        session_id: &str,
    ) -> error_stack::Result<AdminEntryRecord, KernelError> {
        Ok(
            if (identity_id, session_id) == ("identity-1", "session-1") {
                AdminEntryRecord::Valid
            } else {
                AdminEntryRecord::Absent
            },
        )
    }

    async fn totp_change(&self, _: &str) -> error_stack::Result<TotpChange, KernelError> {
        Ok(TotpChange::None)
    }
}

#[tokio::test]
async fn the_record_is_asked_for_the_session_under_judgement() {
    let mut current = session(&[(Code, 0)]);
    let now = OffsetDateTime::now_utc();
    current.authenticated_at = Some(now);
    current.authentication_methods[0].completed_at = Some(now);
    let deps = Deps(OneSession);
    for (session_id, entry) in [
        ("session-1", AdminEntry::Enter),
        ("session-2", AdminEntry::Reauth),
    ] {
        current.session_id = session_id.to_string();
        let assurance = deps.assess_session(&current, true).await.unwrap();
        assert_eq!(assurance.admin_entry, Some(entry), "{session_id}");
    }
}

#[tokio::test]
async fn a_record_that_cannot_be_read_leaves_the_session_unjudged() {
    // (o) The routes answer `Unavailable` with 503.
    let mut current = session(&[(Passkey, 0)]);
    let now = OffsetDateTime::now_utc();
    current.authenticated_at = Some(now);
    current.authentication_methods[0].completed_at = Some(now);
    for (totp_change_fails, permit_record_fails, is_admin, judged) in [
        (false, false, true, true),
        (true, false, false, false),
        (false, true, true, false),
    ] {
        let deps = Deps(FailingRecords {
            totp_change_fails,
            permit_record_fails,
        });
        let result = deps.assess_session(&current, is_admin).await;
        match result {
            Ok(_) => assert!(judged),
            Err(error) => {
                assert!(!judged);
                assert_eq!(error, AssuranceError::Unavailable);
            }
        }
    }
}
