//! Authentication assurance (E5). [`evaluate_assurance`] is the only place that reads the identity
//! session's authentication history; every caller (the two assurance routes, the admin guard and the
//! OAuth2 login) uses its result. The contract is `docs/auth-assurance.md`.
//!
//! Anything that cannot be judged is [`Indeterminate`] and never counts as satisfied.

#[cfg(test)]
mod tests;

use kernel::interfaces::auth_assurance::{
    AdminEntryRecord, AssuranceRecords, AssuranceSession, AssuranceSessionReader,
    AuthenticationMethod, DependOnAssuranceRecords, DependOnAssuranceSessionReader,
    DependOnIdentityCredentialReader, DependOnReauthWindow, IdentityCredentialReader,
    IdentityCredentials, ReauthWindow, TotpChange,
};
use std::future::Future;
use time::{Duration, OffsetDateTime};

/// A second step counts together with the mailed code only this long after the code.
pub const CHAIN_GAP: Duration = Duration::seconds(900);
/// The latest record of the history must be this close to `authenticated_at`.
const LATEST_RECORD_SKEW: Duration = Duration::seconds(1);
/// An `authenticated_at` further in the future than this cannot be trusted.
const CLOCK_TOLERANCE: Duration = Duration::seconds(60);

const SESSION_COOKIE_PREFIX: &str = "ory_kratos_session=";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStepMethod {
    Totp,
    LookupSecret,
}

impl SecondStepMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::LookupSecret => "lookup_secret",
        }
    }
}

/// How the identity can verify itself again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReauthMethod {
    Passkey,
    CodeSecondStep,
    Code,
}

impl ReauthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::CodeSecondStep => "code_second_step",
            Self::Code => "code",
        }
    }
}

/// What the admin screens do with an admin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEntry {
    Enter,
    Setup,
    Reauth,
    Unavailable,
}

impl AdminEntry {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enter => "enter",
            Self::Setup => "setup",
            Self::Reauth => "reauth",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Where a login that passed its first step goes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginNext {
    Authorize,
    SecondStep,
    Unavailable,
    Restart,
}

impl LoginNext {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::SecondStep => "second_step",
            Self::Unavailable => "unavailable",
            Self::Restart => "restart",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assurance {
    pub second_step_configured: bool,
    pub second_step_methods: Vec<SecondStepMethod>,
    pub has_passkey: bool,
    pub login_satisfied: bool,
    pub strong_satisfied: bool,
    pub second_step_pending: bool,
    pub second_step_unavailable: bool,
    /// Recently verified while the current time is before this; `None` when not verified at all.
    pub verified_until: Option<OffsetDateTime>,
    pub reauth_methods: Vec<ReauthMethod>,
    /// `None` for anyone but an admin.
    pub admin_entry: Option<AdminEntry>,
    pub recovery_codes_left: Option<u32>,
}

impl Assurance {
    pub fn login_next(&self) -> LoginNext {
        if self.login_satisfied {
            LoginNext::Authorize
        } else if self.second_step_pending {
            LoginNext::SecondStep
        } else if self.second_step_unavailable {
            LoginNext::Unavailable
        } else {
            LoginNext::Restart
        }
    }

    pub fn verified_at(&self, now: OffsetDateTime) -> bool {
        self.verified_until.is_some_and(|until| now < until)
    }
}

/// The history, the clock or an input does not allow a judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Indeterminate;

pub struct AssuranceInput<'a> {
    pub session: &'a AssuranceSession,
    pub credentials: IdentityCredentials,
    pub is_admin: bool,
    pub admin_entry_record: AdminEntryRecord,
    pub totp_change: TotpChange,
    pub now: OffsetDateTime,
    pub window: ReauthWindow,
}

/// The methods that led to the session's current `authenticated_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    Code,
    Passkey,
    CodeAndSecondStep,
    /// A second step too long after its code: judged, but satisfying nothing.
    SecondStepOnly,
}

struct Latest {
    chain: Chain,
    method: AuthenticationMethod,
    completed_at: OffsetDateTime,
    authenticated_at: OffsetDateTime,
}

fn chain_of(session: &AssuranceSession, now: OffsetDateTime) -> Result<Latest, Indeterminate> {
    use AuthenticationMethod::{Code, LookupSecret, Passkey, Totp, Unknown};

    if !session.active {
        return Err(Indeterminate);
    }
    let authenticated_at = session.authenticated_at.ok_or(Indeterminate)?;
    if authenticated_at - now > CLOCK_TOLERANCE {
        return Err(Indeterminate);
    }
    let mut records = Vec::with_capacity(session.authentication_methods.len());
    for record in &session.authentication_methods {
        if record.method == Unknown {
            return Err(Indeterminate);
        }
        let completed_at = record.completed_at.ok_or(Indeterminate)?;
        if completed_at <= authenticated_at {
            records.push((completed_at, record.method));
        }
    }
    records.sort_by_key(|(completed_at, _)| *completed_at);
    let (completed_at, method) = *records.last().ok_or(Indeterminate)?;
    if authenticated_at - completed_at > LATEST_RECORD_SKEW {
        return Err(Indeterminate);
    }
    let chain = match method {
        Code => Chain::Code,
        Passkey => Chain::Passkey,
        Totp | LookupSecret => {
            let (first_at, first) = records
                .iter()
                .rev()
                .find(|(_, method)| matches!(method, Code | Passkey))
                .copied()
                .ok_or(Indeterminate)?;
            match first {
                Passkey => Chain::Passkey,
                _ if completed_at - first_at <= CHAIN_GAP => Chain::CodeAndSecondStep,
                _ => Chain::SecondStepOnly,
            }
        }
        Unknown => return Err(Indeterminate),
    };
    Ok(Latest {
        chain,
        method,
        completed_at,
        authenticated_at,
    })
}

pub fn evaluate_assurance(input: AssuranceInput<'_>) -> Result<Assurance, Indeterminate> {
    let latest = chain_of(input.session, input.now)?;
    let credentials = input.credentials;

    let second_step_configured = credentials.has_totp
        || credentials.unused_lookup_codes.is_some()
        || input.totp_change == TotpChange::InProgress;
    let mut second_step_methods = Vec::new();
    if credentials.has_totp {
        second_step_methods.push(SecondStepMethod::Totp);
    }
    if credentials
        .unused_lookup_codes
        .is_some_and(|unused| unused > 0)
    {
        second_step_methods.push(SecondStepMethod::LookupSecret);
    }

    let strong_satisfied = matches!(latest.chain, Chain::Passkey | Chain::CodeAndSecondStep);
    let login_satisfied =
        strong_satisfied || (!second_step_configured && latest.chain == Chain::Code);
    let second_step_pending = latest.method == AuthenticationMethod::Code
        && second_step_configured
        && !second_step_methods.is_empty()
        && input.now - latest.completed_at <= CHAIN_GAP;
    let second_step_unavailable = second_step_configured && second_step_methods.is_empty();

    // Not `login_satisfied`: without a second step only the first step alone verifies, so a history
    // that still holds a removed second step does not.
    let verified = if input.is_admin || second_step_configured {
        strong_satisfied
    } else {
        matches!(latest.chain, Chain::Code | Chain::Passkey)
    };
    let verified_until = verified.then(|| latest.authenticated_at + input.window.duration());

    let mut reauth_methods = Vec::new();
    if credentials.has_passkey {
        reauth_methods.push(ReauthMethod::Passkey);
    }
    if !second_step_methods.is_empty() {
        reauth_methods.push(ReauthMethod::CodeSecondStep);
    }
    if !input.is_admin && !second_step_configured {
        reauth_methods.push(ReauthMethod::Code);
    }

    let admin_entry = input.is_admin.then(|| {
        let permitted = input.admin_entry_record == AdminEntryRecord::Valid;
        // Without any credential nothing else counts: an admin who removed the last one sets up
        // again even though the session history still looks strong.
        if !credentials.has_passkey && !second_step_configured {
            AdminEntry::Setup
        } else if strong_satisfied || permitted {
            AdminEntry::Enter
        } else if !reauth_methods.is_empty() {
            AdminEntry::Reauth
        } else {
            AdminEntry::Unavailable
        }
    });

    Ok(Assurance {
        second_step_configured,
        second_step_methods,
        has_passkey: credentials.has_passkey,
        login_satisfied,
        strong_satisfied,
        second_step_pending,
        second_step_unavailable,
        verified_until,
        reauth_methods,
        admin_entry,
        recovery_codes_left: credentials.unused_lookup_codes,
    })
}

/// The one identity session cookie among all cookies of a request. Several of them are refused
/// because it is not known which one the browser means.
pub fn single_session_cookie(cookie_header: &str) -> Option<&str> {
    let mut found = cookie_header
        .split(';')
        .map(str::trim)
        .filter(|cookie| cookie.starts_with(SESSION_COOKIE_PREFIX));
    let cookie = found.next()?;
    found.next().is_none().then_some(cookie)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssuranceError {
    /// No single, known and active identity session.
    NoSession,
    /// The identity session belongs to another identity than the access token.
    SubjectMismatch,
    /// An upstream or a record could not be read, or the history cannot be judged.
    Unavailable,
}

pub trait AssuranceDeps:
    'static
    + Sync
    + Send
    + DependOnAssuranceSessionReader
    + DependOnIdentityCredentialReader
    + DependOnAssuranceRecords
    + DependOnReauthWindow
{
}

impl<T> AssuranceDeps for T where
    T: 'static
        + Sync
        + Send
        + DependOnAssuranceSessionReader
        + DependOnIdentityCredentialReader
        + DependOnAssuranceRecords
        + DependOnReauthWindow
{
}

/// Reads the other inputs of a session and judges it.
pub(crate) async fn assess<T: AssuranceDeps + ?Sized>(
    deps: &T,
    session: &AssuranceSession,
    is_admin: bool,
) -> Result<Assurance, Indeterminate> {
    let identity_id = session.identity_id.as_str();
    let credentials = deps
        .identity_credential_reader()
        .read_credentials(identity_id)
        .await
        .map_err(|error| {
            tracing::error!("Reading the identity's credentials failed: {error}");
            Indeterminate
        })?;
    let records = deps.assurance_records();
    let records_failed = |_| {
        tracing::error!("Reading the assurance records failed");
        Indeterminate
    };
    let totp_change = records
        .totp_change(identity_id)
        .await
        .map_err(records_failed)?;
    let admin_entry_record = if is_admin {
        records
            .permit_record(identity_id, &session.session_id)
            .await
            .map_err(records_failed)?
    } else {
        AdminEntryRecord::Absent
    };
    evaluate_assurance(AssuranceInput {
        session,
        credentials,
        is_admin,
        admin_entry_record,
        totp_change,
        now: OffsetDateTime::now_utc(),
        window: deps.reauth_window(),
    })
}

pub trait AuthAssuranceUseCase: AssuranceDeps {
    /// The active identity session of the request's `Cookie` headers.
    fn assurance_session(
        &self,
        cookie_header: &str,
    ) -> impl Future<Output = Result<AssuranceSession, AssuranceError>> + Send {
        async move {
            let cookie = single_session_cookie(cookie_header).ok_or(AssuranceError::NoSession)?;
            let session = self
                .assurance_session_reader()
                .read_session(cookie)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity session failed: {error}");
                    AssuranceError::Unavailable
                })?;
            session
                .filter(|session| session.active)
                .ok_or(AssuranceError::NoSession)
        }
    }

    fn assess_session(
        &self,
        session: &AssuranceSession,
        is_admin: bool,
    ) -> impl Future<Output = Result<Assurance, AssuranceError>> + Send {
        async move {
            assess(self, session, is_admin)
                .await
                .map_err(|Indeterminate| AssuranceError::Unavailable)
        }
    }
}

impl<T: AssuranceDeps> AuthAssuranceUseCase for T {}
