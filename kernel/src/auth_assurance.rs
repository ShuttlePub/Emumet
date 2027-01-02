//! Authentication assurance (E5): the types and ports from which `application::service::auth_assurance`
//! decides whether a login is complete, whether a second step is still pending, whether an admin may
//! enter and until when the identity counts as recently verified. The contract is
//! `docs/auth-assurance.md`.
//!
//! * [`AssuranceSessionReader`] reads the browser's identity session with its authentication history.
//! * [`IdentityCredentialReader`] reads which credentials the identity has now.
//! * [`RegisteredIdentifierLookup`] answers whether an identity already uses an address.
//! * [`AssuranceRecords`] reads Emumet's own records about an identity (first registration made as
//!   an admin, TOTP change in progress). [`NoAssuranceRecords`] stands for a caller without them.

use crate::login_consent::UpstreamError;
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

/// One method of the identity session's authentication history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationMethod {
    Code,
    Passkey,
    Totp,
    LookupSecret,
    /// A method Emumet does not offer. A history containing one cannot be judged.
    Unknown,
}

impl AuthenticationMethod {
    pub fn parse(method: &str) -> Self {
        match method {
            "code" => Self::Code,
            "passkey" => Self::Passkey,
            "totp" => Self::Totp,
            "lookup_secret" => Self::LookupSecret,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationRecord {
    pub method: AuthenticationMethod,
    pub completed_at: Option<OffsetDateTime>,
}

/// The identity session of a browser as the identity provider describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssuranceSession {
    pub session_id: String,
    pub identity_id: String,
    pub email: Option<String>,
    pub active: bool,
    pub authenticated_at: Option<OffsetDateTime>,
    pub authentication_methods: Vec<AuthenticationRecord>,
}

/// The credentials an identity has now (not the ones its session once used).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityCredentials {
    pub has_passkey: bool,
    pub has_totp: bool,
    /// `None` without recovery codes; `Some(0)` when every code has been used.
    pub unused_lookup_codes: Option<u32>,
}

/// Whether the session holds a valid record of a first registration it made as an admin, which
/// admits it to the admin screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminEntryRecord {
    Absent,
    Valid,
}

/// Whether the identity is in the middle of replacing its authenticator app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpChange {
    None,
    InProgress,
}

pub trait AssuranceSessionReader: Send + Sync + 'static {
    /// `session_cookie` is the single `name=value` identity session cookie; nothing else is sent.
    /// `Ok(None)` means the provider does not know the session.
    fn read_session(
        &self,
        session_cookie: &str,
    ) -> impl Future<Output = Result<Option<AssuranceSession>, UpstreamError>> + Send;
}

pub trait IdentityCredentialReader: Send + Sync + 'static {
    fn read_credentials(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<IdentityCredentials, UpstreamError>> + Send;
}

pub trait RegisteredIdentifierLookup: Send + Sync + 'static {
    /// Exact match of a credentials identifier (the normalized e-mail address).
    fn is_registered(
        &self,
        identifier: &str,
    ) -> impl Future<Output = Result<bool, UpstreamError>> + Send;
}

pub trait AssuranceRecords: Send + Sync + 'static {
    fn permit_record(
        &self,
        identity_id: &str,
        session_id: &str,
    ) -> impl Future<Output = error_stack::Result<AdminEntryRecord, KernelError>> + Send;

    fn totp_change(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = error_stack::Result<TotpChange, KernelError>> + Send;
}

/// No records: no admin registered anything first and no TOTP change is in progress.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAssuranceRecords;

impl AssuranceRecords for NoAssuranceRecords {
    async fn permit_record(
        &self,
        _identity_id: &str,
        _session_id: &str,
    ) -> error_stack::Result<AdminEntryRecord, KernelError> {
        Ok(AdminEntryRecord::Absent)
    }

    async fn totp_change(
        &self,
        _identity_id: &str,
    ) -> error_stack::Result<TotpChange, KernelError> {
        Ok(TotpChange::None)
    }
}

/// How long after `authenticated_at` an identity counts as recently verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReauthWindow(time::Duration);

impl ReauthWindow {
    pub const DEFAULT_SECS: u64 = 900;

    /// Only test stacks shorten the window: anything outside `1..=900` seconds is `None`.
    pub fn from_secs(secs: u64) -> Option<Self> {
        (1..=Self::DEFAULT_SECS)
            .contains(&secs)
            .then(|| Self(time::Duration::seconds(secs as i64)))
    }

    pub fn duration(&self) -> time::Duration {
        self.0
    }
}

impl Default for ReauthWindow {
    fn default() -> Self {
        Self(time::Duration::seconds(Self::DEFAULT_SECS as i64))
    }
}

pub trait DependOnAssuranceSessionReader: Send + Sync {
    type AssuranceSessionReader: AssuranceSessionReader;
    fn assurance_session_reader(&self) -> &Self::AssuranceSessionReader;
}

pub trait DependOnIdentityCredentialReader: Send + Sync {
    type IdentityCredentialReader: IdentityCredentialReader;
    fn identity_credential_reader(&self) -> &Self::IdentityCredentialReader;
}

pub trait DependOnRegisteredIdentifierLookup: Send + Sync {
    type RegisteredIdentifierLookup: RegisteredIdentifierLookup;
    fn registered_identifier_lookup(&self) -> &Self::RegisteredIdentifierLookup;
}

pub trait DependOnAssuranceRecords: Send + Sync {
    type AssuranceRecords: AssuranceRecords;
    fn assurance_records(&self) -> &Self::AssuranceRecords;
}

pub trait DependOnReauthWindow: Send + Sync {
    fn reauth_window(&self) -> ReauthWindow;
}
