//! Values and ports behind the authentication settings of an identity. The contract is
//! `docs/auth-settings.md`.
//!
//! * [`PasskeyCredentialReader`] reads the passkeys the identity has now.
//! * [`TotpRegistrationReader`] reads when the authenticator app was registered.
//! * [`SecondStepRemover`] removes a second step of an identity.
//! * [`PasskeyNameRepository`] keeps the names the user gave them; the identity provider has no
//!   place for one.
//! * [`IdentityAdminJudge`] answers whether an identity is an instance admin for a caller that has
//!   no access token.
//! * [`FirstRegistrationRepository`] keeps the records of first registrations.
//! * [`SecurityFreeze`] answers whether the settings of an identity are frozen.

use crate::database::{Connection, DatabaseConnection, DependOnDatabaseConnection};
use crate::login_consent::UpstreamError;
use crate::KernelError;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD};
use base64::engine::DecodePaddingMode;
use base64::Engine;
use std::future::Future;
use time::OffsetDateTime;

/// Longest WebAuthn credential id.
const CREDENTIAL_ID_MAX_BYTES: usize = 1023;
const NAME_MAX_CHARS: usize = 64;

const BASE64URL_ANY_PADDING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// A WebAuthn credential id in its one written form: unpadded base64url.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PasskeyCredentialId(String);

impl PasskeyCredentialId {
    /// `None` unless the id has 1 to 1023 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        (1..=CREDENTIAL_ID_MAX_BYTES)
            .contains(&bytes.len())
            .then(|| Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Reads base64url, padded or not.
    pub fn parse(value: &str) -> Option<Self> {
        Self::from_bytes(&BASE64URL_ANY_PADDING.decode(value).ok()?)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The name a user gave a passkey: 1 to 64 characters without surrounding white space and without
/// control characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyName(String);

impl PasskeyName {
    pub fn parse(value: &str) -> Option<Self> {
        let name = value.trim();
        let valid = (1..=NAME_MAX_CHARS).contains(&name.chars().count())
            && !name.chars().any(char::is_control);
        valid.then(|| Self(name.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One passkey the identity has now, as the identity provider describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCredential {
    pub id: PasskeyCredentialId,
    pub display_name: Option<String>,
    pub added_at: Option<OffsetDateTime>,
}

pub trait PasskeyCredentialReader: Send + Sync + 'static {
    fn read_passkeys(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<Vec<PasskeyCredential>, UpstreamError>> + Send;
}

pub trait TotpRegistrationReader: Send + Sync + 'static {
    /// `None` without an authenticator app, and when the identity provider has no date for it. The
    /// secret of the app is not asked for.
    fn totp_registered_at(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, UpstreamError>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondStepCredential {
    LookupSecret,
    Totp,
}

impl SecondStepCredential {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LookupSecret => "lookup_secret",
            Self::Totp => "totp",
        }
    }
}

pub trait SecondStepRemover: Send + Sync + 'static {
    /// A credential the identity does not have counts as removed. An unknown identity is an error.
    fn remove_second_step(
        &self,
        identity_id: &str,
        credential: SecondStepCredential,
    ) -> impl Future<Output = Result<(), UpstreamError>> + Send;
}

pub trait PasskeyNameRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// Stores the name, replacing the one of the same identity and credential.
    fn upsert(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        credential_id: &PasskeyCredentialId,
        name: &PasskeyName,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// `(credential_id, name)` of every stored name of the identity.
    fn find_by_identity(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
    ) -> impl Future<Output = error_stack::Result<Vec<(String, String)>, KernelError>> + Send;
}

pub trait IdentityAdminJudge: Send + Sync + 'static {
    fn is_admin(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;
}

/// What a first registration registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRegistrationMethod {
    Passkey,
    Totp,
}

impl FirstRegistrationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Totp => "totp",
        }
    }
}

/// A first registration that was allowed and that the identity provider has not persisted yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingFirstRegistration<'a> {
    pub identity_id: &'a str,
    pub session_id: &'a str,
    /// The settings flow that submits the credential.
    pub flow_id: &'a str,
    pub method: FirstRegistrationMethod,
    /// Whether the identity was an instance admin when it was allowed.
    pub as_admin: bool,
    pub expires_at: OffsetDateTime,
}

/// Which registered first registrations a caller asks for. Each use has its own rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRegistrationUse {
    /// Admission to the admin screens: the ones made as an admin, whatever was registered.
    AdminEntry,
    /// The ones that registered this method, whoever made them.
    Method(FirstRegistrationMethod),
}

pub trait FirstRegistrationRepository: Sync + Send + 'static {
    type Connection: Connection;

    /// Stores the pending registration, replacing the one of the same identity, session and flow,
    /// and removes the expired rows of the identity.
    fn insert_pending(
        &self,
        executor: &mut Self::Connection,
        pending: &PendingFirstRegistration<'_>,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Marks the pending row of exactly this identity, session, flow and method as registered.
    /// `false` when there is none.
    fn mark_registered(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        session_id: &str,
        flow_id: &str,
        method: FirstRegistrationMethod,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Whether the session has a registered row of this use that has not expired at `now`.
    fn is_registered(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
        session_id: &str,
        usage: FirstRegistrationUse,
        now: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;

    /// Removes every row of the identity, of all its sessions.
    fn delete_by_identity(
        &self,
        executor: &mut Self::Connection,
        identity_id: &str,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;
}

pub trait SecurityFreeze: Send + Sync + 'static {
    /// The end of the latest freeze of the identity, which may be in the past.
    fn frozen_until(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = error_stack::Result<Option<OffsetDateTime>, KernelError>> + Send;
}

pub trait DependOnFirstRegistrationRepository: Sync + Send + DependOnDatabaseConnection {
    type FirstRegistrationRepository: FirstRegistrationRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn first_registration_repository(&self) -> &Self::FirstRegistrationRepository;
}

pub trait DependOnSecurityFreeze: Send + Sync {
    type SecurityFreeze: SecurityFreeze;
    fn security_freeze(&self) -> &Self::SecurityFreeze;
}

pub trait DependOnPasskeyCredentialReader: Send + Sync {
    type PasskeyCredentialReader: PasskeyCredentialReader;
    fn passkey_credential_reader(&self) -> &Self::PasskeyCredentialReader;
}

pub trait DependOnTotpRegistrationReader: Send + Sync {
    type TotpRegistrationReader: TotpRegistrationReader;
    fn totp_registration_reader(&self) -> &Self::TotpRegistrationReader;
}

pub trait DependOnSecondStepRemover: Send + Sync {
    type SecondStepRemover: SecondStepRemover;
    fn second_step_remover(&self) -> &Self::SecondStepRemover;
}

pub trait DependOnPasskeyNameRepository: Sync + Send + DependOnDatabaseConnection {
    type PasskeyNameRepository: PasskeyNameRepository<
        Connection = <Self::DatabaseConnection as DatabaseConnection>::Connection,
    >;

    fn passkey_name_repository(&self) -> &Self::PasskeyNameRepository;
}

pub trait DependOnIdentityAdminJudge: Send + Sync {
    type IdentityAdminJudge: IdentityAdminJudge;
    fn identity_admin_judge(&self) -> &Self::IdentityAdminJudge;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_id_has_one_written_form() {
        let bytes = [0xfb, 0xff, 0x32];
        let id = PasskeyCredentialId::from_bytes(&bytes).unwrap();
        assert_eq!(id.as_str(), "-_8y");
        assert_eq!(PasskeyCredentialId::parse("-_8y"), Some(id));
        assert_eq!(
            PasskeyCredentialId::parse("AQ=="),
            PasskeyCredentialId::parse("AQ")
        );
        assert_eq!(PasskeyCredentialId::parse("AQ").unwrap().as_str(), "AQ");
        for refused in ["", "+/8y", "a b", "AQ!", "A"] {
            assert_eq!(PasskeyCredentialId::parse(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_credential_id_has_1_to_1023_bytes() {
        assert!(PasskeyCredentialId::from_bytes(&[]).is_none());
        assert!(PasskeyCredentialId::from_bytes(&[1; 1023]).is_some());
        assert!(PasskeyCredentialId::from_bytes(&[1; 1024]).is_none());
        assert!(PasskeyCredentialId::parse(&URL_SAFE_NO_PAD.encode([1; 1024])).is_none());
    }

    #[test]
    fn a_name_is_trimmed_and_counted_in_characters() {
        assert_eq!(
            PasskeyName::parse("  iPhone \n").unwrap().as_str(),
            "iPhone"
        );
        assert!(PasskeyName::parse(&"あ".repeat(64)).is_some());
        for refused in [
            String::new(),
            " \u{3000} ".into(),
            "あ".repeat(65),
            "a\u{7}b".into(),
        ] {
            assert_eq!(PasskeyName::parse(&refused), None, "{refused:?}");
        }
    }
}
