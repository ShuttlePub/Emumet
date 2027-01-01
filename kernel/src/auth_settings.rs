//! Values and ports behind the authentication settings of an identity. The contract is
//! `docs/auth-settings.md`.
//!
//! * [`PasskeyCredentialReader`] reads the passkeys the identity has now.
//! * [`PasskeyNameRepository`] keeps the names the user gave them; the identity provider has no
//!   place for one.
//! * [`IdentityAdminJudge`] answers whether an identity is an instance admin for a caller that has
//!   no access token.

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

pub trait DependOnPasskeyCredentialReader: Send + Sync {
    type PasskeyCredentialReader: PasskeyCredentialReader;
    fn passkey_credential_reader(&self) -> &Self::PasskeyCredentialReader;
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
