//! The lifecycle state shared by Profile and instance signing keys (K2-01, E1-0 section 1.1).
//!
//! A key is in exactly one state, decided from the first column that is set, top to bottom:
//! revoked, retired, active, published, prepared. A key whose ciphertext cannot be decrypted carries
//! a mark ([`UndecryptableReason`]) and never signs.

use crate::KernelError;
use error_stack::Report;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// The signature scheme of the keys that exist today (RSA PKCS#1 v1.5 with SHA-256, as used by HTTP
/// signatures). A key owner has at most one active and one not yet active key per scheme.
pub const DEFAULT_KEY_SCHEME: &str = "rsa-sha256";

/// The random, URL-safe part of a Profile key id (`{actor}#key-{opaque}`, E1-P U-5): 22 characters of
/// the nanoid alphabet (132 bits). It carries no meaning, so a key id never reveals an order or a count.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyOpaque(String);

impl KeyOpaque {
    pub fn generate() -> Self {
        Self(nanoid::nanoid!(22))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Accepts a stored or planned value: 16 to 64 characters of `A-Za-z0-9_-`.
    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        let valid = (16..=64).contains(&raw.len())
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if valid {
            Ok(Self(raw.to_string()))
        } else {
            Err(Report::new(KernelError::Validation)
                .attach_printable("A key opaque is 16 to 64 URL-safe characters"))
        }
    }
}

impl std::fmt::Display for KeyOpaque {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifier of a master key password version (`master_key_versions.id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct MasterKeyVersionId(i64);

impl MasterKeyVersionId {
    pub const fn new(id: i64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> i64 {
        self.0
    }
}

impl std::fmt::Display for MasterKeyVersionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UndecryptableReason {
    /// The ciphertext does not authenticate under the version it is written under.
    Aead,
    /// The version it is written under was declared lost.
    VersionLost,
}

impl UndecryptableReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aead => "aead",
            Self::VersionLost => "version_lost",
        }
    }

    pub fn parse(raw: &str) -> error_stack::Result<Self, KernelError> {
        match raw {
            "aead" => Ok(Self::Aead),
            "version_lost" => Ok(Self::VersionLost),
            other => Err(Report::new(KernelError::Internal)
                .attach_printable(format!("Unknown undecryptable reason: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    Prepared,
    Published,
    Active,
    Retired,
    Revoked,
}

impl KeyState {
    /// Only an active key signs.
    pub const fn signs(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Active, retired and published keys appear in an actor document; prepared and revoked ones do
    /// not.
    pub const fn is_published(self) -> bool {
        matches!(self, Self::Published | Self::Active | Self::Retired)
    }
}

/// Lifecycle columns of a signing key row. `retired_at` and `revoked_at` stay on the entities
/// themselves; [`KeyLifecycle::state`] takes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLifecycle {
    pub scheme: String,
    pub published_at: Option<OffsetDateTime>,
    pub activated_at: Option<OffsetDateTime>,
    pub revoke_after: Option<OffsetDateTime>,
    pub erased_at: Option<OffsetDateTime>,
    /// The master key password version the ciphertext is written under.
    pub pw_version: Option<MasterKeyVersionId>,
    pub undecryptable: Option<(OffsetDateTime, UndecryptableReason)>,
}

impl KeyLifecycle {
    /// A key that is created active, written under `pw_version` (the initial key of an owner).
    pub fn new_active(now: OffsetDateTime, pw_version: MasterKeyVersionId) -> Self {
        Self {
            scheme: DEFAULT_KEY_SCHEME.to_string(),
            published_at: None,
            activated_at: Some(now),
            revoke_after: None,
            erased_at: None,
            pw_version: Some(pw_version),
            undecryptable: None,
        }
    }

    /// A key that is only prepared: written under `pw_version`, not published and not signing.
    pub fn new_prepared(pw_version: MasterKeyVersionId) -> Self {
        Self {
            scheme: DEFAULT_KEY_SCHEME.to_string(),
            published_at: None,
            activated_at: None,
            revoke_after: None,
            erased_at: None,
            pw_version: Some(pw_version),
            undecryptable: None,
        }
    }

    pub fn state(
        &self,
        retired_at: Option<OffsetDateTime>,
        revoked_at: Option<OffsetDateTime>,
    ) -> KeyState {
        if revoked_at.is_some() {
            KeyState::Revoked
        } else if retired_at.is_some() {
            KeyState::Retired
        } else if self.activated_at.is_some() {
            KeyState::Active
        } else if self.published_at.is_some() {
            KeyState::Published
        } else {
            KeyState::Prepared
        }
    }

    pub fn is_marked(&self) -> bool {
        self.undecryptable.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lifecycle() -> KeyLifecycle {
        KeyLifecycle::new_active(OffsetDateTime::UNIX_EPOCH, MasterKeyVersionId::new(1))
    }

    #[test]
    fn the_first_set_column_decides_the_state() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let mut key = lifecycle();
        assert_eq!(key.state(None, None), KeyState::Active);
        assert_eq!(key.state(None, Some(now)), KeyState::Revoked);
        assert_eq!(key.state(Some(now), None), KeyState::Retired);
        assert_eq!(key.state(Some(now), Some(now)), KeyState::Revoked);
        key.activated_at = None;
        assert_eq!(key.state(None, None), KeyState::Prepared);
        key.published_at = Some(now);
        assert_eq!(key.state(None, None), KeyState::Published);
    }

    #[test]
    fn only_an_active_key_signs_and_prepared_and_revoked_keys_are_not_published() {
        assert!(KeyState::Active.signs());
        for state in [
            KeyState::Prepared,
            KeyState::Published,
            KeyState::Retired,
            KeyState::Revoked,
        ] {
            assert!(!state.signs());
        }
        assert!(KeyState::Retired.is_published());
        assert!(KeyState::Published.is_published());
        assert!(!KeyState::Prepared.is_published());
        assert!(!KeyState::Revoked.is_published());
    }

    #[test]
    fn undecryptable_reasons_round_trip() {
        for reason in [UndecryptableReason::Aead, UndecryptableReason::VersionLost] {
            assert_eq!(UndecryptableReason::parse(reason.as_str()).unwrap(), reason);
        }
        assert!(UndecryptableReason::parse("other").is_err());
    }
}
