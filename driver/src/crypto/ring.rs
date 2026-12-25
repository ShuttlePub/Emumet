//! The master key password ring (E1-P F1/F2): the `current` and `next` password slots, matched to
//! the registered versions by fingerprint.
//!
//! A version is identified by `Argon2id(password, version salt)` (32 bytes), never by the file the
//! password was read from, so two processes whose files differ in name or slot agree on the version
//! as long as the password is the same. Every match is remembered per `(SHA-256 of the password,
//! version id)`: a password is hashed against a version once per process, not on every refresh.

use argon2::Argon2;
use error_stack::Report;
use kernel::interfaces::crypto::{MasterKeyRing, RingObservation};
use kernel::interfaces::repository::{MasterKeyVersion, MasterKeyVersionState};
use kernel::prelude::entity::MasterKeyVersionId;
use kernel::KernelError;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use super::encryption::Argon2Params;

const SECRETS_PATH: &str = "/run/secrets/master-key-password";
const FALLBACK_PATH: &str = "./master-key-password";
const NEXT_SUFFIX: &str = ".next";

/// Where a slot's password comes from.
#[derive(Clone)]
enum SlotSource {
    /// Files tried in order; the first that exists decides.
    Files(Vec<String>),
    /// A fixed value (tests and tools); `None` is an absent slot.
    Fixed(Option<Vec<u8>>),
}

/// The result of reading one slot.
enum SlotRead {
    Usable(Zeroizing<Vec<u8>>),
    Absent,
    /// Present but not usable (wrong permissions, empty, unreadable).
    Unusable,
}

impl SlotSource {
    fn read(&self) -> SlotRead {
        match self {
            Self::Fixed(Some(password)) if !password.is_empty() => {
                SlotRead::Usable(Zeroizing::new(password.clone()))
            }
            Self::Fixed(Some(_)) => SlotRead::Unusable,
            Self::Fixed(None) => SlotRead::Absent,
            Self::Files(paths) => {
                for path in paths {
                    match std::fs::read(path) {
                        Ok(password) => {
                            return if password.is_empty() || !permissions_ok(path) {
                                SlotRead::Unusable
                            } else {
                                SlotRead::Usable(Zeroizing::new(password))
                            };
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(_) => return SlotRead::Unusable,
                    }
                }
                SlotRead::Absent
            }
        }
    }
}

#[cfg(unix)]
fn permissions_ok(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o077 == 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn permissions_ok(_path: &str) -> bool {
    true
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Default)]
struct Visible {
    passwords: HashMap<MasterKeyVersionId, Zeroizing<Vec<u8>>>,
}

pub struct PasswordRing {
    current: Mutex<SlotSource>,
    next: Mutex<SlotSource>,
    params: Argon2Params,
    visible: RwLock<Visible>,
    /// `(SHA-256 of the password, version id)` -> whether the fingerprint matched.
    matches: Mutex<HashMap<([u8; 32], i64), bool>>,
}

impl PasswordRing {
    /// The production ring: `current` is `/run/secrets/master-key-password` or
    /// `./master-key-password`; `next` is the same name plus `.next`.
    pub fn from_default_files() -> Self {
        Self::with_paths(SECRETS_PATH, FALLBACK_PATH)
    }

    pub fn with_paths(secrets_path: impl AsRef<str>, fallback_path: impl AsRef<str>) -> Self {
        let (secrets, fallback) = (secrets_path.as_ref(), fallback_path.as_ref());
        Self::new(
            SlotSource::Files(vec![secrets.to_string(), fallback.to_string()]),
            SlotSource::Files(vec![
                format!("{secrets}{NEXT_SUFFIX}"),
                format!("{fallback}{NEXT_SUFFIX}"),
            ]),
            Argon2Params::default(),
        )
    }

    /// A ring over fixed passwords, with cheap fingerprint parameters. For tests and tools.
    pub fn fixed(current: impl Into<Vec<u8>>) -> Self {
        Self::new(
            SlotSource::Fixed(Some(current.into())),
            SlotSource::Fixed(None),
            Argon2Params {
                memory_cost: 64,
                time_cost: 1,
                parallelism: 1,
            },
        )
    }

    fn new(current: SlotSource, next: SlotSource, params: Argon2Params) -> Self {
        Self {
            current: Mutex::new(current),
            next: Mutex::new(next),
            params,
            visible: RwLock::new(Visible::default()),
            matches: Mutex::new(HashMap::new()),
        }
    }

    /// Replaces the `current` slot of a fixed ring.
    pub fn set_current(&self, password: Option<Vec<u8>>) {
        *self.current.lock().unwrap() = SlotSource::Fixed(password);
    }

    /// Replaces the `next` slot of a fixed ring.
    pub fn set_next(&self, password: Option<Vec<u8>>) {
        *self.next.lock().unwrap() = SlotSource::Fixed(password);
    }

    fn argon2(&self) -> Result<Argon2<'static>, Report<KernelError>> {
        let params = argon2::Params::new(
            self.params.memory_cost,
            self.params.time_cost,
            self.params.parallelism,
            Some(32),
        )
        .map_err(|e| {
            Report::new(KernelError::Internal)
                .attach_printable(format!("Invalid Argon2 parameters: {e}"))
        })?;
        Ok(Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        ))
    }
}

impl MasterKeyRing for PasswordRing {
    fn password_for(&self, version: MasterKeyVersionId) -> Option<Zeroizing<Vec<u8>>> {
        self.visible
            .read()
            .unwrap()
            .passwords
            .get(&version)
            .map(|password| Zeroizing::new(password.to_vec()))
    }

    fn visible_versions(&self) -> Vec<MasterKeyVersionId> {
        let mut versions: Vec<_> = self
            .visible
            .read()
            .unwrap()
            .passwords
            .keys()
            .copied()
            .collect();
        versions.sort();
        versions
    }

    fn current_password(&self) -> error_stack::Result<Zeroizing<Vec<u8>>, KernelError> {
        match self.current.lock().unwrap().read() {
            SlotRead::Usable(password) => Ok(password),
            SlotRead::Absent => Err(Report::new(KernelError::Internal)
                .attach_printable("The current master key password file was not found")),
            SlotRead::Unusable => Err(Report::new(KernelError::Internal)
                .attach_printable("The current master key password file is not usable")),
        }
    }

    fn next_matches(&self, candidate: &[u8]) -> Option<bool> {
        match self.next.lock().unwrap().read() {
            SlotRead::Usable(password) => Some(constant_time_eq(&password, candidate)),
            SlotRead::Absent | SlotRead::Unusable => None,
        }
    }

    fn constant_time_eq(&self, a: &[u8], b: &[u8]) -> bool {
        constant_time_eq(a, b)
    }

    fn fingerprint(
        &self,
        password: &[u8],
        salt: &[u8],
    ) -> error_stack::Result<Vec<u8>, KernelError> {
        let mut out = [0u8; 32];
        self.argon2()?
            .hash_password_into(password, salt, &mut out)
            .map_err(|e| {
                Report::new(KernelError::Internal)
                    .attach_printable(format!("Argon2id fingerprint failed: {e}"))
            })?;
        Ok(out.to_vec())
    }

    fn refresh(
        &self,
        versions: &[MasterKeyVersion],
    ) -> error_stack::Result<RingObservation, KernelError> {
        let slots = [
            self.current.lock().unwrap().read(),
            self.next.lock().unwrap().read(),
        ];
        let mut observation = RingObservation {
            current_usable: matches!(slots[0], SlotRead::Usable(_)),
            next_usable: matches!(slots[1], SlotRead::Usable(_)),
            visible: Vec::new(),
        };
        let mut found: HashMap<MasterKeyVersionId, Zeroizing<Vec<u8>>> = HashMap::new();
        for slot in &slots {
            let SlotRead::Usable(password) = slot else {
                continue;
            };
            let digest: [u8; 32] = Sha256::digest(password.as_slice()).into();
            for version in versions {
                if version.state != MasterKeyVersionState::Live {
                    continue;
                }
                let key = (digest, version.id.get());
                let remembered = self.matches.lock().unwrap().get(&key).copied();
                let matched = match remembered {
                    Some(matched) => matched,
                    None => {
                        let fingerprint = self.fingerprint(password, &version.salt)?;
                        let matched = constant_time_eq(&fingerprint, &version.fingerprint);
                        self.matches.lock().unwrap().insert(key, matched);
                        matched
                    }
                };
                if matched {
                    found
                        .entry(version.id)
                        .or_insert_with(|| Zeroizing::new(password.to_vec()));
                }
            }
        }
        let mut visible: Vec<_> = found.keys().copied().collect();
        visible.sort();
        observation.visible = visible;
        self.visible.write().unwrap().passwords = found;
        Ok(observation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(ring: &PasswordRing, id: i64, password: &[u8]) -> MasterKeyVersion {
        let salt = vec![id as u8; 16];
        MasterKeyVersion {
            id: MasterKeyVersionId::new(id),
            fingerprint: ring.fingerprint(password, &salt).unwrap(),
            salt,
            state: MasterKeyVersionState::Live,
        }
    }

    #[test]
    fn a_version_is_visible_through_either_slot_by_fingerprint() {
        let ring = PasswordRing::fixed(b"old".to_vec());
        let versions = vec![version(&ring, 1, b"old"), version(&ring, 2, b"new")];

        let seen = ring.refresh(&versions).unwrap();
        assert_eq!(seen.visible, vec![MasterKeyVersionId::new(1)]);
        assert!(seen.current_usable && !seen.next_usable);

        ring.set_next(Some(b"new".to_vec()));
        let seen = ring.refresh(&versions).unwrap();
        assert_eq!(
            seen.visible,
            vec![MasterKeyVersionId::new(1), MasterKeyVersionId::new(2)]
        );
        assert!(ring.password_for(MasterKeyVersionId::new(2)).is_some());

        // Moving the new password into `current` does not change what is visible.
        ring.set_current(Some(b"new".to_vec()));
        ring.set_next(None);
        let seen = ring.refresh(&versions).unwrap();
        assert_eq!(seen.visible, vec![MasterKeyVersionId::new(2)]);
        assert!(ring.password_for(MasterKeyVersionId::new(1)).is_none());
    }

    #[test]
    fn a_lost_version_is_never_visible() {
        let ring = PasswordRing::fixed(b"old".to_vec());
        let mut lost = version(&ring, 1, b"old");
        lost.state = MasterKeyVersionState::Lost;
        assert!(ring.refresh(&[lost]).unwrap().visible.is_empty());
    }

    #[test]
    fn an_unusable_slot_is_reported_and_does_not_hide_the_other() {
        let ring = PasswordRing::fixed(Vec::<u8>::new());
        ring.set_next(Some(b"new".to_vec()));
        let versions = vec![version(&ring, 1, b"new")];
        let seen = ring.refresh(&versions).unwrap();
        assert!(!seen.current_usable && seen.next_usable);
        assert_eq!(seen.visible, vec![MasterKeyVersionId::new(1)]);
        assert!(ring.current_password().is_err());
    }
}
