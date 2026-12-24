//! Profile actor document and WebFinger generation (P1, ADR profile-actor-identity).
//!
//! 1 Profile = 1 actor. The actor id is `{base}/ap/profiles/{profile_nanoid}`, the acct is
//! `username@domain` and the public key is the Profile's own key. These use cases only generate
//! the documents: the routes that serve them are not mounted on the production router before the
//! P4 cutover, and a Profile only becomes an actor once it has both a username and a key.

use crate::dto::activitypub::{GetProfileActorDto, GetProfileWebFingerDto};
use crate::service::profile_owner_status::owner_account_is_active;
use base64::Engine;
use error_stack::Report;
use kernel::activitypub::{
    Actor, ActorImages, ActorUrlBuilder, Multikey, WebFingerLink, WebFingerResponse,
};
use kernel::interfaces::config::DependOnPublicBaseUrl;
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::read_model::{
    DependOnAccountQuery, DependOnProfileQuery, ProfileProjection, ProfileQuery,
};
use kernel::interfaces::repository::{
    DependOnImageRepository, DependOnKeyOpsRepository, DependOnProfileSigningKeyRepository,
    ImageRepository, KeyOpsRepository,
};
use kernel::prelude::entity::{
    ImageId, KeyState, Nanoid, Profile, ProfileSigningKey, ProfileSigningKeyRepository,
    ProfileUsername,
};
use kernel::KernelError;
use std::future::Future;

fn not_an_actor(profile: &ProfileProjection, reason: &str) -> Report<KernelError> {
    Report::new(KernelError::NotFound).attach_printable(format!(
        "Profile {} is not an actor yet: {reason}",
        profile.nanoid().as_ref()
    ))
}

async fn active_key<T>(
    deps: &T,
    executor: &mut <<T as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
    profile: &ProfileProjection,
) -> error_stack::Result<ProfileSigningKey, KernelError>
where
    T: ?Sized + DependOnProfileSigningKeyRepository,
{
    deps.profile_signing_key_repository()
        .find_active_by_profile_id(executor, profile.id())
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| not_an_actor(profile, "no active signing key"))
}

/// The actor document of a Profile, built on the caller's connection (E1-R AD1). Whether the Profile
/// may be published at all (username, owner Account) is not judged here: a route decides that before
/// it calls, and a rotation builds the body of its Update activity inside its own transaction.
///
/// `publicKey` is the active key, or the published new key while a rotation holds the Profile
/// locked. `assertionMethod` (FEP-521a Multikey) lists the retired keys and, while locked, the
/// previous active key. A Profile with no key to put in `publicKey` is not an actor yet.
pub async fn build_profile_actor<T>(
    deps: &T,
    executor: &mut <<T as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection,
    profile: &ProfileProjection,
) -> error_stack::Result<Actor, KernelError>
where
    T: ?Sized + DependOnKeyOpsRepository + DependOnImageRepository + DependOnPublicBaseUrl,
{
    let username = profile
        .username()
        .as_ref()
        .ok_or_else(|| not_an_actor(profile, "no username"))?;
    let (lock, keys) = deps
        .key_ops_repository()
        .profile_actor_keys(executor, profile.id())
        .await?;
    let active = keys.iter().find(|key| key.state() == KeyState::Active);
    let published = keys.iter().find(|key| key.state() == KeyState::Published);
    let (public, previous) = match (lock.is_some(), published, active) {
        (true, Some(published), previous) => (published, previous),
        (_, _, Some(active)) => (active, None),
        _ => return Err(not_an_actor(profile, "no signing key to publish")),
    };

    let image_ids: Vec<ImageId> = profile
        .icon()
        .iter()
        .chain(profile.banner().iter())
        .cloned()
        .collect();
    let images = deps
        .image_repository()
        .find_by_ids(executor, &image_ids)
        .await?;
    let image_url = |id: &Option<ImageId>| {
        id.as_ref().and_then(|id| {
            images
                .iter()
                .find(|image| image.id() == id)
                .map(|image| image.url().as_ref().to_string())
        })
    };
    let icon_url = image_url(profile.icon());
    let banner_url = image_url(profile.banner());

    let urls =
        ActorUrlBuilder::for_profile(deps.public_base_url().as_str(), profile.nanoid().as_ref());
    let actor_id = urls.actor_id();
    let assertion_methods = keys
        .iter()
        .filter(|key| key.state() == KeyState::Retired)
        .chain(previous)
        .filter_map(|key| multikey_of(key, &actor_id))
        .collect();
    Ok(Actor::new(
        &urls,
        username.as_ref(),
        profile.display_name().as_ref().map(|v| v.as_ref().as_str()),
        profile.summary().as_ref().map(|v| v.as_ref().as_str()),
        &ActorImages {
            icon_url: icon_url.as_deref(),
            banner_url: banner_url.as_deref(),
        },
        &public.public_key_pem,
        &public.key_id_uri,
    )
    .with_assertion_methods(assertion_methods))
}

/// The `Multikey` entry of an RSA key: `z` + base58btc of the multicodec `rsa-pub` (0x1205) prefix and
/// the PKCS#1 `RSAPublicKey` of the stored SPKI public key. `None` for a key that is not a readable
/// RSA SPKI (it is then left out of the document, never half published).
fn multikey_of(key: &kernel::prelude::entity::KeyRecord, controller: &str) -> Option<Multikey> {
    let body: String = key
        .public_key_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .ok()?;
    let pkcs1 = spki_rsa_public_key(&der)?;
    let mut bytes = vec![0x85, 0x24];
    bytes.extend_from_slice(pkcs1);
    Some(Multikey {
        id: key.key_id_uri.clone(),
        type_: "Multikey".to_string(),
        controller: controller.to_string(),
        public_key_multibase: format!("z{}", base58_encode(&bytes)),
    })
}

/// One DER element: its tag, its content and what follows it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let length = rest[..count]
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
        (length, &rest[count..])
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}

/// The `RSAPublicKey` inside a `SubjectPublicKeyInfo`.
fn spki_rsa_public_key(der: &[u8]) -> Option<&[u8]> {
    let (tag, spki, _) = der_element(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, _algorithm, rest) = der_element(spki)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, bits, _) = der_element(rest)?;
    match (tag, bits.split_first()) {
        (0x03, Some((0, key))) => Some(key),
        _ => None,
    }
}

fn base58_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = input.iter().take_while(|byte| **byte == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for byte in input {
        let mut carry = u32::from(*byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat('1').take(zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|digit| char::from(ALPHABET[usize::from(*digit)])),
    );
    out
}

pub trait GetProfileActorUseCase:
    'static
    + Sync
    + Send
    + DependOnProfileQuery
    + DependOnAccountQuery
    + DependOnProfileSigningKeyRepository
    + DependOnKeyOpsRepository
    + DependOnImageRepository
    + DependOnPublicBaseUrl
{
    fn get_profile_actor(
        &self,
        dto: GetProfileActorDto,
    ) -> impl Future<Output = error_stack::Result<Actor, KernelError>> + Send {
        async move {
            let mut executor = self.database_connection().connection().await?;
            let nanoid = Nanoid::<Profile>::new(dto.profile_nanoid);
            let profile = self
                .profile_query()
                .find_by_nanoid(&mut executor, &nanoid)
                .await?
                .ok_or_else(|| {
                    Report::new(KernelError::NotFound)
                        .attach_printable(format!("Profile not found: {}", nanoid.as_ref()))
                })?;
            if profile.username().is_none() {
                return Err(not_an_actor(&profile, "no username"));
            }
            if !owner_account_is_active(self, &mut executor, profile.account_id()).await? {
                return Err(not_an_actor(&profile, "owner account is not active"));
            }
            build_profile_actor(self, &mut executor, &profile).await
        }
    }
}

impl<T> GetProfileActorUseCase for T where
    T: 'static
        + Sync
        + Send
        + DependOnProfileQuery
        + DependOnAccountQuery
        + DependOnProfileSigningKeyRepository
        + DependOnKeyOpsRepository
        + DependOnImageRepository
        + DependOnPublicBaseUrl
{
}

pub trait GetProfileWebFingerUseCase:
    'static
    + Sync
    + Send
    + DependOnProfileQuery
    + DependOnAccountQuery
    + DependOnProfileSigningKeyRepository
    + DependOnPublicBaseUrl
{
    /// Resolves `acct:username@domain` to the Profile actor. The caller is responsible for
    /// checking that `domain` is this instance's domain. Unknown or malformed usernames, Profiles
    /// without a key, and deleted Profiles are all `NotFound`.
    fn get_profile_webfinger(
        &self,
        dto: GetProfileWebFingerDto,
    ) -> impl Future<Output = error_stack::Result<WebFingerResponse, KernelError>> + Send {
        async move {
            ProfileUsername::check(&dto.username).map_err(|e| {
                Report::new(KernelError::NotFound).attach_printable(e.message().to_string())
            })?;
            let username = ProfileUsername::new(dto.username);
            let mut executor = self.database_connection().connection().await?;
            let profile = self
                .profile_query()
                .find_by_username(&mut executor, &username)
                .await?
                .ok_or_else(|| {
                    Report::new(KernelError::NotFound).attach_printable(format!(
                        "Profile not found with username: {}",
                        username.as_ref()
                    ))
                })?;
            if !owner_account_is_active(self, &mut executor, profile.account_id()).await? {
                return Err(not_an_actor(&profile, "owner account is not active"));
            }
            active_key(self, &mut executor, &profile).await?;
            let actor_url = ActorUrlBuilder::for_profile(
                self.public_base_url().as_str(),
                profile.nanoid().as_ref(),
            )
            .actor_id();

            Ok(WebFingerResponse {
                subject: format!(
                    "acct:{}@{}",
                    username.as_ref(),
                    dto.domain.to_ascii_lowercase()
                ),
                links: Some(vec![WebFingerLink {
                    rel: "self".to_string(),
                    type_: "application/activity+json".to_string(),
                    href: actor_url.clone(),
                }]),
                aliases: Some(vec![actor_url]),
            })
        }
    }
}

impl<T> GetProfileWebFingerUseCase for T where
    T: 'static
        + Sync
        + Send
        + DependOnProfileQuery
        + DependOnAccountQuery
        + DependOnProfileSigningKeyRepository
        + DependOnPublicBaseUrl
{
}

#[cfg(test)]
mod multikey_tests {
    use super::*;

    #[test]
    fn base58_encodes_like_bitcoin() {
        assert_eq!(base58_encode(b"Hello World!"), "2NEpo7TZRRrLZSi2U");
        assert_eq!(base58_encode(&[0, 0, 1]), "112");
        assert_eq!(base58_encode(&[]), "");
    }

    #[test]
    fn the_rsa_public_key_is_taken_out_of_a_spki() {
        // SEQ { SEQ { OID rsaEncryption, NULL }, BIT STRING { 0, <the key> } }
        let key = [0x30, 0x03, 0x02, 0x01, 0x05];
        let mut spki = vec![
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        spki.extend_from_slice(&[0x03, key.len() as u8 + 1, 0x00]);
        spki.extend_from_slice(&key);
        let mut der = vec![0x30, spki.len() as u8];
        der.extend_from_slice(&spki);
        assert_eq!(spki_rsa_public_key(&der), Some(&key[..]));
        assert_eq!(spki_rsa_public_key(&der[..der.len() - 1]), None);
        assert_eq!(spki_rsa_public_key(&[0x31, 0x00]), None);
    }
}
