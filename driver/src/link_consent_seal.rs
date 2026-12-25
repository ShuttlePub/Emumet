//! HMAC sealing of the opaque values the consent screen carries (`selection_token`,
//! `resume_token`). The key is derived from the master key password, so every instance of the
//! service accepts the tokens of the others and no new secret has to be provisioned.
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use error_stack::Report;
use hmac::{Hmac, Mac};
use kernel::interfaces::crypto::PasswordProvider;
use kernel::interfaces::link_consent::LinkConsentSealer;
use kernel::KernelError;
use sha2::{Digest, Sha256};
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

/// The seal key follows the password files, not a stored version (E1-P SL):
///
/// | slots | seals with | opens with |
/// |---|---|---|
/// | current = A | A | A |
/// | current = A, next = B | A | A or B |
/// | B only (after the swap) | B | B |
/// | neither | fails | fails |
///
/// While the password is being changed, a token sealed under A cannot be opened by a process that
/// only has B; the consent is then started again.
#[derive(Clone)]
pub struct HmacLinkConsentSealer<P> {
    password: P,
    next: Option<Arc<dyn PasswordProvider>>,
}

impl<P: PasswordProvider> HmacLinkConsentSealer<P> {
    pub fn new(password: P) -> Self {
        Self {
            password,
            next: None,
        }
    }

    /// Also reads the `next` slot: tokens sealed under it are accepted, and it seals when `current`
    /// is gone.
    pub fn with_next(mut self, next: impl PasswordProvider + 'static) -> Self {
        self.next = Some(Arc::new(next));
        self
    }

    fn derive(password: &[u8], purpose: &str) -> error_stack::Result<Vec<u8>, KernelError> {
        let mut derive =
            HmacSha256::new_from_slice(password).map_err(|_| Report::new(KernelError::Internal))?;
        derive.update(b"emumet/link-consent/seal/v1/");
        derive.update(purpose.as_bytes());
        Ok(derive.finalize().into_bytes().to_vec())
    }

    /// The key that seals: `current`, or `next` when `current` cannot be read.
    fn sealing_key(&self, purpose: &str) -> error_stack::Result<Vec<u8>, KernelError> {
        match self.password.get_password() {
            Ok(password) => Self::derive(&password, purpose),
            Err(current) => match self.next.as_ref().map(|next| next.get_password()) {
                Some(Ok(password)) => Self::derive(&password, purpose),
                _ => Err(current),
            },
        }
    }

    /// The keys that open: every slot that can be read.
    fn opening_keys(&self, purpose: &str) -> error_stack::Result<Vec<Vec<u8>>, KernelError> {
        let mut keys = Vec::new();
        let mut first_error = None;
        match self.password.get_password() {
            Ok(password) => keys.push(Self::derive(&password, purpose)?),
            Err(error) => first_error = Some(error),
        }
        if let Some(Ok(password)) = self.next.as_ref().map(|next| next.get_password()) {
            keys.push(Self::derive(&password, purpose)?);
        }
        match (keys.is_empty(), first_error) {
            (true, Some(error)) => Err(error),
            _ => Ok(keys),
        }
    }

    fn mac(key: &[u8], payload: &[u8]) -> error_stack::Result<HmacSha256, KernelError> {
        let mut mac =
            HmacSha256::new_from_slice(key).map_err(|_| Report::new(KernelError::Internal))?;
        mac.update(payload);
        Ok(mac)
    }
}

impl<P: PasswordProvider + 'static> LinkConsentSealer for HmacLinkConsentSealer<P> {
    fn seal(&self, purpose: &str, payload: &[u8]) -> error_stack::Result<String, KernelError> {
        let tag = Self::mac(&self.sealing_key(purpose)?, payload)?
            .finalize()
            .into_bytes();
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(payload),
            URL_SAFE_NO_PAD.encode(tag)
        ))
    }

    fn open(
        &self,
        purpose: &str,
        token: &str,
    ) -> error_stack::Result<Option<Vec<u8>>, KernelError> {
        let Some((payload, tag)) = token.split_once('.') else {
            return Ok(None);
        };
        let (Ok(payload), Ok(tag)) = (URL_SAFE_NO_PAD.decode(payload), URL_SAFE_NO_PAD.decode(tag))
        else {
            return Ok(None);
        };
        for key in self.opening_keys(purpose)? {
            if Self::mac(&key, &payload)?.verify_slice(&tag).is_ok() {
                return Ok(Some(payload));
            }
        }
        Ok(None)
    }

    fn digest(&self, data: &[u8]) -> String {
        let digest = Sha256::digest(data);
        let mut out = String::with_capacity(64);
        for byte in digest {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[derive(Clone)]
    struct Fixed(&'static [u8]);
    impl PasswordProvider for Fixed {
        fn get_password(&self) -> error_stack::Result<Zeroizing<Vec<u8>>, KernelError> {
            Ok(Zeroizing::new(self.0.to_vec()))
        }
    }

    #[test]
    fn a_sealed_value_opens_only_for_its_purpose_and_key() {
        let sealer = HmacLinkConsentSealer::new(Fixed(b"password-a"));
        let token = sealer.seal("selection", b"payload").unwrap();
        assert_eq!(
            sealer.open("selection", &token).unwrap().unwrap(),
            b"payload"
        );
        assert!(sealer.open("resume", &token).unwrap().is_none());
        let other = HmacLinkConsentSealer::new(Fixed(b"password-b"));
        assert!(other.open("selection", &token).unwrap().is_none());
        let tampered = token.replacen('.', "A.", 1);
        assert!(sealer.open("selection", &tampered).unwrap().is_none());
        assert!(sealer.open("selection", "no-dot").unwrap().is_none());
    }

    #[derive(Clone)]
    struct Slot(Option<&'static [u8]>);
    impl PasswordProvider for Slot {
        fn get_password(&self) -> error_stack::Result<Zeroizing<Vec<u8>>, KernelError> {
            match self.0 {
                Some(password) => Ok(Zeroizing::new(password.to_vec())),
                None => Err(Report::new(KernelError::Internal)),
            }
        }
    }

    #[test]
    fn the_seal_follows_the_password_slots() {
        let only_a = HmacLinkConsentSealer::new(Slot(Some(b"a")));
        let a_then_b = HmacLinkConsentSealer::new(Slot(Some(b"a"))).with_next(Slot(Some(b"b")));
        let only_b = HmacLinkConsentSealer::new(Slot(Some(b"b")));
        let b_in_next_only = HmacLinkConsentSealer::new(Slot(None)).with_next(Slot(Some(b"b")));
        let nothing = HmacLinkConsentSealer::new(Slot(None)).with_next(Slot(None));

        // current = A: seals and opens with A; with next = B it still seals with A and opens both.
        let token_a = only_a.seal("p", b"x").unwrap();
        assert_eq!(a_then_b.open("p", &token_a).unwrap().unwrap(), b"x");
        assert_eq!(a_then_b.seal("p", b"x").unwrap(), token_a);
        let token_b = only_b.seal("p", b"x").unwrap();
        assert_eq!(a_then_b.open("p", &token_b).unwrap().unwrap(), b"x");
        // A process with only B cannot open A's token; the consent is started again.
        assert!(only_b.open("p", &token_a).unwrap().is_none());
        // B only (the slot was not swapped yet): seals and opens with B.
        assert_eq!(b_in_next_only.seal("p", b"x").unwrap(), token_b);
        assert_eq!(b_in_next_only.open("p", &token_b).unwrap().unwrap(), b"x");
        // Neither slot: both fail.
        assert!(nothing.seal("p", b"x").is_err());
        assert!(nothing.open("p", &token_a).is_err());
    }

    #[test]
    fn digests_are_64_hex_characters() {
        let sealer = HmacLinkConsentSealer::new(Fixed(b"p"));
        assert_eq!(sealer.digest(b"challenge").len(), 64);
        assert_ne!(sealer.digest(b"a"), sealer.digest(b"b"));
    }
}
