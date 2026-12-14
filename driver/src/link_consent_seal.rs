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

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct HmacLinkConsentSealer<P> {
    password: P,
}

impl<P: PasswordProvider> HmacLinkConsentSealer<P> {
    pub fn new(password: P) -> Self {
        Self { password }
    }

    fn key(&self, purpose: &str) -> error_stack::Result<Vec<u8>, KernelError> {
        let password = self.password.get_password()?;
        let mut derive = HmacSha256::new_from_slice(&password)
            .map_err(|_| Report::new(KernelError::Internal))?;
        derive.update(b"emumet/link-consent/seal/v1/");
        derive.update(purpose.as_bytes());
        Ok(derive.finalize().into_bytes().to_vec())
    }

    fn mac(&self, purpose: &str, payload: &[u8]) -> error_stack::Result<HmacSha256, KernelError> {
        let mut mac = HmacSha256::new_from_slice(&self.key(purpose)?)
            .map_err(|_| Report::new(KernelError::Internal))?;
        mac.update(payload);
        Ok(mac)
    }
}

impl<P: PasswordProvider + 'static> LinkConsentSealer for HmacLinkConsentSealer<P> {
    fn seal(&self, purpose: &str, payload: &[u8]) -> error_stack::Result<String, KernelError> {
        let tag = self.mac(purpose, payload)?.finalize().into_bytes();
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
        Ok(self
            .mac(purpose, &payload)?
            .verify_slice(&tag)
            .ok()
            .map(|_| payload))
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

    #[test]
    fn digests_are_64_hex_characters() {
        let sealer = HmacLinkConsentSealer::new(Fixed(b"p"));
        assert_eq!(sealer.digest(b"challenge").len(), 64);
        assert_ne!(sealer.digest(b"a"), sealer.digest(b"b"));
    }
}
