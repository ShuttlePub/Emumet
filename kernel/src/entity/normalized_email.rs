//! 正規化済み email。

/// 正規化済み email (trim・小文字化。ASCII のみ)。Kratos の identifier 正規化 (小文字) と揃える。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedEmail(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailFormatError {
    Empty,
    TooLong,
    NotAscii,
    Malformed,
}

pub const MAX_EMAIL_LEN: usize = 254;

impl NormalizedEmail {
    pub fn parse(raw: &str) -> Result<Self, EmailFormatError> {
        let value = raw.trim().to_ascii_lowercase();
        if value.is_empty() {
            return Err(EmailFormatError::Empty);
        }
        if value.len() > MAX_EMAIL_LEN {
            return Err(EmailFormatError::TooLong);
        }
        if !value.is_ascii() {
            return Err(EmailFormatError::NotAscii);
        }
        // SMTP コマンド/ヘッダー注入と複数宛先を防ぐため、空白・制御文字・区切り記号を許さない。
        if value
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b"<>(),;:\\\"[]".contains(&b))
        {
            return Err(EmailFormatError::Malformed);
        }
        let mut parts = value.split('@');
        let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(EmailFormatError::Malformed);
        };
        let domain_ok = domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
            && !domain.contains("..")
            && !domain.starts_with('-')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if local.is_empty()
            || local.len() > 64
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !domain_ok
        {
            return Err(EmailFormatError::Malformed);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_is_trimmed_lowercased_and_validated() {
        assert_eq!(
            NormalizedEmail::parse("  Alice.Smith@Example.COM ")
                .unwrap()
                .as_str(),
            "alice.smith@example.com"
        );
        for bad in [
            "",
            "   ",
            "no-at-sign",
            "a@b",
            "a@@example.com",
            "a b@example.com",
            "a@example.com,b@example.com",
            "a@example.com;b@example.com",
            "<a@example.com>",
            "a@example.com\r\nBcc: x@example.com",
            "\"a\"@example.com",
            ".a@example.com",
            "a..b@example.com",
            "a@.example.com",
            "a@example..com",
            "a@-example.com",
            "日本語@example.com",
            "a@exämple.com",
        ] {
            assert!(
                NormalizedEmail::parse(bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(NormalizedEmail::parse(&long_local).is_err());
        let too_long = format!("a@{}.com", "b".repeat(260));
        assert_eq!(
            NormalizedEmail::parse(&too_long),
            Err(EmailFormatError::TooLong)
        );
    }
}
