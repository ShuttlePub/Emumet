//! Ory Kratos admin API client: which credentials an identity has now, its passkeys, when its
//! authenticator app was registered, removal of a second step, and whether an address is already
//! registered.
//!
//! Request URLs carry identity ids and addresses, so errors are reported without them.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use kernel::interfaces::auth_assurance::{
    IdentityCredentialReader, IdentityCredentials, RegisteredIdentifierLookup,
};
use kernel::interfaces::auth_settings::{
    PasskeyCredential, PasskeyCredentialId, PasskeyCredentialReader, SecondStepCredential,
    SecondStepRemover, TotpRegistrationReader,
};
use kernel::interfaces::login_consent::{UpstreamError, UpstreamErrorKind};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use url::Url;

const REQUEST_DEADLINE: Duration = Duration::from_millis(2500);

#[derive(Clone)]
pub struct KratosAdminClient {
    admin_url: Url,
    http_client: Client,
}

impl KratosAdminClient {
    /// Create a new client. Panics if `admin_url` is not a valid URL.
    pub fn new(admin_url: String) -> Self {
        let admin_url = Url::parse(admin_url.trim_end_matches('/'))
            .ok()
            .filter(|url| !url.cannot_be_a_base())
            .unwrap_or_else(|| panic!("KRATOS_ADMIN_URL is not a valid URL ({admin_url})"));
        Self {
            admin_url,
            http_client: Client::builder()
                .timeout(REQUEST_DEADLINE)
                .build()
                .expect("Kratos admin HTTP client configuration"),
        }
    }

    fn identities_url(&self, identity_id: Option<&str>) -> Url {
        let mut url = self.admin_url.clone();
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty().push("admin").push("identities");
            if let Some(identity_id) = identity_id {
                segments.push(identity_id);
            }
        }
        url
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        url: Url,
        query: &[(&str, &str)],
    ) -> Result<T, UpstreamError> {
        self.http_client
            .get(url)
            .query(query)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map_err(upstream_error)
    }
}

fn upstream_error(error: reqwest::Error) -> UpstreamError {
    let error = error.without_url();
    let kind = if let Some(status) = error.status() {
        UpstreamErrorKind::Status(status.as_u16())
    } else if error.is_decode() {
        UpstreamErrorKind::InvalidResponse
    } else {
        UpstreamErrorKind::Unreachable
    };
    UpstreamError::new(kind, format!("Kratos admin request failed: {error}"))
}

#[derive(Deserialize)]
struct WireIdentity {
    #[serde(default)]
    credentials: HashMap<String, WireCredential>,
}

#[derive(Deserialize)]
struct WireCredential {
    #[serde(default)]
    config: Option<WireCredentialConfig>,
    #[serde(default)]
    created_at: Option<String>,
}

#[derive(Deserialize)]
struct WireError {
    error: WireErrorDetail,
}

#[derive(Deserialize)]
struct WireErrorDetail {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct WireCredentialConfig {
    #[serde(default)]
    recovery_codes: Option<Vec<WireRecoveryCode>>,
    #[serde(default)]
    credentials: Option<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
struct WirePasskey {
    /// Standard base64 with padding, unlike the base64url the browser uses.
    id: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    added_at: Option<String>,
}

#[derive(Deserialize)]
struct WireRecoveryCode {
    #[serde(default)]
    used_at: Option<serde_json::Value>,
}

impl IdentityCredentialReader for KratosAdminClient {
    async fn read_credentials(
        &self,
        identity_id: &str,
    ) -> Result<IdentityCredentials, UpstreamError> {
        let identity: WireIdentity = self
            .get(
                self.identities_url(Some(identity_id)),
                &[
                    ("include_credential", "lookup_secret"),
                    ("include_credential", "passkey"),
                ],
            )
            .await?;
        let unused_lookup_codes = match identity.credentials.get("lookup_secret") {
            None => None,
            Some(lookup) => {
                let codes = lookup
                    .config
                    .as_ref()
                    .and_then(|config| config.recovery_codes.as_ref())
                    .ok_or_else(|| {
                        UpstreamError::new(
                            UpstreamErrorKind::InvalidResponse,
                            "Kratos admin answered without the recovery codes",
                        )
                    })?;
                let unused = codes
                    .iter()
                    .filter(|code| {
                        code.used_at
                            .as_ref()
                            .is_none_or(|at| at.as_str() == Some(""))
                    })
                    .count();
                Some(unused as u32)
            }
        };
        let has_passkey = identity.credentials.get("passkey").is_some_and(|passkey| {
            // A credential whose last key was removed does not count.
            passkey
                .config
                .as_ref()
                .and_then(|config| config.credentials.as_ref())
                .is_none_or(|keys| !keys.is_empty())
        });
        Ok(IdentityCredentials {
            has_passkey,
            has_totp: identity.credentials.contains_key("totp"),
            unused_lookup_codes,
        })
    }
}

fn invalid_passkey() -> UpstreamError {
    UpstreamError::new(
        UpstreamErrorKind::InvalidResponse,
        "Kratos admin answered with an unreadable passkey",
    )
}

fn passkey_credential(value: serde_json::Value) -> Result<PasskeyCredential, UpstreamError> {
    let passkey: WirePasskey = serde_json::from_value(value).map_err(|_| invalid_passkey())?;
    let id = STANDARD
        .decode(&passkey.id)
        .ok()
        .and_then(|bytes| PasskeyCredentialId::from_bytes(&bytes))
        .ok_or_else(invalid_passkey)?;
    let added_at = passkey
        .added_at
        .map(|at| OffsetDateTime::parse(&at, &Rfc3339))
        .transpose()
        .map_err(|_| invalid_passkey())?;
    Ok(PasskeyCredential {
        id,
        display_name: passkey.display_name,
        added_at,
    })
}

impl PasskeyCredentialReader for KratosAdminClient {
    async fn read_passkeys(
        &self,
        identity_id: &str,
    ) -> Result<Vec<PasskeyCredential>, UpstreamError> {
        let identity: WireIdentity = self
            .get(
                self.identities_url(Some(identity_id)),
                &[("include_credential", "passkey")],
            )
            .await?;
        let Some(passkey) = identity.credentials.get("passkey") else {
            return Ok(Vec::new());
        };
        let config = passkey.config.as_ref().ok_or_else(invalid_passkey)?;
        config
            .credentials
            .iter()
            .flatten()
            .cloned()
            .map(passkey_credential)
            .collect()
    }
}

impl TotpRegistrationReader for KratosAdminClient {
    async fn totp_registered_at(
        &self,
        identity_id: &str,
    ) -> Result<Option<OffsetDateTime>, UpstreamError> {
        // Without `include_credential=totp`, which would also answer the secret.
        let identity: WireIdentity = self
            .get(self.identities_url(Some(identity_id)), &[])
            .await?;
        identity
            .credentials
            .get("totp")
            .and_then(|totp| totp.created_at.as_deref())
            .map(|at| OffsetDateTime::parse(at, &Rfc3339))
            .transpose()
            .map_err(|_| {
                UpstreamError::new(
                    UpstreamErrorKind::InvalidResponse,
                    "Kratos admin answered with an unreadable date",
                )
            })
    }
}

impl SecondStepRemover for KratosAdminClient {
    async fn remove_second_step(
        &self,
        identity_id: &str,
        credential: SecondStepCredential,
    ) -> Result<(), UpstreamError> {
        let kind = credential.as_str();
        let mut url = self.identities_url(Some(identity_id));
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.push("credentials").push(kind);
        }
        let response = self
            .http_client
            .delete(url)
            .send()
            .await
            .map_err(upstream_error)?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        // Kratos answers 404 both for a credential that is not set up and for an unknown identity;
        // only the reason tells them apart (v1.3.1).
        if status == StatusCode::NOT_FOUND {
            let not_set_up =
                format!("You tried to remove a {kind} but this user have no {kind} set up.");
            let reason = response
                .json::<WireError>()
                .await
                .ok()
                .and_then(|body| body.error.reason);
            if reason == Some(not_set_up) {
                return Ok(());
            }
        }
        Err(UpstreamError::new(
            UpstreamErrorKind::Status(status.as_u16()),
            format!("Kratos admin did not remove the {kind} credential: {status}"),
        ))
    }
}

impl RegisteredIdentifierLookup for KratosAdminClient {
    async fn is_registered(&self, identifier: &str) -> Result<bool, UpstreamError> {
        let identities: Vec<serde_json::Value> = self
            .get(
                self.identities_url(None),
                &[("credentials_identifier", identifier)],
            )
            .await?;
        Ok(!identities.is_empty())
    }
}

#[cfg(test)]
#[path = "kratos_admin/tests.rs"]
mod tests;
