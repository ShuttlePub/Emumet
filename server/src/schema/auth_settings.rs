use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthSettingsOperation {
    PasskeyAdd,
    PasskeyRemove,
    TotpAdd,
    RecoveryCodes,
}

// No Debug: carries what the user typed.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthSettingsAuthorizeRequest {
    pub op: AuthSettingsOperation,
    /// Absent before the options are asked for, present before the credential is submitted.
    pub passkey: Option<ProposedPasskeyRequest>,
    /// Present with `passkey_remove` and only then.
    pub passkey_remove: Option<PasskeyRemoveRequest>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRemoveRequest {
    /// Base64url of 1 to 1023 bytes, as the security list gives it.
    pub credential_id: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProposedPasskeyRequest {
    /// `rawId` of the WebAuthn response: base64url of 1 to 1023 bytes.
    pub credential_id: String,
    /// 1 to 64 characters after trimming, without control characters.
    pub name: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthSettingsAuthorizeResponse {}

#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityResponse {
    pub is_admin: bool,
    /// Oldest first; passkeys without a date come last.
    pub passkeys: Vec<PasskeyResponse>,
    pub has_totp: bool,
    /// RFC 3339; `null` without an authenticator app and when the identity provider has no date.
    pub totp_registered_at: Option<String>,
    /// Unused recovery codes; `null` without recovery codes.
    pub recovery_codes_left: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyResponse {
    /// Unpadded base64url.
    pub credential_id: String,
    pub name: String,
    /// RFC 3339; `null` when the identity provider has no date.
    pub added_at: Option<String>,
}
