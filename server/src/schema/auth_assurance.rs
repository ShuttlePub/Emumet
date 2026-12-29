use serde::Serialize;
use utoipa::ToSchema;

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginAssuranceResponse {
    /// `authorize` | `second_step` | `unavailable` | `restart`
    pub next: &'static str,
    /// Usable second steps: `totp`, `lookup_secret`.
    pub second_step_methods: Vec<&'static str>,
    /// Unused recovery codes; `null` without recovery codes.
    pub recovery_codes_left: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AssuranceResponse {
    pub kratos_session_id: String,
    pub second_step_configured: bool,
    /// Usable second steps: `totp`, `lookup_secret`.
    pub second_step_methods: Vec<&'static str>,
    pub has_passkey: bool,
    /// Signed in with a passkey, or with a code and a second step.
    pub strong_satisfied: bool,
    /// The second step of the current code has not been done yet.
    pub second_step_pending: bool,
    /// RFC 3339. Recently verified while the current time is before this; `null` when the session
    /// does not verify the identity at all.
    pub verified_until: Option<String>,
    /// `passkey`, `code_second_step`, `code`.
    pub reauth_methods: Vec<&'static str>,
    /// Unused recovery codes; `null` without recovery codes.
    pub recovery_codes_left: Option<u32>,
    /// `enter` | `setup` | `reauth` | `unavailable`; `null` for anyone but an admin.
    pub admin_entry: Option<&'static str>,
}
