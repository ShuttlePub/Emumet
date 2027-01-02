use super::AuthAssuranceApi;
use crate::auth::AuthClaims;
use crate::handler::AppModule;
use application::service::auth_assurance::{AssuranceError, SecondStepMethod};
use application::service::auth_settings::{
    PasskeyChangeError, PasskeyEntry, PasskeySettingsUseCase, PasskeysUnavailable, ProposedPasskey,
};
use axum::extract::FromRef;
use kernel::interfaces::auth_settings::PasskeyCredentialId;
use std::sync::Arc;

#[derive(Debug)]
pub enum PasskeyAuthorizeError {
    Assurance(AssuranceError),
    Passkey(PasskeyChangeError),
}

#[derive(Debug)]
pub enum SecurityError {
    Assurance(AssuranceError),
    Passkeys(PasskeysUnavailable),
}

pub struct Security {
    pub is_admin: bool,
    pub passkeys: Vec<PasskeyEntry>,
    pub has_totp: bool,
    pub recovery_codes_left: Option<u32>,
}

#[derive(Clone)]
pub struct AuthSettingsApi {
    module: Arc<AppModule>,
    assurance: AuthAssuranceApi,
}

impl AuthSettingsApi {
    pub fn new(module: Arc<AppModule>) -> Self {
        Self {
            assurance: AuthAssuranceApi::new(module.clone()),
            module,
        }
    }

    pub async fn authorize_passkey_add(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
        proposed: Option<&ProposedPasskey>,
    ) -> Result<(), PasskeyAuthorizeError> {
        let (session, assurance) = self
            .assurance
            .identity_assurance(claims, cookie_header)
            .await
            .map_err(PasskeyAuthorizeError::Assurance)?;
        self.module
            .authorize_passkey_add(&session, &assurance, proposed)
            .await
            .map_err(PasskeyAuthorizeError::Passkey)
    }

    pub async fn authorize_passkey_remove(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
        credential_id: &PasskeyCredentialId,
    ) -> Result<(), PasskeyAuthorizeError> {
        let (session, assurance) = self
            .assurance
            .identity_assurance(claims, cookie_header)
            .await
            .map_err(PasskeyAuthorizeError::Assurance)?;
        self.module
            .authorize_passkey_remove(&session, &assurance, credential_id)
            .await
            .map_err(PasskeyAuthorizeError::Passkey)
    }

    pub async fn security(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<Security, SecurityError> {
        let (session, assurance) = self
            .assurance
            .identity_assurance(claims, cookie_header)
            .await
            .map_err(SecurityError::Assurance)?;
        let passkeys = self
            .module
            .list_passkeys(&session.identity_id)
            .await
            .map_err(SecurityError::Passkeys)?;
        Ok(Security {
            is_admin: assurance.admin_entry.is_some(),
            passkeys,
            has_totp: assurance
                .second_step_methods
                .contains(&SecondStepMethod::Totp),
            recovery_codes_left: assurance.recovery_codes_left,
        })
    }
}

impl FromRef<AppModule> for AuthSettingsApi {
    fn from_ref(module: &AppModule) -> Self {
        Self::new(Arc::new(module.clone()))
    }
}
