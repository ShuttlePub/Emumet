use super::AuthAssuranceApi;
use crate::auth::AuthClaims;
use crate::handler::AppModule;
use application::service::auth_assurance::{Assurance, AssuranceError, SecondStepMethod};
use application::service::auth_settings::{
    PasskeyEntry, PasskeySettingsUseCase, ProposedPasskey, SecondStepSettingsUseCase,
    SettingsChangeError, SettingsUnavailable,
};
use axum::extract::FromRef;
use kernel::interfaces::auth_assurance::AssuranceSession;
use kernel::interfaces::auth_settings::PasskeyCredentialId;
use std::sync::Arc;
use time::OffsetDateTime;

#[derive(Debug)]
pub enum SettingsAuthorizeError {
    Assurance(AssuranceError),
    Change(SettingsChangeError),
}

#[derive(Debug)]
pub enum SecurityError {
    Assurance(AssuranceError),
    Credentials(SettingsUnavailable),
}

pub struct Security {
    pub is_admin: bool,
    pub passkeys: Vec<PasskeyEntry>,
    pub has_totp: bool,
    pub totp_registered_at: Option<OffsetDateTime>,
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

    async fn judged(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<(AssuranceSession, Assurance), SettingsAuthorizeError> {
        self.assurance
            .identity_assurance(claims, cookie_header)
            .await
            .map_err(SettingsAuthorizeError::Assurance)
    }

    pub async fn authorize_passkey_add(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
        proposed: Option<&ProposedPasskey>,
    ) -> Result<(), SettingsAuthorizeError> {
        let (session, assurance) = self.judged(claims, cookie_header).await?;
        self.module
            .authorize_passkey_add(&session, &assurance, proposed)
            .await
            .map_err(SettingsAuthorizeError::Change)
    }

    pub async fn authorize_passkey_remove(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
        credential_id: &PasskeyCredentialId,
    ) -> Result<(), SettingsAuthorizeError> {
        let (session, assurance) = self.judged(claims, cookie_header).await?;
        self.module
            .authorize_passkey_remove(&session, &assurance, credential_id)
            .await
            .map_err(SettingsAuthorizeError::Change)
    }

    pub async fn authorize_totp_add(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<(), SettingsAuthorizeError> {
        let (session, assurance) = self.judged(claims, cookie_header).await?;
        self.module
            .authorize_totp_add(&session, &assurance)
            .await
            .map_err(SettingsAuthorizeError::Change)
    }

    pub async fn authorize_recovery_codes(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<(), SettingsAuthorizeError> {
        let (session, assurance) = self.judged(claims, cookie_header).await?;
        self.module
            .authorize_recovery_codes(&session, &assurance)
            .await
            .map_err(SettingsAuthorizeError::Change)
    }

    pub async fn remove_second_step(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<(), SettingsAuthorizeError> {
        let (session, assurance) = self.judged(claims, cookie_header).await?;
        self.module
            .remove_second_step(&session, &assurance)
            .await
            .map_err(SettingsAuthorizeError::Change)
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
            .map_err(SecurityError::Credentials)?;
        let has_totp = assurance
            .second_step_methods
            .contains(&SecondStepMethod::Totp);
        let totp_registered_at = if has_totp {
            self.module
                .totp_registered_at(&session.identity_id)
                .await
                .map_err(SecurityError::Credentials)?
        } else {
            None
        };
        Ok(Security {
            is_admin: assurance.admin_entry.is_some(),
            passkeys,
            has_totp,
            totp_registered_at,
            recovery_codes_left: assurance.recovery_codes_left,
        })
    }
}

impl FromRef<AppModule> for AuthSettingsApi {
    fn from_ref(module: &AppModule) -> Self {
        Self::new(Arc::new(module.clone()))
    }
}
