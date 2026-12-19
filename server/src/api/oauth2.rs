use crate::handler::AppModule;
use application::service::link_consent::{
    AcceptedConsent, LinkConsentBegin, LinkConsentError, LinkConsentUseCase, LinkSelection,
};
use application::service::login_consent::{
    ConsentDecision, ConsentUseCase, LoginConsentError, LoginUseCase,
};
use axum::extract::FromRef;
use kernel::interfaces::login_consent::{ConsentChallenge, LoginChallenge, RedirectTarget};
use std::sync::Arc;

#[derive(Clone)]
pub struct OAuth2Api {
    module: Arc<AppModule>,
}

impl OAuth2Api {
    pub fn new(module: Arc<AppModule>) -> Self {
        Self { module }
    }

    pub async fn login(
        &self,
        challenge: &LoginChallenge,
        cookie_header: &str,
    ) -> Result<RedirectTarget, LoginConsentError> {
        self.module.login(challenge, cookie_header).await
    }

    pub async fn decide_consent(
        &self,
        decision: ConsentDecision,
    ) -> Result<RedirectTarget, LoginConsentError> {
        self.module.decide_consent(decision).await
    }
}

impl FromRef<AppModule> for OAuth2Api {
    fn from_ref(module: &AppModule) -> Self {
        Self::new(Arc::new(module.clone()))
    }
}

impl OAuth2Api {
    pub async fn begin_link_consent(
        &self,
        challenge: &ConsentChallenge,
        cookie_header: &str,
    ) -> Result<LinkConsentBegin, LinkConsentError> {
        self.module
            .link_consent_begin(challenge.clone(), cookie_header.to_owned())
            .await
    }

    pub async fn select_link_consent(
        &self,
        selection: LinkSelection,
        cookie_header: &str,
    ) -> Result<AcceptedConsent, LinkConsentError> {
        self.module
            .link_consent_select(selection, cookie_header.to_owned())
            .await
    }

    pub async fn issue_link_consent_switch_ticket(
        &self,
        challenge: ConsentChallenge,
        cookie_header: &str,
    ) -> Result<String, LinkConsentError> {
        self.module
            .link_consent_switch_ticket(challenge, cookie_header.to_owned())
            .await
    }

    pub async fn redeem_link_consent_switch_ticket(
        &self,
        challenge: ConsentChallenge,
        switch_ticket: String,
        cookie_header: &str,
    ) -> Result<String, LinkConsentError> {
        self.module
            .link_consent_switch_redeem(challenge, switch_ticket, cookie_header.to_owned())
            .await
    }

    pub async fn resume_link_consent(
        &self,
        challenge: ConsentChallenge,
        resume_token: String,
        cookie_header: &str,
    ) -> Result<AcceptedConsent, LinkConsentError> {
        self.module
            .link_consent_resume(challenge, resume_token, cookie_header.to_owned())
            .await
    }
}
