use super::resolve_auth_account_id;
use crate::auth::{AuthClaims, OidcAuthInfo};
use crate::handler::AppModule;
use application::permission::{check_permission, instance_administrate};
use application::service::auth_assurance::{Assurance, AssuranceError, AuthAssuranceUseCase};
use axum::extract::FromRef;
use kernel::interfaces::auth_assurance::AssuranceSession;
use kernel::KernelError;
use std::sync::Arc;

#[derive(Clone)]
pub struct AuthAssuranceApi {
    module: Arc<AppModule>,
}

impl AuthAssuranceApi {
    pub fn new(module: Arc<AppModule>) -> Self {
        Self { module }
    }

    /// The assurance of a browser that has no access token yet.
    pub async fn login_assurance(&self, cookie_header: &str) -> Result<Assurance, AssuranceError> {
        let session = self.module.assurance_session(cookie_header).await?;
        self.module.assess_session(&session, false).await
    }

    /// The assurance of an access token holder, whose identity session must be its own.
    pub async fn identity_assurance(
        &self,
        claims: AuthClaims,
        cookie_header: &str,
    ) -> Result<(AssuranceSession, Assurance), AssuranceError> {
        let session = self.module.assurance_session(cookie_header).await?;
        if session.identity_id != claims.sub {
            return Err(AssuranceError::SubjectMismatch);
        }
        let is_admin = self.is_admin(claims).await.map_err(|error| {
            tracing::error!(?error, "Reading the caller's admin role failed");
            AssuranceError::Unavailable
        })?;
        let assurance = self.module.assess_session(&session, is_admin).await?;
        Ok((session, assurance))
    }

    async fn is_admin(&self, claims: AuthClaims) -> error_stack::Result<bool, KernelError> {
        let account = resolve_auth_account_id(&self.module, OidcAuthInfo::from(claims)).await?;
        match check_permission(&*self.module, &account, &instance_administrate()).await {
            Ok(()) => Ok(true),
            Err(report) if matches!(report.current_context(), KernelError::PermissionDenied) => {
                Ok(false)
            }
            Err(report) => Err(report),
        }
    }
}

impl FromRef<AppModule> for AuthAssuranceApi {
    fn from_ref(module: &AppModule) -> Self {
        Self::new(Arc::new(module.clone()))
    }
}
