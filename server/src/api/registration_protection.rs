use super::resolve_auth_account_id;
use crate::auth::OidcAuthInfo;
use crate::handler::AppModule;
use application::service::registration_protection::{
    AdminRegistrationProtectionUseCase, AdminVerifyReport, ProtectionReadinessView,
};
use axum::extract::FromRef;
use kernel::prelude::entity::{AuthAccountId, Protection};
use kernel::KernelError;
use std::sync::Arc;

#[derive(Clone)]
pub struct AdminRegistrationProtectionApi {
    module: Arc<AppModule>,
}

impl AdminRegistrationProtectionApi {
    pub fn new(module: Arc<AppModule>) -> Self {
        Self { module }
    }

    pub async fn resolve_auth_account_id(
        &self,
        auth_info: OidcAuthInfo,
    ) -> error_stack::Result<AuthAccountId, KernelError> {
        resolve_auth_account_id(&self.module, auth_info).await
    }

    pub async fn list(
        &self,
        admin: &AuthAccountId,
    ) -> error_stack::Result<[ProtectionReadinessView; 2], KernelError> {
        self.module.list_registration_protections(admin).await
    }

    pub async fn verify(
        &self,
        admin: &AuthAccountId,
        protection: Protection,
    ) -> error_stack::Result<AdminVerifyReport, KernelError> {
        self.module
            .verify_registration_protection(admin, protection)
            .await
    }
}

impl FromRef<AppModule> for AdminRegistrationProtectionApi {
    fn from_ref(module: &AppModule) -> Self {
        Self::new(Arc::new(module.clone()))
    }
}
