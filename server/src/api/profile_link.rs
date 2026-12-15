//! Route-facing facade: no raw executor/ports escape to HTTP handlers.
use crate::api::resolve_auth_account_id;
use crate::auth::OidcAuthInfo;
use crate::handler::AppModule;
use application::service::link_management::LinkManagementUseCase;
use axum::extract::FromRef;
use kernel::interfaces::link_management::{LinkItem, LinkListView, ManageResult};
use kernel::KernelError;
use std::sync::Arc;
#[derive(Clone)]
pub struct ProfileLinkApi {
    module: Arc<AppModule>,
}
impl ProfileLinkApi {
    pub async fn list(
        &self,
        auth: OidcAuthInfo,
        profile: &str,
    ) -> error_stack::Result<ManageResult<LinkListView>, KernelError> {
        let auth = resolve_auth_account_id(&self.module, auth).await?;
        self.module.list_profile_links(&auth, profile).await
    }
    pub async fn set_private(
        &self,
        auth: OidcAuthInfo,
        profile: &str,
        id: &str,
        enabled: bool,
    ) -> error_stack::Result<ManageResult<LinkItem>, KernelError> {
        let auth = resolve_auth_account_id(&self.module, auth).await?;
        self.module
            .set_profile_link_private(&auth, profile, id, enabled)
            .await
    }
    pub async fn unlink(
        &self,
        auth: OidcAuthInfo,
        profile: &str,
        id: &str,
    ) -> error_stack::Result<ManageResult<()>, KernelError> {
        let auth = resolve_auth_account_id(&self.module, auth).await?;
        self.module.unlink_profile_link(&auth, profile, id).await
    }
}
impl FromRef<AppModule> for ProfileLinkApi {
    fn from_ref(module: &AppModule) -> Self {
        Self {
            module: Arc::new(module.clone()),
        }
    }
}
