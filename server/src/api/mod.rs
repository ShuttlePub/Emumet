//! Route-facing facade newtypes (ADR 0006 decision 7).
//!
//! Facades expose use-case methods only; they never implement `DependOn*`
//! and never hand raw ports or executors to route code.

pub(crate) mod account;
pub(crate) mod activitypub;
pub(crate) mod admin_account;
pub(crate) mod auth_assurance;
pub(crate) mod auth_settings;
pub(crate) mod domain_control;
pub(crate) mod me;
pub(crate) mod media;
pub(crate) mod oauth2;
pub(crate) mod organization;
pub(crate) mod organization_context;
pub(crate) mod profile_delivery_worker;
pub(crate) mod profile_follow_list;
pub(crate) mod profile_link;
pub(crate) mod profile_relationship;
pub(crate) mod profile_transfer;
pub(crate) mod profile_username_availability;
pub(crate) mod registration_gate;
pub(crate) mod registration_gate_webhook;
pub(crate) mod registration_protection;
pub(crate) mod report;
pub(crate) mod start_after_body;

use crate::auth::OidcAuthInfo;
use crate::handler::AppModule;
use kernel::interfaces::database::{DatabaseConnection, DependOnDatabaseConnection};
use kernel::interfaces::repository::{
    AuthAccountRepository, AuthHostRepository, DependOnAuthAccountRepository,
    DependOnAuthHostRepository, OrganizationMembershipRepository,
};
use kernel::prelude::entity::{
    Account, AccountKind, AuthAccountClientId, AuthAccountId, AuthHost, AuthHostId, AuthHostUrl,
    Nanoid, OrganizationMembershipStatus,
};
use kernel::KernelError;

pub(crate) use account::AccountApi;
pub(crate) use activitypub::ActivityPubApi;
pub(crate) use admin_account::AdminAccountApi;
pub(crate) use auth_assurance::AuthAssuranceApi;
pub(crate) use auth_settings::{AuthSettingsApi, SecurityError, SettingsAuthorizeError};
pub(crate) use me::MeApi;
pub(crate) use media::MediaApi;
pub(crate) use oauth2::OAuth2Api;
pub(crate) use organization::OrgAccountApi;
pub(crate) use profile_transfer::ProfileTransferApi;
pub(crate) use registration_gate::AdminRegistrationGateApi;
pub(crate) use registration_gate_webhook::AdminRegistrationGateWebhookApi;
pub(crate) use registration_protection::AdminRegistrationProtectionApi;
pub(crate) use report::{AdminReportApi, ReportApi};

pub(crate) async fn resolve_auth_account_id(
    app: &AppModule,
    auth_info: OidcAuthInfo,
) -> error_stack::Result<AuthAccountId, KernelError> {
    let client_id = AuthAccountClientId::new(auth_info.subject);
    let mut executor = app.database_connection().connection().await?;
    let url = AuthHostUrl::new(auth_info.issuer);
    let auth_host = app
        .auth_host_repository()
        .find_by_url(&mut executor, &url)
        .await?;
    let auth_host = if let Some(auth_host) = auth_host {
        auth_host
    } else {
        let auth_host = AuthHost::new(AuthHostId::default(), url);
        app.auth_host_repository()
            .create(&mut executor, &auth_host)
            .await?;
        auth_host
    };
    let host_id = auth_host.into_destruct().id;
    let auth_account = app
        .auth_account_repository()
        .find_or_create(&mut executor, &host_id, &client_id)
        .await?;
    Ok(auth_account.id().clone())
}

pub(crate) async fn resolve_organization_context(
    app: &AppModule,
    auth_account_id: &AuthAccountId,
    organization_nanoid: &str,
) -> error_stack::Result<application::service::session_context::OrganizationContext, KernelError> {
    use kernel::interfaces::read_model::{AccountQuery, DependOnAccountQuery};
    use kernel::interfaces::repository::DependOnOrganizationMembershipRepository;

    let mut executor = app.database_connection().connection().await?;
    let organization = app
        .account_query()
        .find_by_nanoid(
            &mut executor,
            &Nanoid::<Account>::new(organization_nanoid.to_string()),
        )
        .await?
        .filter(|account| account.kind() == &AccountKind::Organization)
        .ok_or_else(|| error_stack::Report::new(KernelError::NotFound))?;
    let personal_accounts = app
        .account_query()
        .find_by_auth_id(&mut executor, auth_account_id)
        .await?;
    for account in personal_accounts.into_iter().filter(|account| {
        account.kind() == &AccountKind::Personal && account.deleted_at().is_none()
    }) {
        if let Some(membership) = app
            .organization_membership_repository()
            .find(&mut executor, organization.id(), account.id())
            .await?
            .filter(|membership| membership.status() == &OrganizationMembershipStatus::Active)
        {
            return Ok(application::service::session_context::OrganizationContext {
                org_account_id: organization.id().clone(),
                org_account_nanoid: organization.nanoid().as_ref().to_string(),
                role: *membership.role(),
            });
        }
    }
    Err(error_stack::Report::new(KernelError::PermissionDenied))
}
