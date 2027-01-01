//! The passkey settings of an identity. The contract is `docs/auth-settings.md`.
//!
//! Adding (and removing) a passkey needs a recent verification. The caller is asked before the
//! identity provider persists anything, and the provider asks again just before it does. Both use
//! [`passkey_change_allowed`] on the judgement of [`super::auth_assurance`].

use super::auth_assurance::{Assurance, AuthAssuranceUseCase};
use crate::permission::{check_permission, instance_administrate};
use kernel::interfaces::auth_settings::{
    DependOnIdentityAdminJudge, DependOnPasskeyCredentialReader, DependOnPasskeyNameRepository,
    IdentityAdminJudge, PasskeyCredential, PasskeyCredentialId, PasskeyCredentialReader,
    PasskeyName, PasskeyNameRepository,
};
use kernel::interfaces::database::DatabaseConnection;
use kernel::interfaces::permission::DependOnPermissionChecker;
use kernel::interfaces::repository::{
    AuthAccountRepository, AuthHostRepository, DependOnAuthAccountRepository,
    DependOnAuthHostRepository,
};
use kernel::prelude::entity::{AuthAccountClientId, AuthHostUrl};
use kernel::KernelError;
use std::collections::HashMap;
use std::future::Future;
use time::OffsetDateTime;

/// The name of a passkey that has neither a stored name nor one at the identity provider.
const UNNAMED: &str = "passkey";

/// A code alone does not allow it where a second step is configured, nor for an admin, including
/// one who has not set up a credential yet.
pub fn passkey_change_allowed(assurance: &Assurance, now: OffsetDateTime) -> bool {
    assurance.verified_at(now)
}

/// A passkey the user is about to register, as the request states it.
pub struct ProposedPasskey {
    pub credential_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAddError {
    ReauthRequired,
    InvalidName,
    InvalidCredentialId,
    /// The identity already has this credential; its name stays.
    CredentialExists,
    Unavailable,
}

/// The identity provider or the database could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeysUnavailable;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyEntry {
    pub credential_id: PasskeyCredentialId,
    pub name: String,
    pub added_at: Option<OffsetDateTime>,
}

/// Names the passkeys the identity has now, oldest first and the undated ones last. A stored name
/// without a passkey is left out.
fn named_passkeys(
    credentials: Vec<PasskeyCredential>,
    stored: Vec<(String, String)>,
) -> Vec<PasskeyEntry> {
    let mut stored: HashMap<String, String> = stored.into_iter().collect();
    let mut entries: Vec<PasskeyEntry> = credentials
        .into_iter()
        .map(|credential| PasskeyEntry {
            name: stored
                .remove(credential.id.as_str())
                .or_else(|| credential.display_name.filter(|name| !name.is_empty()))
                .unwrap_or_else(|| UNNAMED.to_string()),
            credential_id: credential.id,
            added_at: credential.added_at,
        })
        .collect();
    entries.sort_by(|a, b| {
        (a.added_at.is_none(), a.added_at, &a.credential_id).cmp(&(
            b.added_at.is_none(),
            b.added_at,
            &b.credential_id,
        ))
    });
    entries
}

pub trait PasskeySettingsUseCase:
    'static + Sync + Send + DependOnPasskeyCredentialReader + DependOnPasskeyNameRepository
{
    /// Without `proposed` this only answers whether a passkey may be added now. With it the name is
    /// stored, so that it is there when the identity provider has persisted the credential.
    fn authorize_passkey_add(
        &self,
        identity_id: &str,
        assurance: &Assurance,
        proposed: Option<&ProposedPasskey>,
    ) -> impl Future<Output = Result<(), PasskeyAddError>> + Send {
        async move {
            if !passkey_change_allowed(assurance, OffsetDateTime::now_utc()) {
                return Err(PasskeyAddError::ReauthRequired);
            }
            let Some(proposed) = proposed else {
                return Ok(());
            };
            let name = PasskeyName::parse(&proposed.name).ok_or(PasskeyAddError::InvalidName)?;
            let credential_id = PasskeyCredentialId::parse(&proposed.credential_id)
                .ok_or(PasskeyAddError::InvalidCredentialId)?;
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    PasskeyAddError::Unavailable
                })?;
            if credentials
                .iter()
                .any(|credential| credential.id == credential_id)
            {
                return Err(PasskeyAddError::CredentialExists);
            }
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.passkey_name_repository()
                    .upsert(&mut executor, identity_id, &credential_id, &name)
                    .await
            };
            stored.await.map_err(|error| {
                tracing::error!(?error, "Storing the passkey name failed");
                PasskeyAddError::Unavailable
            })
        }
    }

    fn list_passkeys(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<Vec<PasskeyEntry>, PasskeysUnavailable>> + Send {
        async move {
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    PasskeysUnavailable
                })?;
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.passkey_name_repository()
                    .find_by_identity(&mut executor, identity_id)
                    .await
            };
            let stored = stored.await.map_err(|error| {
                tracing::error!(?error, "Reading the passkey names failed");
                PasskeysUnavailable
            })?;
            Ok(named_passkeys(credentials, stored))
        }
    }
}

impl<T> PasskeySettingsUseCase for T where
    T: 'static + Sync + Send + DependOnPasskeyCredentialReader + DependOnPasskeyNameRepository
{
}

/// The answer to the identity provider's question just before it persists a passkey change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyChangeVerdict {
    Allow,
    /// The identity has to verify itself again.
    Reauth,
    /// Refused for any other reason, including that nothing could be judged.
    Other,
}

pub trait JudgePasskeyChangeUseCase: AuthAssuranceUseCase + DependOnIdentityAdminJudge {
    /// `session_cookie` is the value of the identity session cookie of the browser that submitted
    /// the change. Additions and removals cannot be told apart here and are judged alike.
    fn judge_passkey_change(
        &self,
        identity_id: &str,
        session_cookie: &str,
    ) -> impl Future<Output = PasskeyChangeVerdict> + Send {
        async move {
            let cookie = format!("ory_kratos_session={session_cookie}");
            let Ok(session) = self.assurance_session(&cookie).await else {
                return PasskeyChangeVerdict::Other;
            };
            if session.identity_id != identity_id {
                return PasskeyChangeVerdict::Other;
            }
            let is_admin = match self.identity_admin_judge().is_admin(identity_id).await {
                Ok(is_admin) => is_admin,
                Err(error) => {
                    tracing::error!(?error, "Reading the identity's admin role failed");
                    return PasskeyChangeVerdict::Other;
                }
            };
            match self.assess_session(&session, is_admin).await {
                Ok(assurance) if passkey_change_allowed(&assurance, OffsetDateTime::now_utc()) => {
                    PasskeyChangeVerdict::Allow
                }
                Ok(_) => PasskeyChangeVerdict::Reauth,
                Err(_) => PasskeyChangeVerdict::Other,
            }
        }
    }
}

impl<T> JudgePasskeyChangeUseCase for T where T: AuthAssuranceUseCase + DependOnIdentityAdminJudge {}

/// Whether the identity is an instance admin, for a caller without its access token. The auth host
/// and account that an access token of `issuer_url` would resolve to are only read: an identity that
/// never used the API has neither and is not an admin.
pub async fn identity_is_admin<T>(
    deps: &T,
    issuer_url: &str,
    identity_id: &str,
) -> error_stack::Result<bool, KernelError>
where
    T: DependOnAuthHostRepository
        + DependOnAuthAccountRepository
        + DependOnPermissionChecker
        + ?Sized,
{
    let account = {
        let mut executor = deps.database_connection().connection().await?;
        let url = AuthHostUrl::new(issuer_url.to_string());
        let Some(host) = deps
            .auth_host_repository()
            .find_by_url(&mut executor, &url)
            .await?
        else {
            return Ok(false);
        };
        let client_id = AuthAccountClientId::new(identity_id.to_string());
        deps.auth_account_repository()
            .find_by_client(&mut executor, &host.into_destruct().id, &client_id)
            .await?
    };
    let Some(account) = account else {
        return Ok(false);
    };
    match check_permission(deps, account.id(), &instance_administrate()).await {
        Ok(()) => Ok(true),
        Err(report) if matches!(report.current_context(), KernelError::PermissionDenied) => {
            Ok(false)
        }
        Err(report) => Err(report),
    }
}

#[cfg(test)]
#[path = "auth_settings/tests.rs"]
mod tests;
