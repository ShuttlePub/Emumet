//! The passkey settings of an identity. The contract is `docs/auth-settings.md`.
//!
//! Adding (and removing) a passkey needs a recent verification; the first passkey of an admin has
//! its own rule. The caller is asked before the identity provider persists anything, and the
//! provider asks again just before it does. Both apply [`judge_passkey_add`] to the judgement of
//! [`super::auth_assurance`].

use super::auth_assurance::{Assurance, AuthAssuranceUseCase};
use crate::permission::{check_permission, instance_administrate};
use kernel::interfaces::auth_assurance::{AssuranceSession, DependOnReauthWindow, ReauthWindow};
use kernel::interfaces::auth_settings::{
    DependOnFirstRegistrationRepository, DependOnIdentityAdminJudge,
    DependOnPasskeyCredentialReader, DependOnPasskeyNameRepository, DependOnSecurityFreeze,
    FirstRegistrationMethod, FirstRegistrationRepository, IdentityAdminJudge, PasskeyCredential,
    PasskeyCredentialId, PasskeyCredentialReader, PasskeyName, PasskeyNameRepository,
    PendingFirstRegistration, SecurityFreeze,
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

/// A recent verification. A code alone does not give it where a second step is configured, nor
/// for an admin, including one who has not set up a credential yet.
pub fn passkey_change_allowed(assurance: &Assurance, now: OffsetDateTime) -> bool {
    assurance.verified_at(now)
}

/// Whether a passkey may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAddRule {
    Allow {
        /// Until when a record of this first registration counts; `None` for any other addition.
        first_registration: Option<OffsetDateTime>,
    },
    ReauthRequired,
    /// An admin without any credential cannot verify again and has to log in anew.
    ReloginRequired,
}

/// A recent verification allows it. So does the first registration: an admin without any
/// credential, within the verification window of the session's last authentication.
pub fn judge_passkey_add(
    assurance: &Assurance,
    authenticated_at: OffsetDateTime,
    window: ReauthWindow,
    now: OffsetDateTime,
) -> PasskeyAddRule {
    let admin_without_credential = assurance.admin_entry.is_some()
        && !assurance.has_passkey
        && !assurance.second_step_configured;
    let until = authenticated_at + window.duration();
    if admin_without_credential && now < until {
        PasskeyAddRule::Allow {
            first_registration: Some(until),
        }
    } else if passkey_change_allowed(assurance, now) {
        PasskeyAddRule::Allow {
            first_registration: None,
        }
    } else if admin_without_credential {
        PasskeyAddRule::ReloginRequired
    } else {
        PasskeyAddRule::ReauthRequired
    }
}

/// A freeze holds until just before its end.
pub fn frozen_at(frozen_until: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
    frozen_until.is_some_and(|until| now < until)
}

/// A passkey the user is about to register, as the request states it.
pub struct ProposedPasskey {
    pub credential_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyChangeError {
    Frozen,
    ReauthRequired,
    ReloginRequired,
    /// The identity does not have the credential that is to be removed.
    StateChanged,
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
    'static
    + Sync
    + Send
    + DependOnPasskeyCredentialReader
    + DependOnPasskeyNameRepository
    + DependOnFirstRegistrationRepository
    + DependOnSecurityFreeze
    + DependOnReauthWindow
{
    /// Without `proposed` this only answers whether a passkey may be added now. With it the name is
    /// stored, so that it is there when the identity provider has persisted the credential.
    /// `assurance` is the judgement of `session`.
    fn authorize_passkey_add(
        &self,
        session: &AssuranceSession,
        assurance: &Assurance,
        proposed: Option<&ProposedPasskey>,
    ) -> impl Future<Output = Result<(), PasskeyChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let authenticated_at = session
                .authenticated_at
                .ok_or(PasskeyChangeError::Unavailable)?;
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    PasskeyChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(PasskeyChangeError::Frozen);
            }
            match judge_passkey_add(assurance, authenticated_at, self.reauth_window(), now) {
                PasskeyAddRule::Allow { .. } => {}
                PasskeyAddRule::ReauthRequired => return Err(PasskeyChangeError::ReauthRequired),
                PasskeyAddRule::ReloginRequired => return Err(PasskeyChangeError::ReloginRequired),
            }
            let Some(proposed) = proposed else {
                return Ok(());
            };
            let name = PasskeyName::parse(&proposed.name).ok_or(PasskeyChangeError::InvalidName)?;
            let credential_id = PasskeyCredentialId::parse(&proposed.credential_id)
                .ok_or(PasskeyChangeError::InvalidCredentialId)?;
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    PasskeyChangeError::Unavailable
                })?;
            if credentials
                .iter()
                .any(|credential| credential.id == credential_id)
            {
                return Err(PasskeyChangeError::CredentialExists);
            }
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.passkey_name_repository()
                    .upsert(&mut executor, identity_id, &credential_id, &name)
                    .await
            };
            stored.await.map_err(|error| {
                tracing::error!(?error, "Storing the passkey name failed");
                PasskeyChangeError::Unavailable
            })
        }
    }

    /// Whether the passkey may be removed now. Allowing it ends every first registration of the
    /// identity, in all its sessions; the removal itself is the caller's.
    fn authorize_passkey_remove(
        &self,
        session: &AssuranceSession,
        assurance: &Assurance,
        credential_id: &PasskeyCredentialId,
    ) -> impl Future<Output = Result<(), PasskeyChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    PasskeyChangeError::Unavailable
                })?;
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    PasskeyChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(PasskeyChangeError::Frozen);
            }
            if !credentials
                .iter()
                .any(|credential| credential.id == *credential_id)
            {
                return Err(PasskeyChangeError::StateChanged);
            }
            if !passkey_change_allowed(assurance, now) {
                return Err(PasskeyChangeError::ReauthRequired);
            }
            let deleted = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .delete_by_identity(&mut executor, identity_id)
                    .await
            };
            deleted.await.map_err(|error| {
                tracing::error!(?error, "Removing the first registrations failed");
                PasskeyChangeError::Unavailable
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
    T: 'static
        + Sync
        + Send
        + DependOnPasskeyCredentialReader
        + DependOnPasskeyNameRepository
        + DependOnFirstRegistrationRepository
        + DependOnSecurityFreeze
        + DependOnReauthWindow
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

/// A settings submission of a browser, as the identity provider describes it to a hook.
pub struct SettingsSubmission<'a> {
    pub identity_id: &'a str,
    /// The value of the identity session cookie of the browser that submitted.
    pub session_cookie: &'a str,
    pub flow_id: &'a str,
}

pub trait JudgePasskeyChangeUseCase:
    AuthAssuranceUseCase
    + DependOnIdentityAdminJudge
    + DependOnFirstRegistrationRepository
    + DependOnSecurityFreeze
{
    /// Additions and removals cannot be told apart here and are judged alike. An allowed first
    /// registration is stored as pending.
    fn judge_passkey_change(
        &self,
        submission: SettingsSubmission<'_>,
    ) -> impl Future<Output = PasskeyChangeVerdict> + Send {
        async move {
            let identity_id = submission.identity_id;
            let cookie = format!("ory_kratos_session={}", submission.session_cookie);
            let Ok(session) = self.assurance_session(&cookie).await else {
                return PasskeyChangeVerdict::Other;
            };
            let Some(authenticated_at) = session.authenticated_at else {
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
            match self.security_freeze().frozen_until(identity_id).await {
                Ok(frozen_until) if !frozen_at(frozen_until, OffsetDateTime::now_utc()) => {}
                Ok(_) => return PasskeyChangeVerdict::Other,
                Err(error) => {
                    tracing::error!(?error, "Reading the security freeze failed");
                    return PasskeyChangeVerdict::Other;
                }
            }
            let Ok(assurance) = self.assess_session(&session, is_admin).await else {
                return PasskeyChangeVerdict::Other;
            };
            let now = OffsetDateTime::now_utc();
            let expires_at =
                match judge_passkey_add(&assurance, authenticated_at, self.reauth_window(), now) {
                    PasskeyAddRule::Allow {
                        first_registration: None,
                    } => return PasskeyChangeVerdict::Allow,
                    PasskeyAddRule::Allow {
                        first_registration: Some(until),
                    } => until,
                    PasskeyAddRule::ReauthRequired | PasskeyAddRule::ReloginRequired => {
                        return PasskeyChangeVerdict::Reauth
                    }
                };
            let pending = PendingFirstRegistration {
                identity_id,
                session_id: &session.session_id,
                flow_id: submission.flow_id,
                method: FirstRegistrationMethod::Passkey,
                as_admin: is_admin,
                expires_at,
            };
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .insert_pending(&mut executor, &pending, now)
                    .await
            };
            match stored.await {
                Ok(()) => PasskeyChangeVerdict::Allow,
                Err(error) => {
                    tracing::error!(?error, "Storing the first registration failed");
                    PasskeyChangeVerdict::Other
                }
            }
        }
    }
}

impl<T> JudgePasskeyChangeUseCase for T where
    T: AuthAssuranceUseCase
        + DependOnIdentityAdminJudge
        + DependOnFirstRegistrationRepository
        + DependOnSecurityFreeze
{
}

pub trait RecordFirstRegistrationUseCase:
    AuthAssuranceUseCase + DependOnFirstRegistrationRepository
{
    /// The identity provider persisted the submission: the pending first registration of exactly
    /// this identity, session, flow and method, if there is one, counts from now on. A failure
    /// only leaves it pending, so it is logged and not reported.
    fn record_persisted(
        &self,
        submission: SettingsSubmission<'_>,
        method: FirstRegistrationMethod,
    ) -> impl Future<Output = ()> + Send {
        async move {
            let cookie = format!("ory_kratos_session={}", submission.session_cookie);
            let Ok(session) = self.assurance_session(&cookie).await else {
                tracing::warn!("The session of a persisted settings change cannot be read");
                return;
            };
            if session.identity_id != submission.identity_id {
                tracing::warn!("A persisted settings change names another identity");
                return;
            }
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .mark_registered(
                        &mut executor,
                        submission.identity_id,
                        &session.session_id,
                        submission.flow_id,
                        method,
                    )
                    .await
            };
            if let Err(error) = stored.await {
                tracing::error!(?error, "Recording the first registration failed");
            }
        }
    }
}

impl<T> RecordFirstRegistrationUseCase for T where
    T: AuthAssuranceUseCase + DependOnFirstRegistrationRepository
{
}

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
