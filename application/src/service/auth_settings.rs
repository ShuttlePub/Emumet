//! The authentication settings of an identity: its passkeys, authenticator app and recovery codes.
//! The contract is `docs/auth-settings.md`.
//!
//! A change needs a recent verification; first registrations have their own rules. The caller is
//! asked before the identity provider persists anything, and the provider asks again just before it
//! does. Both apply the same rules ([`judge_passkey_add`], [`judge_totp_add`],
//! [`recovery_codes_allowed`]) to the judgement of [`super::auth_assurance`].

use super::auth_assurance::{Assurance, AuthAssuranceUseCase, SecondStepMethod};
use crate::permission::{check_permission, instance_administrate};
use kernel::interfaces::auth_assurance::{AssuranceSession, DependOnReauthWindow, ReauthWindow};
use kernel::interfaces::auth_settings::{
    DependOnFirstRegistrationRepository, DependOnIdentityAdminJudge,
    DependOnPasskeyCredentialReader, DependOnPasskeyNameRepository, DependOnSecondStepRemover,
    DependOnSecurityFreeze, DependOnTotpRegistrationReader, FirstRegistrationMethod,
    FirstRegistrationRepository, FirstRegistrationUse, IdentityAdminJudge, PasskeyCredential,
    PasskeyCredentialId, PasskeyCredentialReader, PasskeyName, PasskeyNameRepository,
    PendingFirstRegistration, SecondStepCredential, SecondStepRemover, SecurityFreeze,
    TotpRegistrationReader,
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

/// Whether a passkey or an authenticator app may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddRule {
    Allow {
        /// Until when a record of this first registration counts; `None` for any other addition.
        first_registration: Option<OffsetDateTime>,
    },
    ReauthRequired,
    /// An admin without any credential cannot verify again and has to log in anew.
    ReloginRequired,
    /// The identity already has the authenticator app.
    AlreadySet,
}

fn admin_without_credential(assurance: &Assurance) -> bool {
    assurance.admin_entry.is_some() && !assurance.has_passkey && !assurance.second_step_configured
}

fn judge_add(
    assurance: &Assurance,
    first_registration_open: bool,
    authenticated_at: OffsetDateTime,
    window: ReauthWindow,
    now: OffsetDateTime,
) -> AddRule {
    let until = authenticated_at + window.duration();
    if first_registration_open && now < until {
        AddRule::Allow {
            first_registration: Some(until),
        }
    } else if assurance.verified_at(now) {
        AddRule::Allow {
            first_registration: None,
        }
    } else if admin_without_credential(assurance) {
        AddRule::ReloginRequired
    } else {
        AddRule::ReauthRequired
    }
}

/// A recent verification allows it. So does the first registration: an admin without any
/// credential, within the verification window of the session's last authentication.
pub fn judge_passkey_add(
    assurance: &Assurance,
    authenticated_at: OffsetDateTime,
    window: ReauthWindow,
    now: OffsetDateTime,
) -> AddRule {
    judge_add(
        assurance,
        admin_without_credential(assurance),
        authenticated_at,
        window,
        now,
    )
}

/// Only an identity without an authenticator app may add one. A recent verification allows it. So
/// does the first registration within the verification window of the session's last authentication:
/// an admin without any credential, anyone else without a second step.
pub fn judge_totp_add(
    assurance: &Assurance,
    authenticated_at: OffsetDateTime,
    window: ReauthWindow,
    now: OffsetDateTime,
) -> AddRule {
    if has_totp(assurance) {
        return AddRule::AlreadySet;
    }
    let first_registration_open = !assurance.second_step_configured
        && (assurance.admin_entry.is_none() || !assurance.has_passkey);
    judge_add(
        assurance,
        first_registration_open,
        authenticated_at,
        window,
        now,
    )
}

fn has_totp(assurance: &Assurance) -> bool {
    assurance
        .second_step_methods
        .contains(&SecondStepMethod::Totp)
}

/// An authenticator app, or recovery codes, used up or not.
pub fn has_second_step(assurance: &Assurance) -> bool {
    has_totp(assurance) || assurance.recovery_codes_left.is_some()
}

/// Whether recovery codes may be confirmed, or disabled, which looks the same to the hook. A recent
/// verification allows it. So does the session that registered the authenticator app, for the first
/// codes (`totp_first_registration`: it holds an unexpired record of that).
pub fn recovery_codes_allowed(
    assurance: &Assurance,
    totp_first_registration: bool,
    now: OffsetDateTime,
) -> bool {
    assurance.verified_at(now)
        || (totp_first_registration
            && has_totp(assurance)
            && assurance.recovery_codes_left.is_none())
}

/// Whether the second step (the authenticator app and the recovery codes) may be removed. An admin
/// always needs one.
pub fn judge_second_step_removal(
    assurance: &Assurance,
    now: OffsetDateTime,
) -> Result<(), SettingsChangeError> {
    if assurance.admin_entry.is_some() {
        Err(SettingsChangeError::AdminSecondStepRequired)
    } else if !has_second_step(assurance) {
        Err(SettingsChangeError::StateChanged)
    } else if !assurance.verified_at(now) {
        Err(SettingsChangeError::ReauthRequired)
    } else {
        Ok(())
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
pub enum SettingsChangeError {
    Frozen,
    ReauthRequired,
    ReloginRequired,
    /// The credentials of the identity are not what the change needs.
    StateChanged,
    AdminSecondStepRequired,
    InvalidName,
    InvalidCredentialId,
    /// The identity already has this credential; its name stays.
    CredentialExists,
    Unavailable,
}

/// The identity provider or the database could not be read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsUnavailable;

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
    ) -> impl Future<Output = Result<(), SettingsChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let authenticated_at = session
                .authenticated_at
                .ok_or(SettingsChangeError::Unavailable)?;
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    SettingsChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(SettingsChangeError::Frozen);
            }
            match judge_passkey_add(assurance, authenticated_at, self.reauth_window(), now) {
                AddRule::Allow { .. } => {}
                AddRule::ReauthRequired => return Err(SettingsChangeError::ReauthRequired),
                AddRule::ReloginRequired => return Err(SettingsChangeError::ReloginRequired),
                AddRule::AlreadySet => return Err(SettingsChangeError::StateChanged),
            }
            let Some(proposed) = proposed else {
                return Ok(());
            };
            let name =
                PasskeyName::parse(&proposed.name).ok_or(SettingsChangeError::InvalidName)?;
            let credential_id = PasskeyCredentialId::parse(&proposed.credential_id)
                .ok_or(SettingsChangeError::InvalidCredentialId)?;
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    SettingsChangeError::Unavailable
                })?;
            if credentials
                .iter()
                .any(|credential| credential.id == credential_id)
            {
                return Err(SettingsChangeError::CredentialExists);
            }
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.passkey_name_repository()
                    .upsert(&mut executor, identity_id, &credential_id, &name)
                    .await
            };
            stored.await.map_err(|error| {
                tracing::error!(?error, "Storing the passkey name failed");
                SettingsChangeError::Unavailable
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
    ) -> impl Future<Output = Result<(), SettingsChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    SettingsChangeError::Unavailable
                })?;
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    SettingsChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(SettingsChangeError::Frozen);
            }
            if !credentials
                .iter()
                .any(|credential| credential.id == *credential_id)
            {
                return Err(SettingsChangeError::StateChanged);
            }
            if !passkey_change_allowed(assurance, now) {
                return Err(SettingsChangeError::ReauthRequired);
            }
            let deleted = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .delete_by_identity(&mut executor, identity_id)
                    .await
            };
            deleted.await.map_err(|error| {
                tracing::error!(?error, "Removing the first registrations failed");
                SettingsChangeError::Unavailable
            })
        }
    }

    fn list_passkeys(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<Vec<PasskeyEntry>, SettingsUnavailable>> + Send {
        async move {
            let credentials = self
                .passkey_credential_reader()
                .read_passkeys(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the identity's passkeys failed: {error}");
                    SettingsUnavailable
                })?;
            let stored = async {
                let mut executor = self.database_connection().connection().await?;
                self.passkey_name_repository()
                    .find_by_identity(&mut executor, identity_id)
                    .await
            };
            let stored = stored.await.map_err(|error| {
                tracing::error!(?error, "Reading the passkey names failed");
                SettingsUnavailable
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

/// The changes of the second step: the authenticator app and the recovery codes.
pub trait SecondStepSettingsUseCase:
    'static
    + Sync
    + Send
    + DependOnTotpRegistrationReader
    + DependOnSecondStepRemover
    + DependOnFirstRegistrationRepository
    + DependOnSecurityFreeze
    + DependOnReauthWindow
{
    /// Whether an authenticator app may be set up now. `assurance` is the judgement of `session`.
    fn authorize_totp_add(
        &self,
        session: &AssuranceSession,
        assurance: &Assurance,
    ) -> impl Future<Output = Result<(), SettingsChangeError>> + Send {
        async move {
            let authenticated_at = session
                .authenticated_at
                .ok_or(SettingsChangeError::Unavailable)?;
            let frozen_until = self
                .security_freeze()
                .frozen_until(&session.identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    SettingsChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(SettingsChangeError::Frozen);
            }
            match judge_totp_add(assurance, authenticated_at, self.reauth_window(), now) {
                AddRule::Allow { .. } => Ok(()),
                AddRule::ReauthRequired => Err(SettingsChangeError::ReauthRequired),
                AddRule::ReloginRequired => Err(SettingsChangeError::ReloginRequired),
                AddRule::AlreadySet => Err(SettingsChangeError::StateChanged),
            }
        }
    }

    /// Whether recovery codes may be made or confirmed now.
    fn authorize_recovery_codes(
        &self,
        session: &AssuranceSession,
        assurance: &Assurance,
    ) -> impl Future<Output = Result<(), SettingsChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    SettingsChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            let registered = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .is_registered(
                        &mut executor,
                        identity_id,
                        &session.session_id,
                        FirstRegistrationUse::Method(FirstRegistrationMethod::Totp),
                        now,
                    )
                    .await
            };
            let registered = registered.await.map_err(|error| {
                tracing::error!(?error, "Reading the first registrations failed");
                SettingsChangeError::Unavailable
            })?;
            if frozen_at(frozen_until, now) {
                return Err(SettingsChangeError::Frozen);
            }
            if !has_second_step(assurance) {
                return Err(SettingsChangeError::StateChanged);
            }
            if !recovery_codes_allowed(assurance, registered, now) {
                return Err(SettingsChangeError::ReauthRequired);
            }
            Ok(())
        }
    }

    /// Removes the recovery codes and then the authenticator app. Allowing it ends every first
    /// registration of the identity. After a failure the same call removes what is left.
    fn remove_second_step(
        &self,
        session: &AssuranceSession,
        assurance: &Assurance,
    ) -> impl Future<Output = Result<(), SettingsChangeError>> + Send {
        async move {
            let identity_id = session.identity_id.as_str();
            let frozen_until = self
                .security_freeze()
                .frozen_until(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!(?error, "Reading the security freeze failed");
                    SettingsChangeError::Unavailable
                })?;
            let now = OffsetDateTime::now_utc();
            if frozen_at(frozen_until, now) {
                return Err(SettingsChangeError::Frozen);
            }
            judge_second_step_removal(assurance, now)?;
            let deleted = async {
                let mut executor = self.database_connection().connection().await?;
                self.first_registration_repository()
                    .delete_by_identity(&mut executor, identity_id)
                    .await
            };
            deleted.await.map_err(|error| {
                tracing::error!(?error, "Removing the first registrations failed");
                SettingsChangeError::Unavailable
            })?;
            for credential in [
                SecondStepCredential::LookupSecret,
                SecondStepCredential::Totp,
            ] {
                self.second_step_remover()
                    .remove_second_step(identity_id, credential)
                    .await
                    .map_err(|error| {
                        tracing::error!("Removing the second step failed: {error}");
                        SettingsChangeError::Unavailable
                    })?;
            }
            Ok(())
        }
    }

    /// When the authenticator app the identity has now was registered.
    fn totp_registered_at(
        &self,
        identity_id: &str,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, SettingsUnavailable>> + Send {
        async move {
            self.totp_registration_reader()
                .totp_registered_at(identity_id)
                .await
                .map_err(|error| {
                    tracing::error!("Reading the authenticator app failed: {error}");
                    SettingsUnavailable
                })
        }
    }
}

impl<T> SecondStepSettingsUseCase for T where
    T: 'static
        + Sync
        + Send
        + DependOnTotpRegistrationReader
        + DependOnSecondStepRemover
        + DependOnFirstRegistrationRepository
        + DependOnSecurityFreeze
        + DependOnReauthWindow
{
}

/// The method of a submission the identity provider asks or tells about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsMethod {
    /// Additions and removals, which cannot be told apart.
    Passkey,
    /// Linking and unlinking an authenticator app.
    Totp,
    /// Confirming and disabling recovery codes, which cannot be told apart.
    LookupSecret,
}

/// The answer to the identity provider's question just before it persists a settings change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsChangeVerdict {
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

pub trait JudgeSettingsChangeUseCase:
    AuthAssuranceUseCase
    + DependOnIdentityAdminJudge
    + DependOnFirstRegistrationRepository
    + DependOnSecurityFreeze
{
    /// An allowed first registration of a passkey or an authenticator app is stored as pending. An
    /// authenticator app is never unlinked.
    fn judge_settings_change(
        &self,
        submission: SettingsSubmission<'_>,
        method: SettingsMethod,
    ) -> impl Future<Output = SettingsChangeVerdict> + Send {
        async move {
            let identity_id = submission.identity_id;
            let cookie = format!("ory_kratos_session={}", submission.session_cookie);
            let Ok(session) = self.assurance_session(&cookie).await else {
                return SettingsChangeVerdict::Other;
            };
            let Some(authenticated_at) = session.authenticated_at else {
                return SettingsChangeVerdict::Other;
            };
            if session.identity_id != identity_id {
                return SettingsChangeVerdict::Other;
            }
            let is_admin = match self.identity_admin_judge().is_admin(identity_id).await {
                Ok(is_admin) => is_admin,
                Err(error) => {
                    tracing::error!(?error, "Reading the identity's admin role failed");
                    return SettingsChangeVerdict::Other;
                }
            };
            match self.security_freeze().frozen_until(identity_id).await {
                Ok(frozen_until) if !frozen_at(frozen_until, OffsetDateTime::now_utc()) => {}
                Ok(_) => return SettingsChangeVerdict::Other,
                Err(error) => {
                    tracing::error!(?error, "Reading the security freeze failed");
                    return SettingsChangeVerdict::Other;
                }
            }
            let Ok(assurance) = self.assess_session(&session, is_admin).await else {
                return SettingsChangeVerdict::Other;
            };
            let now = OffsetDateTime::now_utc();
            let window = self.reauth_window();
            let (rule, first_method) = match method {
                SettingsMethod::Passkey => (
                    judge_passkey_add(&assurance, authenticated_at, window, now),
                    FirstRegistrationMethod::Passkey,
                ),
                SettingsMethod::Totp => (
                    judge_totp_add(&assurance, authenticated_at, window, now),
                    FirstRegistrationMethod::Totp,
                ),
                SettingsMethod::LookupSecret => {
                    let registered = async {
                        let mut executor = self.database_connection().connection().await?;
                        self.first_registration_repository()
                            .is_registered(
                                &mut executor,
                                identity_id,
                                &session.session_id,
                                FirstRegistrationUse::Method(FirstRegistrationMethod::Totp),
                                now,
                            )
                            .await
                    };
                    return match registered.await {
                        Ok(registered) if recovery_codes_allowed(&assurance, registered, now) => {
                            SettingsChangeVerdict::Allow
                        }
                        Ok(_) => SettingsChangeVerdict::Reauth,
                        Err(error) => {
                            tracing::error!(?error, "Reading the first registrations failed");
                            SettingsChangeVerdict::Other
                        }
                    };
                }
            };
            let expires_at = match rule {
                AddRule::Allow {
                    first_registration: None,
                } => return SettingsChangeVerdict::Allow,
                AddRule::Allow {
                    first_registration: Some(until),
                } => until,
                AddRule::ReauthRequired | AddRule::ReloginRequired => {
                    return SettingsChangeVerdict::Reauth
                }
                // The submission would unlink the app.
                AddRule::AlreadySet => return SettingsChangeVerdict::Other,
            };
            let pending = PendingFirstRegistration {
                identity_id,
                session_id: &session.session_id,
                flow_id: submission.flow_id,
                method: first_method,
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
                Ok(()) => SettingsChangeVerdict::Allow,
                Err(error) => {
                    tracing::error!(?error, "Storing the first registration failed");
                    SettingsChangeVerdict::Other
                }
            }
        }
    }
}

impl<T> JudgeSettingsChangeUseCase for T where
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
