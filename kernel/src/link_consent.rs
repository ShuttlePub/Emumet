//! Link-consent ports (D102-D111, host contract `link-consent-api`).
//!
//! One consent challenge commits at most once: the commit (link create/re-use, `grant_id` switch,
//! collection move, private setting, audit, attempt and submission records) is a single database
//! transaction and the only point of no return. Hydra is asked to accept only afterwards, with the
//! content that transaction stored.
//!
//! The same module hosts the pieces the link management flow (B) reuses without going through a
//! consent: the private-setting port, the organization-role helper and the audit store.

use crate::database::DependOnDatabaseConnection;
use crate::entity::{AccountId, OrgRole};
use crate::KernelError;
use std::future::Future;
use time::OffsetDateTime;

pub const SCOPE_SIGN: &str = "emumet:sign";
pub const SCOPE_RECEIVE: &str = "emumet:receive.inbox";
pub const SCOPE_COLLECTION: &str = "emumet:forward.outbox";
pub const SCOPE_RECEIVE_PRIVATE: &str = "emumet:receive.inbox.private";
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
pub const REQUIRED_SCOPES: [&str; 3] = [SCOPE_SIGN, SCOPE_RECEIVE, SCOPE_COLLECTION];

/// A consent request whose trusted requested scopes include any `emumet:*` scope is a link consent:
/// never accepted automatically and never through the generic consent accept.
pub fn is_link_consent(requested_scope: &[String]) -> bool {
    requested_scope.iter().any(|s| s.starts_with("emumet:"))
}

/// What the consent screen shows and what the commit stores: the one function that decides it
/// looks only at the three required permissions (D104).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    New,
    Required,
    Skip,
}

impl LinkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkMode::New => "new",
            LinkMode::Required => "required",
            LinkMode::Skip => "skip",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "new" => Some(LinkMode::New),
            "required" => Some(LinkMode::Required),
            "skip" => Some(LinkMode::Skip),
            _ => None,
        }
    }

    /// `same_client`: the active link of the same client on the Profile, if any.
    pub fn decide(same_client: Option<&LinkPermissions>) -> Self {
        match same_client {
            None => LinkMode::New,
            Some(p) if p.sign && p.receive && p.collection => LinkMode::Skip,
            Some(_) => LinkMode::Required,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LinkPermissions {
    pub sign: bool,
    pub receive: bool,
    pub receive_private: bool,
    pub collection: bool,
}

/// Everything about a Profile that the consent screen's comparison value binds (selection_token).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelectionState {
    pub owner_account: i64,
    /// The actor's organization role; `None` for an individual Profile.
    pub role: Option<String>,
    pub same_link: Option<SameLinkState>,
    /// The active link holding the collection, if any.
    pub holder_link: Option<String>,
    /// The client of that holder (`None` for a link without a client_id).
    #[serde(default)]
    pub holder_client: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SameLinkState {
    pub id: String,
    pub grant_seq: i64,
    pub permissions: LinkPermissions,
}

impl SelectionState {
    pub fn mode(&self) -> LinkMode {
        LinkMode::decide(self.same_link.as_ref().map(|l| &l.permissions))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollectionHolder {
    None,
    SameClient,
    Other { host: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnselectableReason {
    OrgRole,
    ProfileUnavailable,
}

#[derive(Debug, Clone)]
pub struct ProfileChoice {
    pub profile_nanoid: String,
    pub display_name: String,
    pub username: Option<String>,
    pub icon_url: Option<String>,
    pub unselectable: Option<UnselectableReason>,
    pub state: SelectionState,
    pub same_client_link_id: Option<String>,
    pub collection: CollectionHolder,
    /// The stored private setting of the same-client link (`false` without one).
    pub stored_private: bool,
}

#[derive(Debug, Clone)]
pub enum ChoiceGroup {
    Personal {
        profiles: Vec<ProfileChoice>,
    },
    Organization {
        org_name: String,
        role: OrgRole,
        profiles: Vec<ProfileChoice>,
    },
}

/// The client as Hydra describes it, already validated by the use case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSnapshot {
    pub client_id: String,
    pub name: Option<String>,
    pub logo_uri: Option<String>,
    pub origin: String,
    pub official: bool,
    /// Only an HTTPS URL of `origin` is kept (D106).
    pub connect_url: Option<String>,
    /// The consent request asked for `emumet:receive.inbox.private`.
    pub requests_private: bool,
}

/// What a recorded pre-commit decision answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedKind {
    CollectionMoved,
    SelectionStale,
    NotPermitted,
    ProfileUnavailable,
}

impl RecordedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordedKind::CollectionMoved => "collection_moved",
            RecordedKind::SelectionStale => "selection_stale",
            RecordedKind::NotPermitted => "not_permitted",
            RecordedKind::ProfileUnavailable => "profile_unavailable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "collection_moved" => Some(RecordedKind::CollectionMoved),
            "selection_stale" => Some(RecordedKind::SelectionStale),
            "not_permitted" => Some(RecordedKind::NotPermitted),
            "profile_unavailable" => Some(RecordedKind::ProfileUnavailable),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedResult {
    pub kind: RecordedKind,
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    Committed,
    Verified,
}

/// The one committed consent of a challenge.
#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub id: String,
    pub subject: String,
    pub client_id: String,
    pub origin: String,
    pub profile_name: String,
    pub link_id: String,
    pub submission_id: String,
    pub mode: LinkMode,
    pub include_private: bool,
    pub state: AttemptState,
    pub redirect_to: Option<String>,
    pub accept: StoredAccept,
}

/// The content Hydra is asked to accept; stored in the commit and never recomputed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredAccept {
    pub grant_scope: Vec<String>,
    pub grant_access_token_audience: Vec<String>,
    pub link_id: String,
    pub profile_actor: String,
    pub grant_id: String,
}

/// What is already recorded for a challenge and the incoming submission (R1, rows 1-5).
#[derive(Debug, Clone)]
pub enum Prior {
    /// Nothing recorded: the submission is new and the challenge is not committed.
    Fresh,
    SubjectMismatch,
    BodyMismatch,
    Recorded(RecordedResult),
    /// The same submission that committed the challenge.
    Resend(AttemptRecord),
    /// A new submission for a challenge another submission committed.
    CommittedByOther(AttemptRecord),
    /// A new submission for a challenge whose switch ticket was redeemed (D121, R1 row 5'): the
    /// challenge is a terminal state. `switch_subject` is the subject it was issued for.
    Abandoned {
        switch_subject: String,
    },
}

/// A one-time ticket to continue a challenge with another account (D121).
#[derive(Debug, Clone)]
pub struct SwitchIssue {
    pub challenge_digest: String,
    /// Hex SHA-256 of the ticket; the ticket itself is never stored.
    pub ticket_digest: String,
    /// The subject of the session that asks (equal to the Hydra subject of the challenge).
    pub subject: String,
    pub client: ClientSnapshot,
    /// Used only when the challenge has no row yet (same rule as the consent screen's GET).
    pub challenge_expires_at: OffsetDateTime,
    pub ticket_ttl: std::time::Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchIssueOutcome {
    Issued,
    /// Another transaction is processing the same challenge.
    Busy,
    /// The challenge is committed (an attempt exists).
    Committed,
    /// The challenge is redeemed; `switch_subject` is the subject it was issued for.
    Redeemed {
        switch_subject: String,
    },
}

/// What a redemption needs to know before it asks Hydra (read outside the lock, only to choose the
/// answer; the redemption itself re-checks under the lock).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchPrecheck {
    /// No row, no ticket, another ticket, used, expired by the database clock, or committed.
    Invalid,
    Valid {
        client_id: String,
        switch_subject: String,
    },
}

#[derive(Debug, Clone)]
pub struct SwitchRedeem {
    pub challenge_digest: String,
    pub ticket_digest: String,
    /// The client of the consent request as the provider describes it now.
    pub client_id: String,
    /// The subject of the consent request as the provider describes it now (equal to the stored one).
    pub switch_subject: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchRedeemOutcome {
    Redeemed,
    Busy,
    /// The conditional update changed no row.
    Invalid,
}

#[derive(Debug, Clone)]
pub struct CommitRequest {
    pub challenge_digest: String,
    pub subject: String,
    pub client: ClientSnapshot,
    pub grant_scope: Vec<String>,
    pub grant_access_token_audience: Vec<String>,
    pub submission_id: String,
    pub body_digest: String,
    pub profile_nanoid: String,
    /// The state the comparison value was issued for (already authenticated by the caller).
    pub displayed: SelectionState,
    pub include_private: bool,
    pub public_base_url: String,
}

#[derive(Debug, Clone)]
pub enum CommitOutcome {
    /// Resolved by the records of the challenge (R1) without any business change.
    Prior(Prior),
    /// A pre-commit decision, recorded for this submission; nothing else was written.
    Rejected(RecordedResult),
    Committed(AttemptRecord),
    /// Another transaction is processing the same challenge.
    Busy,
}

/// Port of the consent screen and its commit. Every method runs on the caller's connection;
/// `commit` must be called inside a transaction and takes the lifecycle gates itself.
pub trait LinkConsentStore: Send + Sync + 'static {
    type Connection: crate::database::Connection;

    /// The Profiles the subject may pick, grouped (individual first, organizations by name).
    fn list_choices(
        &self,
        connection: &mut Self::Connection,
        subject: &str,
        client: &ClientSnapshot,
    ) -> impl Future<Output = error_stack::Result<Vec<ChoiceGroup>, KernelError>> + Send;

    fn record_challenge(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
        client: &ClientSnapshot,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// The registered origin of the client recorded for a verified challenge.
    fn challenge_origin(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
    ) -> impl Future<Output = error_stack::Result<Option<String>, KernelError>> + Send;

    fn find_attempt(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
    ) -> impl Future<Output = error_stack::Result<Option<AttemptRecord>, KernelError>> + Send;

    /// Read-only R1 look-up for a selection. `session_subject` is the verified session subject.
    fn prior(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
        session_subject: &str,
        submission_id: &str,
        body_digest: &str,
    ) -> impl Future<Output = error_stack::Result<Prior, KernelError>> + Send;

    fn commit(
        &self,
        connection: &mut Self::Connection,
        request: &CommitRequest,
    ) -> impl Future<Output = error_stack::Result<CommitOutcome, KernelError>> + Send;

    /// The subject a redeemed challenge was issued for; `None` while the challenge is not redeemed.
    fn redeemed_switch_subject(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
    ) -> impl Future<Output = error_stack::Result<Option<String>, KernelError>> + Send;

    /// Issues (or re-issues) a switch ticket. Must be called inside a transaction: it takes the
    /// challenge lock of the commit and re-reads the state under it.
    fn issue_switch_ticket(
        &self,
        connection: &mut Self::Connection,
        request: &SwitchIssue,
    ) -> impl Future<Output = error_stack::Result<SwitchIssueOutcome, KernelError>> + Send;

    fn precheck_switch_ticket(
        &self,
        connection: &mut Self::Connection,
        challenge_digest: &str,
        ticket_digest: &str,
    ) -> impl Future<Output = error_stack::Result<SwitchPrecheck, KernelError>> + Send;

    /// Consumes the ticket: one conditional update under the challenge lock. Must be called inside
    /// a transaction.
    fn redeem_switch_ticket(
        &self,
        connection: &mut Self::Connection,
        request: &SwitchRedeem,
    ) -> impl Future<Output = error_stack::Result<SwitchRedeemOutcome, KernelError>> + Send;

    /// Takes the accept lease (one accept per challenge at a time) and returns the attempt with the
    /// lease owner token. `None` when another holder's lease is still running. Finishing and
    /// releasing are conditional on that token, so a holder whose lease expired and was taken
    /// over can neither store a verifier nor release the new holder's lease.
    fn acquire_accept(
        &self,
        connection: &mut Self::Connection,
        attempt_id: &str,
        lease: std::time::Duration,
    ) -> impl Future<Output = error_stack::Result<Option<(AttemptRecord, String)>, KernelError>> + Send;

    /// Stores the redirect once (only while empty, only for the current lease owner) and releases
    /// the lease. Returns the stored record, which holds the earlier value if one was already
    /// stored, or none of it when the lease was lost.
    fn finish_accept(
        &self,
        connection: &mut Self::Connection,
        attempt_id: &str,
        lease_owner: &str,
        redirect_to: &str,
    ) -> impl Future<Output = error_stack::Result<AttemptRecord, KernelError>> + Send;

    fn release_accept(
        &self,
        connection: &mut Self::Connection,
        attempt_id: &str,
        lease_owner: &str,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;
}

pub trait DependOnLinkConsentStore: DependOnDatabaseConnection {
    type LinkConsentStore: LinkConsentStore<
        Connection = <Self::DatabaseConnection as crate::database::DatabaseConnection>::Connection,
    >;
    fn link_consent_store(&self) -> &Self::LinkConsentStore;
}

// ---------------------------------------------------------------------------------------------
// Shared with the link management flow
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateSettingOutcome {
    /// The link already had the requested value; nothing was written.
    Unchanged,
    Changed {
        /// Unsent private / unclassified bodies cancelled in the same transaction (turning off).
        cancelled_bodies: u64,
    },
    /// Turning on is refused: the last consent did not request `emumet:receive.inbox.private`
    /// or the link has no receive permission. Nothing was changed.
    Refused,
    /// Not an active link.
    NotActive,
}

/// The one way to change a link's private setting, whether from a consent or from the management
/// API. It changes neither the token, `grant_id`, Hydra nor the peer.
///
/// The caller's transaction must already hold the Account gate, the Profile gate and the
/// relationship gate (the order of the delivery gate); the link row is locked here.
pub trait LinkPrivateSetting: Send + Sync + 'static {
    type Connection: crate::database::Connection;
    fn set_receive_private(
        &self,
        connection: &mut Self::Connection,
        link_id: &str,
        enabled: bool,
    ) -> impl Future<Output = error_stack::Result<PrivateSettingOutcome, KernelError>> + Send;
}

pub trait DependOnLinkPrivateSetting: DependOnDatabaseConnection {
    type LinkPrivateSetting: LinkPrivateSetting<
        Connection = <Self::DatabaseConnection as crate::database::DatabaseConnection>::Connection,
    >;
    fn link_private_setting(&self) -> &Self::LinkPrivateSetting;
}

/// Who may manage an organization's links (consent, unlink, private setting): Owner and Admin.
pub fn can_manage_links(role: OrgRole) -> bool {
    matches!(role, OrgRole::Owner | OrgRole::Admin)
}

/// Reads the actor's active membership in the transaction and keeps its row lock until commit, so
/// that `update_role`, `update_status` and `delete` of that membership are serialized with the
/// caller. `members` are the actor's personal accounts; the strongest active role wins.
pub trait OrganizationRoleLock: Send + Sync + 'static {
    type Connection: crate::database::Connection;
    fn lock_active_role(
        &self,
        connection: &mut Self::Connection,
        organization: &AccountId,
        members: &[AccountId],
    ) -> impl Future<Output = error_stack::Result<Option<(AccountId, OrgRole)>, KernelError>> + Send;
}

pub trait DependOnOrganizationRoleLock: DependOnDatabaseConnection {
    type OrganizationRoleLock: OrganizationRoleLock<
        Connection = <Self::DatabaseConnection as crate::database::DatabaseConnection>::Connection,
    >;
    fn organization_role_lock(&self) -> &Self::OrganizationRoleLock;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkAuditKind {
    Consented,
    Unlinked,
    PrivateChanged,
}

impl LinkAuditKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkAuditKind::Consented => "link_consented",
            LinkAuditKind::Unlinked => "link_unlinked",
            LinkAuditKind::PrivateChanged => "link_private_changed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LinkAuditEntry {
    pub kind: LinkAuditKind,
    pub link_id: String,
    pub profile_id: i64,
    pub actor_account: AccountId,
    pub actor_subject: Option<String>,
    /// `None` for an individual Profile.
    pub actor_role: Option<OrgRole>,
    pub before: Option<serde_json::Value>,
    pub after: Option<serde_json::Value>,
}

/// Written in the same transaction as the business change; never for a replay or a refusal.
pub trait LinkAuditStore: Send + Sync + 'static {
    type Connection: crate::database::Connection;
    fn record(
        &self,
        connection: &mut Self::Connection,
        entry: &LinkAuditEntry,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;
}

pub trait DependOnLinkAuditStore: DependOnDatabaseConnection {
    type LinkAuditStore: LinkAuditStore<
        Connection = <Self::DatabaseConnection as crate::database::DatabaseConnection>::Connection,
    >;
    fn link_audit_store(&self) -> &Self::LinkAuditStore;
}

pub fn role_str(role: OrgRole) -> &'static str {
    match role {
        OrgRole::Owner => "owner",
        OrgRole::Admin => "admin",
        OrgRole::Member => "member",
    }
}

/// Seals (HMAC) the opaque values the screen carries: `selection_token` and `resume_token`.
pub trait LinkConsentSealer: Send + Sync + 'static {
    /// Hex SHA-256: how challenges and bodies are recorded (the challenge itself is never stored).
    fn digest(&self, data: &[u8]) -> String;
    fn seal(&self, purpose: &str, payload: &[u8]) -> error_stack::Result<String, KernelError>;
    /// `None` for any token that is not authentic for `purpose`.
    fn open(&self, purpose: &str, token: &str)
        -> error_stack::Result<Option<Vec<u8>>, KernelError>;
}

pub trait DependOnLinkConsentSealer: Send + Sync {
    type LinkConsentSealer: LinkConsentSealer;
    fn link_consent_sealer(&self) -> &Self::LinkConsentSealer;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn perms(sign: bool, receive: bool, collection: bool) -> LinkPermissions {
        LinkPermissions {
            sign,
            receive,
            receive_private: true,
            collection,
        }
    }

    #[test]
    fn mode_looks_only_at_the_three_required_permissions() {
        assert_eq!(LinkMode::decide(None), LinkMode::New);
        assert_eq!(
            LinkMode::decide(Some(&perms(true, true, true))),
            LinkMode::Skip
        );
        let mut off = perms(true, true, true);
        off.receive_private = false;
        assert_eq!(LinkMode::decide(Some(&off)), LinkMode::Skip);
        assert_eq!(
            LinkMode::decide(Some(&perms(true, true, false))),
            LinkMode::Required
        );
        assert_eq!(
            LinkMode::decide(Some(&perms(true, false, true))),
            LinkMode::Required
        );
        assert_eq!(
            LinkMode::decide(Some(&perms(false, true, true))),
            LinkMode::Required
        );
    }

    #[test]
    fn only_owner_and_admin_manage_links() {
        assert!(can_manage_links(OrgRole::Owner));
        assert!(can_manage_links(OrgRole::Admin));
        assert!(!can_manage_links(OrgRole::Member));
    }
}
