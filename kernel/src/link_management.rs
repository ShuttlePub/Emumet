//! Link management ports (flow B, D112-D116): list, private setting and unlink of a Profile's
//! links by the people who may manage them, and the best-effort Hydra revocation that follows the
//! last unlink of a `(grant_subject, client_id)` pair.
//!
//! The migration, the snapshot columns, the audit table, the private-setting port and the
//! organization role lock belong to the consent flow (`link_consent`); this module only uses them.

use crate::database::DependOnDatabaseConnection;
use crate::entity::{AuthAccountId, OrgRole};
use crate::home_link::HomeLink;
use crate::login_consent::UpstreamError;
use crate::KernelError;
use std::future::Future;

/// Reserved for the operator disconnect (written by a later operator unit, never by flow A or B).
pub const UNLINK_REASON_OPERATOR: &str = "operator";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkStatus {
    Active,
    /// Disconnected by the operator: stays listed, cannot be operated.
    Stopped,
    /// Unlinked by the owner, or automatically when the Account was deactivated.
    Unlinked,
}

impl LinkStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkStatus::Active => "active",
            LinkStatus::Stopped => "stopped",
            LinkStatus::Unlinked => "unlinked",
        }
    }
}

/// `operator` -> stopped; `owner` and `account_deactivated` -> unlinked.
pub fn status_of(link: &HomeLink) -> LinkStatus {
    if link.state == "active" {
        LinkStatus::Active
    } else if link.unlink_reason.as_deref() == Some(UNLINK_REASON_OPERATOR) {
        LinkStatus::Stopped
    } else {
        LinkStatus::Unlinked
    }
}

/// THE function that decides which rows of a Profile the list shows (D116).
///
/// Active and stopped rows are always shown. Unlinked rows (by the owner or by the Account's
/// deactivation) stay until the link's object proxy answers 404; until `object-proxy` exists that is
/// never, so every row is shown. The object-proxy unit updates this function to drop the links it
/// has made 404, and nothing else decides what is listed.
pub fn is_listed(_link: &HomeLink) -> bool {
    true
}

/// Whether the list offers the "link again" entry for `link` (D112): an unlinked row, seen by
/// somebody who manages the Profile's links, while the Profile has no active link of the same client
/// (rows without a client are compared by origin). Stopped rows are not offered.
pub fn relink_available(link: &HomeLink, all: &[HomeLink], can_manage: bool) -> bool {
    if !can_manage || status_of(link) != LinkStatus::Unlinked {
        return false;
    }
    !all.iter().any(|other| {
        other.state == "active"
            && other.id != link.id
            && match &link.client_id {
                Some(client) => other.client_id.as_deref() == Some(client.as_str()),
                None => other.origin == link.origin,
            }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkViewer {
    /// May change the private setting and unlink (owner of a personal Profile, Owner/Admin of an
    /// organization's).
    pub can_manage: bool,
    /// `None` for a personal Profile.
    pub org_role: Option<OrgRole>,
    /// Name of the organization that owns the Profile; `None` for a personal Profile (same
    /// condition as `org_role`).
    pub org_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkItem {
    pub link: HomeLink,
    pub status: LinkStatus,
    pub relink_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionHolderRef {
    pub link_id: String,
    pub origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkListView {
    pub viewer: LinkViewer,
    /// The active link that holds the collection, if any.
    pub collection: Option<CollectionHolderRef>,
    pub items: Vec<LinkItem>,
}

/// Why a management request changes nothing. Infrastructure failures are `Err`, never these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManageDenied {
    NotFound,
    /// Not the owner / not an active member / a Member where Owner or Admin is required.
    NotPermitted,
    /// The link is stopped or already unlinked.
    AlreadyUnlinked,
    /// Turning the private setting on without a request for it (or without the receive permission).
    PrivateNotRequested,
}

pub type ManageResult<T> = Result<T, ManageDenied>;

/// The `(grant_subject, client_id)` pair of a consent grant (Hydra cannot revoke narrower).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPair {
    pub subject: String,
    pub client_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlinkDone {
    pub link_id: String,
    /// Set when this unlink took the pair's number of active links from one to zero: the pair is
    /// to be revoked at Hydra after the commit (best effort).
    pub revoke: Option<GrantPair>,
}

/// Every method runs on the caller's transaction and takes the lifecycle gates, the membership lock
/// and the link row locks itself (in the delivery's lock order). `auth` is the authenticated caller;
/// no organization header is involved: the caller's role comes from the Profile and the membership.
pub trait LinkManagementStore: Send + Sync + 'static {
    type Connection: crate::database::Connection;

    fn list(
        &self,
        connection: &mut Self::Connection,
        auth: &AuthAccountId,
        profile_nanoid: &str,
    ) -> impl Future<Output = error_stack::Result<ManageResult<LinkListView>, KernelError>> + Send;

    fn set_private(
        &self,
        connection: &mut Self::Connection,
        auth: &AuthAccountId,
        profile_nanoid: &str,
        link_id: &str,
        enabled: bool,
    ) -> impl Future<Output = error_stack::Result<ManageResult<LinkItem>, KernelError>> + Send;

    /// Unlinks once: audit, generation, cancellation of unsent bodies and the revocation decision
    /// are written/decided in this one transaction. The decision for a pair is serialized by a
    /// transaction-scoped lock on the pair, so that of two concurrent last unlinks of one pair only
    /// the one that is last sees zero left.
    fn unlink(
        &self,
        connection: &mut Self::Connection,
        auth: &AuthAccountId,
        profile_nanoid: &str,
        link_id: &str,
    ) -> impl Future<Output = error_stack::Result<ManageResult<UnlinkDone>, KernelError>> + Send;

    /// Takes the transaction-scoped lock of the pair (the one of the unlink that decides to revoke
    /// and of a consent commit that creates a grant for the pair), waiting a bounded time; a longer
    /// wait is `KernelError::Timeout`. The lock is released with the transaction.
    fn lock_pair(
        &self,
        connection: &mut Self::Connection,
        pair: &GrantPair,
    ) -> impl Future<Output = error_stack::Result<(), KernelError>> + Send;

    /// Whether any active link of the pair exists now: a grant created after the unlink that decided
    /// to revoke must not be revoked with the old one.
    fn has_active_grant(
        &self,
        connection: &mut Self::Connection,
        pair: &GrantPair,
    ) -> impl Future<Output = error_stack::Result<bool, KernelError>> + Send;
}

pub trait DependOnLinkManagementStore: DependOnDatabaseConnection {
    type LinkManagementStore: LinkManagementStore<
        Connection = <Self::DatabaseConnection as crate::database::DatabaseConnection>::Connection,
    >;
    fn link_management_store(&self) -> &Self::LinkManagementStore;
}

/// Revokes the consent sessions of a `(subject, client)` pair at the authorization server, with
/// their tokens. Called only after the commit of the unlink that decided it, outside any
/// transaction.
pub trait LinkGrantRevoker: Send + Sync + 'static {
    fn revoke(
        &self,
        subject: &str,
        client_id: &str,
    ) -> impl Future<Output = Result<(), UpstreamError>> + Send;
}

pub trait DependOnLinkGrantRevoker: Send + Sync {
    type LinkGrantRevoker: LinkGrantRevoker;
    fn link_grant_revoker(&self) -> &Self::LinkGrantRevoker;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::ProfileId;
    use time::OffsetDateTime;

    fn link(
        id: &str,
        client: Option<&str>,
        origin: &str,
        state: &str,
        reason: Option<&str>,
    ) -> HomeLink {
        HomeLink {
            id: id.into(),
            profile_id: ProfileId::new(1),
            actor: "https://emumet.example/ap/profiles/p".into(),
            origin: origin.into(),
            generation: 1,
            state: state.into(),
            created_at: OffsetDateTime::UNIX_EPOCH,
            unlinked_at: None,
            unlink_reason: reason.map(str::to_owned),
            client_id: client.map(str::to_owned),
            connect_url: None,
            client_name: None,
            client_official: false,
            private_requested: false,
            perm_sign: true,
            perm_receive: true,
            perm_receive_private: false,
            perm_collection: true,
            grant_id: None,
            grant_seq: 0,
            grant_subject: None,
            grant_consent_id: None,
        }
    }

    #[test]
    fn status_follows_the_state_and_the_reason() {
        assert_eq!(
            status_of(&link("a", None, "https://a", "active", None)),
            LinkStatus::Active
        );
        assert_eq!(
            status_of(&link("a", None, "https://a", "unlinked", Some("owner"))),
            LinkStatus::Unlinked
        );
        assert_eq!(
            status_of(&link(
                "a",
                None,
                "https://a",
                "unlinked",
                Some("account_deactivated")
            )),
            LinkStatus::Unlinked
        );
        assert_eq!(
            status_of(&link("a", None, "https://a", "unlinked", Some("operator"))),
            LinkStatus::Stopped
        );
    }

    #[test]
    fn relink_is_offered_by_the_decision_table() {
        let old = link("old", Some("c"), "https://a", "unlinked", Some("owner"));
        let auto = link(
            "auto",
            Some("c"),
            "https://a",
            "unlinked",
            Some("account_deactivated"),
        );
        let stopped = link("stop", Some("c"), "https://a", "unlinked", Some("operator"));
        let active_same = link("live", Some("c"), "https://a", "active", None);
        let active_other = link("other", Some("d"), "https://b", "active", None);
        // An unlinked row, nobody active for the client, a manager: offered.
        assert!(relink_available(
            &old,
            &[old.clone(), active_other.clone()],
            true
        ));
        assert!(relink_available(&auto, std::slice::from_ref(&auto), true));
        // The same client is active again: not offered (for both kinds of unlinked row).
        let all = [old.clone(), auto.clone(), active_same.clone()];
        assert!(!relink_available(&old, &all, true));
        assert!(!relink_available(&auto, &all, true));
        // A Member (cannot manage) is never offered it; neither is an active or a stopped row.
        assert!(!relink_available(&old, std::slice::from_ref(&old), false));
        assert!(!relink_available(
            &active_same,
            std::slice::from_ref(&active_same),
            true
        ));
        assert!(!relink_available(
            &stopped,
            std::slice::from_ref(&stopped),
            true
        ));
        // A row without a client is compared by origin, not by client.
        let legacy = link("legacy", None, "https://a", "unlinked", Some("owner"));
        assert!(!relink_available(
            &legacy,
            &[legacy.clone(), active_same.clone()],
            true
        ));
        assert!(relink_available(
            &legacy,
            &[legacy.clone(), active_other],
            true
        ));
    }

    #[test]
    fn every_row_is_listed_until_the_object_proxy_exists() {
        for (state, reason) in [
            ("active", None),
            ("unlinked", Some("owner")),
            ("unlinked", Some("account_deactivated")),
            ("unlinked", Some("operator")),
        ] {
            assert!(is_listed(&link("a", None, "https://a", state, reason)));
        }
    }
}
