//! Link management adapter (flow B): list, private setting and unlink of a Profile's links.
//! See docs/home-links.md.
//!
//! Lock order of a mutation (the delivery's order): Account gate -> Profile gate -> relationship
//! gate -> organization membership row (shared, kept until commit) -> link rows by ID -> the
//! `(grant_subject, client_id)` pair lock (unlink only) -> post-relay quotas (only when bodies are
//! cancelled) -> audit.
use super::home_link::{LinkRow, PostgresHomeLinkStore, PostgresLinkCancellation};
use super::link_consent::{
    audit_snapshot, wait_pair_lock, PostgresLinkAuditStore, PostgresLinkPrivateSetting,
    PostgresOrganizationRoleLock,
};
use super::profile_relationship_lock::PostgresProfileRelationshipLock;
use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::home_link::{HomeLink, HomeLinkStore, LinkCancellationParticipant};
use kernel::interfaces::link_consent::{
    can_manage_links, LinkAuditEntry, LinkAuditKind, LinkAuditStore, LinkPrivateSetting,
    OrganizationRoleLock, PrivateSettingOutcome,
};
use kernel::interfaces::link_management::*;
use kernel::interfaces::repository::ProfileRelationshipLock;
use kernel::prelude::entity::{AccountId, AccountKind, AuthAccountId, OrgRole, ProfileId};
use kernel::KernelError;

pub struct PostgresLinkManagementStore;

/// Who is acting on which Profile, established under the gates and the membership lock.
struct Gate {
    profile: ProfileId,
    role: Option<OrgRole>,
    org_name: Option<String>,
    can_manage: bool,
    actor_account: AccountId,
    subject: String,
}

async fn open(
    c: &mut PostgresConnection,
    auth: &AuthAccountId,
    nanoid: &str,
) -> error_stack::Result<ManageResult<Gate>, KernelError> {
    let home = PostgresHomeLinkStore;
    let (profile, candidate) = match home.owner_candidate(c, nanoid).await {
        Ok(found) => found,
        Err(e) if matches!(e.current_context(), KernelError::NotFound) => {
            return Ok(Err(ManageDenied::NotFound))
        }
        Err(e) => return Err(e),
    };
    home.lock_accounts(c, std::slice::from_ref(&candidate))
        .await?;
    home.lock_profiles(c, std::slice::from_ref(&profile))
        .await?;
    // An owner change in between is a retry of the whole transaction (never an out-of-order gate).
    let owner = home.owner(c, &profile, &candidate).await?;
    PostgresProfileRelationshipLock
        .lock_profiles(c, std::slice::from_ref(&profile))
        .await?;

    let subject: Option<String> =
        sqlx::query_scalar("SELECT client_id FROM auth_accounts WHERE id = $1")
            .bind(auth.as_ref())
            .fetch_optional(&mut **c)
            .await
            .convert_error()?;
    let Some(subject) = subject else {
        return Ok(Err(ManageDenied::NotPermitted));
    };

    #[cfg(test)]
    super::link_consent::stop::at(nanoid, "mgmt_before_membership").await;
    let snapshot = home
        .account_snapshot(c, &owner.account_id)
        .await?
        .map(|a| (*a.kind(), a.name().as_ref().to_owned()));
    let Some((kind, account_name)) = snapshot else {
        return Err(Report::new(KernelError::Concurrency)
            .attach_printable("incomplete Account stream; retry"));
    };
    let (role, org_name, can_manage, actor_account) = match kind {
        AccountKind::Personal => {
            if !home.caller_owns(c, &owner.account_id, auth).await? {
                return Ok(Err(ManageDenied::NotPermitted));
            }
            (None, None, true, owner.account_id.clone())
        }
        AccountKind::Organization => {
            let accounts = accounts_of_auth(c, auth).await?;
            match PostgresOrganizationRoleLock
                .lock_active_role(c, &owner.account_id, &accounts)
                .await?
            {
                Some((member, role)) => (
                    Some(role),
                    Some(account_name),
                    can_manage_links(role),
                    member,
                ),
                None => return Ok(Err(ManageDenied::NotPermitted)),
            }
        }
    };
    #[cfg(test)]
    super::link_consent::stop::at(nanoid, "mgmt_after_membership").await;
    Ok(Ok(Gate {
        profile,
        role,
        org_name,
        can_manage,
        actor_account,
        subject,
    }))
}

/// The personal Accounts of the AUTHENTICATED account (`auth_id`), never those of every
/// `auth_accounts` row that happens to carry the same `sub` under another issuer.
async fn accounts_of_auth(
    c: &mut PostgresConnection,
    auth: &AuthAccountId,
) -> error_stack::Result<Vec<AccountId>, KernelError> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT ea.emumet_id FROM auth_emumet_accounts ea \
         JOIN accounts a ON a.id = ea.emumet_id \
         WHERE ea.auth_id = $1 AND a.kind = 'personal' AND a.deleted_at IS NULL ORDER BY 1",
    )
    .bind(auth.as_ref())
    .fetch_all(&mut **c)
    .await
    .convert_error()?;
    Ok(ids.into_iter().map(AccountId::new).collect())
}

async fn rows(
    c: &mut PostgresConnection,
    profile: &ProfileId,
) -> error_stack::Result<Vec<HomeLink>, KernelError> {
    let rows = sqlx::query_as::<_, LinkRow>(
        "SELECT * FROM profile_links WHERE profile_id = $1 ORDER BY created_at, id",
    )
    .bind(profile.as_ref())
    .fetch_all(&mut **c)
    .await
    .convert_error()?;
    Ok(rows.into_iter().map(Into::into).collect())
}

fn item_of(link: &HomeLink, all: &[HomeLink], can_manage: bool) -> LinkItem {
    LinkItem {
        status: status_of(link),
        relink_available: relink_available(link, all, can_manage),
        link: link.clone(),
    }
}

fn view_of(links: Vec<HomeLink>, gate: &Gate) -> LinkListView {
    let items = links
        .iter()
        .filter(|l| is_listed(l))
        .map(|l| item_of(l, &links, gate.can_manage))
        .collect();
    let collection = links
        .iter()
        .find(|l| l.state == "active" && l.perm_collection)
        .map(|l| CollectionHolderRef {
            link_id: l.id.clone(),
            origin: l.origin.clone(),
        });
    LinkListView {
        viewer: LinkViewer {
            can_manage: gate.can_manage,
            org_role: gate.role,
            org_name: gate.org_name.clone(),
        },
        collection,
        items,
    }
}

fn audit_entry(
    kind: LinkAuditKind,
    link: &HomeLink,
    gate: &Gate,
    before: serde_json::Value,
    after: serde_json::Value,
) -> LinkAuditEntry {
    LinkAuditEntry {
        kind,
        link_id: link.id.clone(),
        profile_id: *gate.profile.as_ref(),
        actor_account: gate.actor_account.clone(),
        actor_subject: Some(gate.subject.clone()),
        actor_role: gate.role,
        before: Some(before),
        after: Some(after),
    }
}

impl LinkManagementStore for PostgresLinkManagementStore {
    type Connection = PostgresConnection;

    async fn list(
        &self,
        c: &mut Self::Connection,
        auth: &AuthAccountId,
        nanoid: &str,
    ) -> error_stack::Result<ManageResult<LinkListView>, KernelError> {
        let gate = match open(c, auth, nanoid).await? {
            Ok(gate) => gate,
            Err(denied) => return Ok(Err(denied)),
        };
        let links = rows(c, &gate.profile).await?;
        Ok(Ok(view_of(links, &gate)))
    }

    async fn set_private(
        &self,
        c: &mut Self::Connection,
        auth: &AuthAccountId,
        nanoid: &str,
        link_id: &str,
        enabled: bool,
    ) -> error_stack::Result<ManageResult<LinkItem>, KernelError> {
        let gate = match open(c, auth, nanoid).await? {
            Ok(gate) => gate,
            Err(denied) => return Ok(Err(denied)),
        };
        if !gate.can_manage {
            return Ok(Err(ManageDenied::NotPermitted));
        }
        // Locks every link row of the Profile by ID before any quota lock.
        let links = PostgresHomeLinkStore.list(c, &gate.profile).await?;
        let Some(link) = links.iter().find(|l| l.id == link_id) else {
            return Ok(Err(ManageDenied::NotFound));
        };
        if link.state != "active" {
            return Ok(Err(ManageDenied::AlreadyUnlinked));
        }
        let outcome = PostgresLinkPrivateSetting
            .set_receive_private(c, link_id, enabled)
            .await?;
        match outcome {
            PrivateSettingOutcome::Refused => return Ok(Err(ManageDenied::PrivateNotRequested)),
            PrivateSettingOutcome::NotActive => return Ok(Err(ManageDenied::AlreadyUnlinked)),
            PrivateSettingOutcome::Unchanged => {}
            PrivateSettingOutcome::Changed { cancelled_bodies } => {
                let mut before = audit_snapshot(link);
                before["receive_private"] = serde_json::json!(link.perm_receive_private);
                let after = serde_json::json!({
                    "receive_private": enabled,
                    "cancelled_bodies": cancelled_bodies,
                });
                PostgresLinkAuditStore
                    .record(
                        c,
                        &audit_entry(LinkAuditKind::PrivateChanged, link, &gate, before, after),
                    )
                    .await?;
            }
        }
        let links = rows(c, &gate.profile).await?;
        let link = links
            .iter()
            .find(|l| l.id == link_id)
            .ok_or_else(|| Report::new(KernelError::Internal).attach_printable("link vanished"))?;
        Ok(Ok(item_of(link, &links, gate.can_manage)))
    }

    async fn unlink(
        &self,
        c: &mut Self::Connection,
        auth: &AuthAccountId,
        nanoid: &str,
        link_id: &str,
    ) -> error_stack::Result<ManageResult<UnlinkDone>, KernelError> {
        let gate = match open(c, auth, nanoid).await? {
            Ok(gate) => gate,
            Err(denied) => return Ok(Err(denied)),
        };
        if !gate.can_manage {
            return Ok(Err(ManageDenied::NotPermitted));
        }
        let links = PostgresHomeLinkStore.list(c, &gate.profile).await?;
        let Some(link) = links.iter().find(|l| l.id == link_id) else {
            return Ok(Err(ManageDenied::NotFound));
        };
        if link.state != "active" {
            return Ok(Err(ManageDenied::AlreadyUnlinked));
        }
        let pair = match (&link.grant_subject, &link.client_id) {
            (Some(subject), Some(client_id)) => Some(GrantPair {
                subject: subject.clone(),
                client_id: client_id.clone(),
            }),
            _ => None,
        };
        let mut remaining = 1_i64;
        if let Some(pair) = &pair {
            // The decision for a pair is serialized here, before anything of this unlink is written:
            // the unlink that runs second sees the first one committed and counts the rest.
            wait_pair_lock(c, &pair.subject, &pair.client_id).await?;
            #[cfg(test)]
            super::link_consent::stop::at(link_id, "mgmt_after_pair_lock").await;
            remaining = sqlx::query_scalar(
                "SELECT count(*) FROM profile_links \
                  WHERE grant_subject = $1 AND client_id = $2 AND state = 'active' AND id <> $3",
            )
            .bind(&pair.subject)
            .bind(&pair.client_id)
            .bind(link_id)
            .fetch_one(&mut **c)
            .await
            .convert_error()?;
        }
        sqlx::query(
            "UPDATE profile_links SET state = 'unlinked', generation = generation + 1, \
                unlinked_at = clock_timestamp(), unlink_reason = 'owner' \
              WHERE id = $1 AND state = 'active'",
        )
        .bind(link_id)
        .execute(&mut **c)
        .await
        .convert_error()?;
        PostgresLinkCancellation
            .cancel_link_generation(c, link_id, link.generation)
            .await?;
        let before = serde_json::json!({
            "status": "active",
            "generation": link.generation,
            "permissions": audit_snapshot(link)["permissions"],
            "client_id": link.client_id,
        });
        let after = serde_json::json!({
            "status": "unlinked",
            "unlink_reason": "owner",
            "generation": link.generation + 1,
        });
        PostgresLinkAuditStore
            .record(
                c,
                &audit_entry(LinkAuditKind::Unlinked, link, &gate, before, after),
            )
            .await?;
        Ok(Ok(UnlinkDone {
            link_id: link_id.to_owned(),
            revoke: pair.filter(|_| remaining == 0),
        }))
    }

    async fn lock_pair(
        &self,
        c: &mut Self::Connection,
        pair: &GrantPair,
    ) -> error_stack::Result<(), KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("the pair lock requires a transaction"));
        }
        wait_pair_lock(c, &pair.subject, &pair.client_id).await
    }

    async fn has_active_grant(
        &self,
        c: &mut Self::Connection,
        pair: &GrantPair,
    ) -> error_stack::Result<bool, KernelError> {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM profile_links \
              WHERE grant_subject = $1 AND client_id = $2 AND state = 'active')",
        )
        .bind(&pair.subject)
        .bind(&pair.client_id)
        .fetch_one(&mut **c)
        .await
        .convert_error()
    }
}

impl DependOnLinkManagementStore for PostgresDatabase {
    type LinkManagementStore = PostgresLinkManagementStore;
    fn link_management_store(&self) -> &Self::LinkManagementStore {
        &PostgresLinkManagementStore
    }
}
