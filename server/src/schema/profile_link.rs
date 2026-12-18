use kernel::interfaces::link_management::{LinkItem, LinkListView};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("DB timestamp")
}

#[derive(Serialize, ToSchema)]
pub struct ProfileLinkPermissions {
    pub sign: bool,
    pub receive: bool,
    pub receive_private: bool,
    pub collection: bool,
}

/// One link of a Profile. `status` is `active`, `stopped` (disconnected by the operator, cannot be
/// operated) or `unlinked`; `unlink_reason` is `owner`, `operator` or `account_deactivated`.
/// `service_name` and `official` are the snapshot of the last consent.
#[derive(Serialize, ToSchema)]
pub struct ProfileLinkResponse {
    pub id: String,
    pub status: String,
    pub unlink_reason: Option<String>,
    pub client_id: Option<String>,
    pub service_name: Option<String>,
    pub official: bool,
    pub origin: String,
    pub connect_url: Option<String>,
    pub linked_at: String,
    pub unlinked_at: Option<String>,
    pub permissions: ProfileLinkPermissions,
    pub private_requested: bool,
    pub relink_available: bool,
    pub generation: i64,
    pub actor: String,
}
impl From<LinkItem> for ProfileLinkResponse {
    fn from(item: LinkItem) -> Self {
        let l = item.link;
        Self {
            id: l.id,
            status: item.status.as_str().to_owned(),
            unlink_reason: l.unlink_reason,
            client_id: l.client_id,
            service_name: l.client_name,
            official: l.client_official,
            origin: l.origin,
            connect_url: l.connect_url,
            linked_at: rfc3339(l.created_at),
            unlinked_at: l.unlinked_at.map(rfc3339),
            permissions: ProfileLinkPermissions {
                sign: l.perm_sign,
                receive: l.perm_receive,
                receive_private: l.perm_receive_private,
                collection: l.perm_collection,
            },
            private_requested: l.private_requested,
            relink_available: item.relink_available,
            generation: l.generation,
            actor: l.actor,
        }
    }
}

#[derive(Serialize, ToSchema)]
pub struct ProfileLinkViewer {
    pub can_manage: bool,
    /// `owner`, `admin` or `member`; null for a personal Profile.
    pub org_role: Option<String>,
    /// Name of the organization that owns the Profile; null for a personal Profile (null exactly
    /// when `org_role` is null).
    pub org_name: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ProfileLinkCollection {
    pub link_id: String,
    pub origin: String,
}

#[derive(Serialize, ToSchema)]
pub struct ProfileLinkListResponse {
    pub viewer: ProfileLinkViewer,
    /// The active link that holds the collection; null when no link does.
    pub collection: Option<ProfileLinkCollection>,
    pub items: Vec<ProfileLinkResponse>,
}
impl From<LinkListView> for ProfileLinkListResponse {
    fn from(view: LinkListView) -> Self {
        Self {
            viewer: ProfileLinkViewer {
                can_manage: view.viewer.can_manage,
                org_role: view
                    .viewer
                    .org_role
                    .map(|r| kernel::interfaces::link_consent::role_str(r).to_owned()),
                org_name: view.viewer.org_name,
            },
            collection: view.collection.map(|c| ProfileLinkCollection {
                link_id: c.link_id,
                origin: c.origin,
            }),
            items: view.items.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PatchProfileLinkBody {
    pub receive_private: bool,
}
