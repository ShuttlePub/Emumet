//! Link-consent adapter: the consent screen's choices, the one commit per challenge and the pieces
//! shared with the link management flow (private setting, organization role lock, audit).
//! See docs/home-links.md. Lock order of a commit: challenge advisory lock -> Account gate ->
//! Profile gate -> relationship gate -> organization membership row (shared) -> link rows by ID
//! -> post-relay quotas (only when bodies are cancelled).
use super::home_link::PostgresHomeLinkStore;
use super::post_relay::private::cancel_unsent_private;
use super::profile_relationship_lock::PostgresProfileRelationshipLock;
use crate::database::{PostgresConnection, PostgresDatabase};
use crate::ConvertError;
use error_stack::Report;
use kernel::interfaces::home_link::{HomeLink, HomeLinkStore};
use kernel::interfaces::link_consent::*;
use kernel::interfaces::repository::ProfileRelationshipLock;
use kernel::prelude::entity::{AccountId, AccountKind, Nanoid, OrgRole, Profile};
use kernel::KernelError;
use sqlx::Row;
use time::OffsetDateTime;

pub struct PostgresLinkConsentStore;
pub struct PostgresLinkPrivateSetting;
pub struct PostgresOrganizationRoleLock;
pub struct PostgresLinkAuditStore;

fn new_id() -> String {
    Nanoid::<Profile>::default().as_ref().to_owned()
}

fn parse_role(value: &str) -> error_stack::Result<OrgRole, KernelError> {
    match value {
        "owner" => Ok(OrgRole::Owner),
        "admin" => Ok(OrgRole::Admin),
        "member" => Ok(OrgRole::Member),
        other => Err(Report::new(KernelError::Internal)
            .attach_printable(format!("unknown organization role {other}"))),
    }
}

fn role_rank(role: OrgRole) -> u8 {
    match role {
        OrgRole::Owner => 3,
        OrgRole::Admin => 2,
        OrgRole::Member => 1,
    }
}

fn permissions(l: &HomeLink) -> LinkPermissions {
    LinkPermissions {
        sign: l.perm_sign,
        receive: l.perm_receive,
        receive_private: l.perm_receive_private,
        collection: l.perm_collection,
    }
}

/// The comparison state of a Profile from its link rows. Pure: the screen and the commit share it.
fn selection_state(
    links: &[HomeLink],
    client_id: &str,
    owner_account: i64,
    role: Option<OrgRole>,
) -> SelectionState {
    let active = || links.iter().filter(|l| l.state == "active");
    SelectionState {
        owner_account,
        role: role.map(|r| role_str(r).to_owned()),
        same_link: active()
            .find(|l| l.client_id.as_deref() == Some(client_id))
            .map(|l| SameLinkState {
                id: l.id.clone(),
                grant_seq: l.grant_seq,
                permissions: permissions(l),
            }),
        holder_link: active().find(|l| l.perm_collection).map(|l| l.id.clone()),
        holder_client: active()
            .find(|l| l.perm_collection)
            .and_then(|l| l.client_id.clone()),
    }
}

pub(super) fn audit_snapshot(link: &HomeLink) -> serde_json::Value {
    serde_json::json!({
        "permissions": {
            "sign": link.perm_sign,
            "receive": link.perm_receive,
            "receive_private": link.perm_receive_private,
            "collection": link.perm_collection,
        },
        "private_requested": link.private_requested,
        "grant_seq": link.grant_seq,
        "client_id": link.client_id,
    })
}

pub(super) struct PersonalActor {
    pub(super) accounts: Vec<AccountId>,
}

/// How long a transaction waits for the pair lock held by a Hydra revocation. It stays below the 5 s
/// budget the transaction manager starts at the first gate of a transaction (which would end the wait
/// as `Internal`), so that the wait always ends as the retryable `Timeout`.
const PAIR_LOCK_WAIT_MS: u64 = 3_500;

/// The transaction-scoped lock of one `(grant_subject, client_id)` pair, waited for at most
/// [`PAIR_LOCK_WAIT_MS`]; a longer wait is `Timeout` (the commit is rolled back, the caller answers
/// with its retryable error). It serializes three things on the pair: the unlink that decides to
/// revoke, the Hydra revocation after it (which holds the lock across its Hydra call) and a consent
/// commit that creates a grant for the pair. Taken after the gates of the transaction, and nothing
/// that waits for a gate is done while holding it.
pub(super) async fn wait_pair_lock(
    c: &mut PostgresConnection,
    subject: &str,
    client_id: &str,
) -> error_stack::Result<(), KernelError> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_millis(PAIR_LOCK_WAIT_MS);
    loop {
        let locked: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('emumet/link-grant-pair/' || $1 || '/' || $2, 0))",
        )
        .bind(subject)
        .bind(client_id)
        .fetch_one(&mut **c)
        .await
        .convert_error()?;
        if locked {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Report::new(KernelError::Timeout)
                .attach_printable("the grant pair is busy (a Hydra revocation is in flight)"));
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

pub(super) async fn personal_accounts(
    c: &mut PostgresConnection,
    subject: &str,
) -> error_stack::Result<PersonalActor, KernelError> {
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT ea.emumet_id FROM auth_accounts aa \
         JOIN auth_emumet_accounts ea ON ea.auth_id = aa.id \
         JOIN accounts a ON a.id = ea.emumet_id \
         WHERE aa.client_id = $1 AND a.kind = 'personal' AND a.deleted_at IS NULL ORDER BY 1",
    )
    .bind(subject)
    .fetch_all(&mut **c)
    .await
    .convert_error()?;
    Ok(PersonalActor {
        accounts: ids.into_iter().map(AccountId::new).collect(),
    })
}

const PROFILE_COLUMNS: &str = "p.id, p.nanoid, p.account_id, p.display, p.username, i.url AS icon_url, \
    a.name AS account_name, a.kind AS account_kind, \
    (a.deleted_at IS NULL AND a.banned_at IS NULL AND (a.suspended_at IS NULL \
        OR (a.suspend_expires_at IS NOT NULL AND a.suspend_expires_at <= clock_timestamp()))) AS available";

async fn choices_of(
    c: &mut PostgresConnection,
    rows: Vec<sqlx::postgres::PgRow>,
    client: &ClientSnapshot,
    role: Option<OrgRole>,
) -> error_stack::Result<Vec<ProfileChoice>, KernelError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let profile_id: i64 = row.get("id");
        let account_id: i64 = row.get("account_id");
        let username: Option<String> = row.get("username");
        let display: Option<String> = row.get("display");
        let account_name: String = row.get("account_name");
        let available: bool = row.get("available");
        let links = sqlx::query_as::<_, super::home_link::LinkRow>(
            "SELECT * FROM profile_links WHERE profile_id = $1 AND state = 'active' ORDER BY id",
        )
        .bind(profile_id)
        .fetch_all(&mut **c)
        .await
        .convert_error()?;
        let links: Vec<HomeLink> = links.into_iter().map(Into::into).collect();
        let state = selection_state(&links, &client.client_id, account_id, role);
        let same = links
            .iter()
            .find(|l| l.client_id.as_deref() == Some(client.client_id.as_str()));
        let holder = links.iter().find(|l| l.perm_collection);
        let collection = match (holder, same) {
            (None, _) => CollectionHolder::None,
            (Some(h), Some(s)) if h.id == s.id => CollectionHolder::SameClient,
            (Some(h), _) => CollectionHolder::Other {
                host: h.origin.clone(),
            },
        };
        let unselectable = if matches!(role, Some(r) if !can_manage_links(r)) {
            Some(UnselectableReason::OrgRole)
        } else if !available {
            Some(UnselectableReason::ProfileUnavailable)
        } else {
            None
        };
        out.push(ProfileChoice {
            profile_nanoid: row.get("nanoid"),
            display_name: display
                .filter(|d| !d.is_empty())
                .or_else(|| username.clone())
                .unwrap_or(account_name),
            username,
            icon_url: row.get("icon_url"),
            unselectable,
            state,
            same_client_link_id: same.map(|l| l.id.clone()),
            collection,
            stored_private: same.is_some_and(|l| l.perm_receive_private),
        });
    }
    Ok(out)
}

fn attempt_from_row(
    row: &sqlx::postgres::PgRow,
) -> error_stack::Result<AttemptRecord, KernelError> {
    let accept: serde_json::Value = row.get("accept_content");
    let accept: StoredAccept = serde_json::from_value(accept)
        .map_err(|e| Report::new(KernelError::Internal).attach_printable(e.to_string()))?;
    let mode: String = row.get("mode");
    let state: String = row.get("state");
    Ok(AttemptRecord {
        id: row.get("id"),
        subject: row.get("subject"),
        client_id: row.get("client_id"),
        origin: row.get("origin"),
        profile_name: row.get("profile_name"),
        link_id: row.get("link_id"),
        submission_id: row.get("submission_id"),
        mode: LinkMode::parse(&mode)
            .ok_or_else(|| Report::new(KernelError::Internal).attach_printable("bad mode"))?,
        include_private: row.get("include_private"),
        state: if state == "verified" {
            AttemptState::Verified
        } else {
            AttemptState::Committed
        },
        redirect_to: row.get("redirect_to"),
        accept,
    })
}

async fn attempt_by_digest(
    c: &mut PostgresConnection,
    digest: &str,
) -> error_stack::Result<Option<AttemptRecord>, KernelError> {
    sqlx::query("SELECT * FROM link_consent_attempts WHERE challenge_digest = $1")
        .bind(digest)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?
        .map(|row| attempt_from_row(&row))
        .transpose()
}

async fn attempt_by_id(
    c: &mut PostgresConnection,
    id: &str,
) -> error_stack::Result<Option<AttemptRecord>, KernelError> {
    sqlx::query("SELECT * FROM link_consent_attempts WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?
        .map(|row| attempt_from_row(&row))
        .transpose()
}

async fn prior_of(
    c: &mut PostgresConnection,
    digest: &str,
    session_subject: &str,
    submission_id: &str,
    body_digest: &str,
) -> error_stack::Result<Prior, KernelError> {
    // The attempt and the submission are read by ONE statement, i.e. from one snapshot: a commit that
    // lands between two separate reads would show a committed submission without its attempt.
    #[cfg(test)]
    stop::at(digest, "prior_between").await;
    // The switch state of the challenge (D121) is read by the same statement, so that a recorded
    // submission (a refusal included) is always weighed against the same snapshot as the redemption.
    let row = sqlx::query(
        "SELECT a.*, s.subject AS s_subject, s.body_digest AS s_body_digest, s.result AS s_result, \
                s.profile_name AS s_profile_name, (s.submission_id IS NOT NULL) AS s_present, \
                (ch.switch_ticket_used_at IS NOT NULL) AS ch_redeemed, \
                ch.switch_subject AS ch_switch_subject \
           FROM (SELECT 1) one \
           LEFT JOIN link_consent_attempts a ON a.challenge_digest = $1 \
           LEFT JOIN link_consent_submissions s ON s.challenge_digest = $1 AND s.submission_id = $2 \
           LEFT JOIN link_consent_challenges ch ON ch.challenge_digest = $1",
    )
    .bind(digest)
    .bind(submission_id)
    .fetch_one(&mut **c)
    .await
    .convert_error()?;
    let attempt = if row.get::<Option<String>, _>("id").is_some() {
        Some(attempt_from_row(&row)?)
    } else {
        None
    };
    let submission = row.get::<bool, _>("s_present").then_some(&row);
    let recorded_subject = match (&attempt, submission) {
        (Some(a), _) => Some(a.subject.clone()),
        (None, Some(s)) => Some(s.get::<String, _>("s_subject")),
        (None, None) => None,
    };
    if recorded_subject.is_some_and(|s| s != session_subject) {
        return Ok(Prior::SubjectMismatch);
    }
    if let Some(s) = submission {
        if s.get::<String, _>("s_body_digest") != body_digest {
            return Ok(Prior::BodyMismatch);
        }
        let result: String = s.get("s_result");
        if result == "committed" {
            let attempt = attempt.ok_or_else(|| {
                Report::new(KernelError::Internal)
                    .attach_printable("committed submission without attempt")
            })?;
            return Ok(Prior::Resend(attempt));
        }
        let kind = RecordedKind::parse(&result)
            .ok_or_else(|| Report::new(KernelError::Internal).attach_printable("bad result"))?;
        return Ok(Prior::Recorded(RecordedResult {
            kind,
            profile_name: s.get("s_profile_name"),
        }));
    }
    if let Some(a) = attempt {
        return Ok(Prior::CommittedByOther(a));
    }
    if row.get::<Option<bool>, _>("ch_redeemed") == Some(true) {
        let switch_subject: Option<String> = row.get("ch_switch_subject");
        let switch_subject = switch_subject.ok_or_else(|| {
            Report::new(KernelError::Internal)
                .attach_printable("a redeemed challenge without its switch subject")
        })?;
        return Ok(Prior::Abandoned { switch_subject });
    }
    Ok(Prior::Fresh)
}

async fn try_lock_challenge(
    c: &mut PostgresConnection,
    digest: &str,
) -> error_stack::Result<bool, KernelError> {
    sqlx::query_scalar(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('emumet/link-consent/' || $1, 0))",
    )
    .bind(digest)
    .fetch_one(&mut **c)
    .await
    .convert_error()
}

async fn record_rejection(
    c: &mut PostgresConnection,
    request: &CommitRequest,
    result: RecordedResult,
) -> error_stack::Result<CommitOutcome, KernelError> {
    sqlx::query(
        "INSERT INTO link_consent_submissions (challenge_digest, submission_id, subject, body_digest, result, profile_name) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&request.challenge_digest)
    .bind(&request.submission_id)
    .bind(&request.subject)
    .bind(&request.body_digest)
    .bind(result.kind.as_str())
    .bind(&result.profile_name)
    .execute(&mut **c)
    .await
    .convert_error()?;
    Ok(CommitOutcome::Rejected(result))
}

impl LinkConsentStore for PostgresLinkConsentStore {
    type Connection = PostgresConnection;

    async fn list_choices(
        &self,
        c: &mut Self::Connection,
        subject: &str,
        client: &ClientSnapshot,
    ) -> error_stack::Result<Vec<ChoiceGroup>, KernelError> {
        let actor = personal_accounts(c, subject).await?;
        let actor_ids: Vec<i64> = actor.accounts.iter().map(|a| *a.as_ref()).collect();
        let mut groups = Vec::new();
        if !actor_ids.is_empty() {
            let rows = sqlx::query(&format!(
                "SELECT {PROFILE_COLUMNS} FROM profiles p JOIN accounts a ON a.id = p.account_id \
                 LEFT JOIN images i ON i.id = p.icon_id WHERE p.account_id = ANY($1) ORDER BY p.id"
            ))
            .bind(&actor_ids)
            .fetch_all(&mut **c)
            .await
            .convert_error()?;
            let profiles = choices_of(c, rows, client, None).await?;
            if !profiles.is_empty() {
                groups.push(ChoiceGroup::Personal { profiles });
            }
            let orgs = sqlx::query(
                "SELECT m.org_account_id, a.name, m.role FROM organization_members m \
                 JOIN accounts a ON a.id = m.org_account_id \
                 WHERE m.member_account_id = ANY($1) AND m.status = 'active' \
                   AND a.kind = 'organization' AND a.deleted_at IS NULL ORDER BY a.name, a.id",
            )
            .bind(&actor_ids)
            .fetch_all(&mut **c)
            .await
            .convert_error()?;
            let mut merged: Vec<(i64, String, OrgRole)> = Vec::new();
            for row in orgs {
                let id: i64 = row.get("org_account_id");
                let role = parse_role(&row.get::<String, _>("role"))?;
                match merged.iter_mut().find(|(known, _, _)| *known == id) {
                    Some(existing) => {
                        if role_rank(role) > role_rank(existing.2) {
                            existing.2 = role;
                        }
                    }
                    None => merged.push((id, row.get("name"), role)),
                }
            }
            for (org_id, org_name, role) in merged {
                let rows = sqlx::query(&format!(
                    "SELECT {PROFILE_COLUMNS} FROM profiles p JOIN accounts a ON a.id = p.account_id \
                     LEFT JOIN images i ON i.id = p.icon_id WHERE p.account_id = $1 ORDER BY p.id"
                ))
                .bind(org_id)
                .fetch_all(&mut **c)
                .await
                .convert_error()?;
                let profiles = choices_of(c, rows, client, Some(role)).await?;
                if !profiles.is_empty() {
                    groups.push(ChoiceGroup::Organization {
                        org_name,
                        role,
                        profiles,
                    });
                }
            }
        }
        Ok(groups)
    }

    async fn record_challenge(
        &self,
        c: &mut Self::Connection,
        digest: &str,
        client: &ClientSnapshot,
        expires_at: OffsetDateTime,
    ) -> error_stack::Result<(), KernelError> {
        sqlx::query(
            "INSERT INTO link_consent_challenges (challenge_digest, client_id, origin, expires_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (challenge_digest) DO UPDATE SET client_id = EXCLUDED.client_id, \
                 origin = EXCLUDED.origin, expires_at = EXCLUDED.expires_at",
        )
        .bind(digest)
        .bind(&client.client_id)
        .bind(&client.origin)
        .bind(expires_at)
        .execute(&mut **c)
        .await
        .convert_error()?;
        sqlx::query(
            "DELETE FROM link_consent_challenges WHERE challenge_digest IN (\
                SELECT challenge_digest FROM link_consent_challenges \
                WHERE expires_at < clock_timestamp() - interval '1 day' LIMIT 100)",
        )
        .execute(&mut **c)
        .await
        .convert_error()?;
        Ok(())
    }

    async fn challenge_origin(
        &self,
        c: &mut Self::Connection,
        digest: &str,
    ) -> error_stack::Result<Option<String>, KernelError> {
        let attempt: Option<String> = sqlx::query_scalar(
            "SELECT origin FROM link_consent_attempts WHERE challenge_digest = $1",
        )
        .bind(digest)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?;
        if attempt.is_some() {
            return Ok(attempt);
        }
        sqlx::query_scalar("SELECT origin FROM link_consent_challenges WHERE challenge_digest = $1")
            .bind(digest)
            .fetch_optional(&mut **c)
            .await
            .convert_error()
    }

    async fn find_attempt(
        &self,
        c: &mut Self::Connection,
        digest: &str,
    ) -> error_stack::Result<Option<AttemptRecord>, KernelError> {
        attempt_by_digest(c, digest).await
    }

    async fn prior(
        &self,
        c: &mut Self::Connection,
        digest: &str,
        session_subject: &str,
        submission_id: &str,
        body_digest: &str,
    ) -> error_stack::Result<Prior, KernelError> {
        prior_of(c, digest, session_subject, submission_id, body_digest).await
    }

    async fn commit(
        &self,
        c: &mut Self::Connection,
        request: &CommitRequest,
    ) -> error_stack::Result<CommitOutcome, KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("a consent commit requires a transaction"));
        }
        if !try_lock_challenge(c, &request.challenge_digest).await? {
            return Ok(CommitOutcome::Busy);
        }
        let prior = prior_of(
            c,
            &request.challenge_digest,
            &request.subject,
            &request.submission_id,
            &request.body_digest,
        )
        .await?;
        if !matches!(prior, Prior::Fresh) {
            return Ok(CommitOutcome::Prior(prior));
        }

        let home = PostgresHomeLinkStore;
        let candidate = match home.owner_candidate(c, &request.profile_nanoid).await {
            Ok(found) => found,
            Err(e) if matches!(e.current_context(), KernelError::NotFound) => {
                return record_rejection(
                    c,
                    request,
                    RecordedResult {
                        kind: RecordedKind::ProfileUnavailable,
                        profile_name: None,
                    },
                )
                .await;
            }
            Err(e) => return Err(e),
        };
        let (profile, candidate_account) = candidate;
        home.lock_accounts(c, std::slice::from_ref(&candidate_account))
            .await?;
        home.lock_profiles(c, std::slice::from_ref(&profile))
            .await?;
        let owner = home.owner(c, &profile, &candidate_account).await?;
        PostgresProfileRelationshipLock
            .lock_profiles(c, std::slice::from_ref(&profile))
            .await?;

        let profile_row = sqlx::query(
            "SELECT display, username, (SELECT name FROM accounts WHERE id = p.account_id) AS account_name \
             FROM profiles p WHERE id = $1",
        )
        .bind(profile.as_ref())
        .fetch_one(&mut **c)
        .await
        .convert_error()?;
        let profile_name: String = profile_row
            .get::<Option<String>, _>("display")
            .filter(|d| !d.is_empty())
            .or_else(|| profile_row.get::<Option<String>, _>("username"))
            .unwrap_or_else(|| profile_row.get("account_name"));

        #[cfg(test)]
        stop::at(&request.challenge_digest, "before_membership").await;
        let actor = personal_accounts(c, &request.subject).await?;
        let kind = home
            .account_snapshot(c, &owner.account_id)
            .await?
            .map(|a| *a.kind());
        let Some(kind) = kind else {
            return Err(Report::new(KernelError::Concurrency)
                .attach_printable("incomplete Account stream; retry"));
        };
        let (role, actor_account) = match kind {
            AccountKind::Personal => {
                if !actor.accounts.contains(&owner.account_id) {
                    return record_rejection(
                        c,
                        request,
                        RecordedResult {
                            kind: RecordedKind::NotPermitted,
                            profile_name: None,
                        },
                    )
                    .await;
                }
                (None, owner.account_id.clone())
            }
            AccountKind::Organization => {
                match PostgresOrganizationRoleLock
                    .lock_active_role(c, &owner.account_id, &actor.accounts)
                    .await?
                {
                    Some((member, role)) if can_manage_links(role) => (Some(role), member),
                    _ => {
                        return record_rejection(
                            c,
                            request,
                            RecordedResult {
                                kind: RecordedKind::NotPermitted,
                                profile_name: None,
                            },
                        )
                        .await;
                    }
                }
            }
        };
        #[cfg(test)]
        stop::at(&request.challenge_digest, "after_membership").await;
        if !owner.active {
            return record_rejection(
                c,
                request,
                RecordedResult {
                    kind: RecordedKind::ProfileUnavailable,
                    profile_name: Some(profile_name),
                },
            )
            .await;
        }

        let links = home.list(c, &profile).await?;
        let current = selection_state(
            &links,
            &request.client.client_id,
            *owner.account_id.as_ref(),
            role,
        );
        if current != request.displayed {
            // "Moved to another service" only when the collection is now held by a client other than
            // the requesting one AND other than the client that held it on the screen. The same
            // client holding it through another link (X unlinked and linked again) is only stale.
            let same_holder = current.holder_link == request.displayed.holder_link
                || (current.holder_client.is_some()
                    && current.holder_client == request.displayed.holder_client);
            let moved = !same_holder
                && current.holder_link.is_some()
                && current.holder_client.as_deref() != Some(request.client.client_id.as_str())
                && current.holder_client.is_some();
            let result = if moved {
                RecordedResult {
                    kind: RecordedKind::CollectionMoved,
                    profile_name: Some(profile_name),
                }
            } else {
                RecordedResult {
                    kind: RecordedKind::SelectionStale,
                    profile_name: None,
                }
            };
            return record_rejection(c, request, result).await;
        }

        // The grant this commit creates must not be revoked by the Hydra revocation of the last
        // unlink of the same pair that may be in flight (docs/home-links.md, Hydra revocation).
        wait_pair_lock(c, &request.subject, &request.client.client_id).await?;
        let mode = current.mode();
        let same = links.iter().find(|l| {
            l.state == "active" && l.client_id.as_deref() == Some(request.client.client_id.as_str())
        });
        let stored_private = same.is_some_and(|l| l.perm_receive_private);
        let new_private = request.client.requests_private
            && match mode {
                LinkMode::Skip => stored_private,
                LinkMode::New | LinkMode::Required => request.include_private,
            };
        let effective_include = new_private;
        let grant_id = new_id();
        let actor_url = format!(
            "{}/ap/profiles/{}",
            request.public_base_url.trim_end_matches('/'),
            request.profile_nanoid
        );

        let released_from = links
            .iter()
            .find(|l| {
                l.state == "active" && l.perm_collection && Some(&l.id) != same.map(|s| &s.id)
            })
            .map(|l| l.id.clone());
        if let Some(holder) = &released_from {
            sqlx::query("UPDATE profile_links SET perm_collection = false WHERE id = $1")
                .bind(holder)
                .execute(&mut **c)
                .await
                .convert_error()?;
        }

        let (link_id, before) = match same {
            None => {
                let id = new_id();
                sqlx::query(
                    "INSERT INTO profile_links (id, profile_id, owner_account_id, registered_account_version, \
                        actor_snapshot, origin, state, client_id, connect_url, client_name, client_official, \
                        private_requested, perm_sign, perm_receive, perm_receive_private, perm_collection, \
                        grant_id, grant_seq, grant_subject, grant_consent_id) \
                     VALUES ($1, $2, $3, $4, $5, $6, 'active', $7, $8, $9, $10, $11, true, true, $12, true, $13, 1, $14, $15)",
                )
                .bind(&id)
                .bind(profile.as_ref())
                .bind(owner.account_id.as_ref())
                .bind(owner.account_version.as_ref())
                .bind(&actor_url)
                .bind(&request.client.origin)
                .bind(&request.client.client_id)
                .bind(&request.client.connect_url)
                .bind(&request.client.name)
                .bind(request.client.official)
                .bind(request.client.requests_private)
                .bind(new_private)
                .bind(&grant_id)
                .bind(&request.subject)
                .bind(&request.challenge_digest)
                .execute(&mut **c)
                .await
                .convert_error()?;
                (id, None)
            }
            Some(link) => {
                let id = link.id.clone();
                if !new_private {
                    PostgresLinkPrivateSetting
                        .set_receive_private(c, &id, false)
                        .await?;
                }
                sqlx::query(
                    "UPDATE profile_links SET connect_url = $2, client_name = $3, client_official = $4, \
                        private_requested = $5, perm_sign = true, perm_receive = true, perm_collection = true, \
                        grant_id = $6, grant_seq = grant_seq + 1, grant_subject = $7, grant_consent_id = $8 \
                     WHERE id = $1",
                )
                .bind(&id)
                .bind(&request.client.connect_url)
                .bind(&request.client.name)
                .bind(request.client.official)
                .bind(request.client.requests_private)
                .bind(&grant_id)
                .bind(&request.subject)
                .bind(&request.challenge_digest)
                .execute(&mut **c)
                .await
                .convert_error()?;
                if new_private {
                    match PostgresLinkPrivateSetting
                        .set_receive_private(c, &id, true)
                        .await?
                    {
                        PrivateSettingOutcome::Changed { .. }
                        | PrivateSettingOutcome::Unchanged => {}
                        other => {
                            return Err(Report::new(KernelError::Internal)
                                .attach_printable(format!("private setting refused: {other:?}")))
                        }
                    }
                }
                (id, Some(audit_snapshot(link)))
            }
        };

        let after = serde_json::json!({
            "mode": mode.as_str(),
            "permissions": {
                "sign": true, "receive": true, "receive_private": new_private, "collection": true,
            },
            "private_requested": request.client.requests_private,
            "collection_released_from": released_from,
            "client_id": request.client.client_id,
        });
        PostgresLinkAuditStore
            .record(
                c,
                &LinkAuditEntry {
                    kind: LinkAuditKind::Consented,
                    link_id: link_id.clone(),
                    profile_id: *profile.as_ref(),
                    actor_account: actor_account.clone(),
                    actor_subject: Some(request.subject.clone()),
                    actor_role: role,
                    before,
                    after: Some(after),
                },
            )
            .await?;

        let accept = StoredAccept {
            grant_scope: request.grant_scope.clone(),
            grant_access_token_audience: request.grant_access_token_audience.clone(),
            link_id: link_id.clone(),
            profile_actor: actor_url,
            grant_id: grant_id.clone(),
        };
        let attempt_id = new_id();
        sqlx::query(
            "INSERT INTO link_consent_attempts (id, challenge_digest, subject, client_id, origin, profile_id, \
                profile_name, link_id, submission_id, mode, include_private, new_grant_id, accept_content, state) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'committed')",
        )
        .bind(&attempt_id)
        .bind(&request.challenge_digest)
        .bind(&request.subject)
        .bind(&request.client.client_id)
        .bind(&request.client.origin)
        .bind(profile.as_ref())
        .bind(&profile_name)
        .bind(&link_id)
        .bind(&request.submission_id)
        .bind(mode.as_str())
        .bind(effective_include)
        .bind(&grant_id)
        .bind(serde_json::to_value(&accept).map_err(|e| {
            Report::new(KernelError::Internal).attach_printable(e.to_string())
        })?)
        .execute(&mut **c)
        .await
        .convert_error()?;
        sqlx::query(
            "INSERT INTO link_consent_submissions (challenge_digest, submission_id, subject, body_digest, result, attempt_id) \
             VALUES ($1, $2, $3, $4, 'committed', $5)",
        )
        .bind(&request.challenge_digest)
        .bind(&request.submission_id)
        .bind(&request.subject)
        .bind(&request.body_digest)
        .bind(&attempt_id)
        .execute(&mut **c)
        .await
        .convert_error()?;
        let record = attempt_by_id(c, &attempt_id).await?.ok_or_else(|| {
            Report::new(KernelError::Internal)
                .attach_printable("attempt vanished inside its commit")
        })?;
        Ok(CommitOutcome::Committed(record))
    }

    async fn redeemed_switch_subject(
        &self,
        c: &mut Self::Connection,
        digest: &str,
    ) -> error_stack::Result<Option<String>, KernelError> {
        sqlx::query_scalar(
            "SELECT switch_subject FROM link_consent_challenges \
              WHERE challenge_digest = $1 AND switch_ticket_used_at IS NOT NULL",
        )
        .bind(digest)
        .fetch_optional(&mut **c)
        .await
        .convert_error()
    }

    async fn issue_switch_ticket(
        &self,
        c: &mut Self::Connection,
        request: &SwitchIssue,
    ) -> error_stack::Result<SwitchIssueOutcome, KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("a switch ticket is issued inside a transaction"));
        }
        if !try_lock_challenge(c, &request.challenge_digest).await? {
            return Ok(SwitchIssueOutcome::Busy);
        }
        #[cfg(test)]
        stop::at(&request.challenge_digest, "switch_issue_locked").await;
        if attempt_by_digest(c, &request.challenge_digest)
            .await?
            .is_some()
        {
            return Ok(SwitchIssueOutcome::Committed);
        }
        let written = sqlx::query(
            "INSERT INTO link_consent_challenges (challenge_digest, client_id, origin, expires_at, \
                switch_ticket_digest, switch_ticket_expires_at, switch_subject) \
             VALUES ($1, $2, $3, $4, $5, clock_timestamp() + make_interval(secs => $6), $7) \
             ON CONFLICT (challenge_digest) DO UPDATE SET \
                switch_ticket_digest = EXCLUDED.switch_ticket_digest, \
                switch_ticket_expires_at = EXCLUDED.switch_ticket_expires_at, \
                switch_subject = COALESCE(link_consent_challenges.switch_subject, EXCLUDED.switch_subject) \
             WHERE link_consent_challenges.switch_ticket_used_at IS NULL",
        )
        .bind(&request.challenge_digest)
        .bind(&request.client.client_id)
        .bind(&request.client.origin)
        .bind(request.challenge_expires_at)
        .bind(&request.ticket_digest)
        .bind(request.ticket_ttl.as_secs_f64())
        .bind(&request.subject)
        .execute(&mut **c)
        .await
        .convert_error()?;
        if written.rows_affected() == 1 {
            return Ok(SwitchIssueOutcome::Issued);
        }
        match self
            .redeemed_switch_subject(c, &request.challenge_digest)
            .await?
        {
            Some(switch_subject) => Ok(SwitchIssueOutcome::Redeemed { switch_subject }),
            None => Err(Report::new(KernelError::Internal).attach_printable(
                "a switch ticket was not written and the challenge is not redeemed",
            )),
        }
    }

    async fn precheck_switch_ticket(
        &self,
        c: &mut Self::Connection,
        digest: &str,
        ticket_digest: &str,
    ) -> error_stack::Result<SwitchPrecheck, KernelError> {
        let row = sqlx::query(
            "SELECT client_id, switch_subject FROM link_consent_challenges \
              WHERE challenge_digest = $1 AND switch_ticket_digest = $2 \
                AND switch_ticket_used_at IS NULL AND switch_ticket_expires_at > clock_timestamp() \
                AND NOT EXISTS (SELECT 1 FROM link_consent_attempts WHERE challenge_digest = $1)",
        )
        .bind(digest)
        .bind(ticket_digest)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?;
        Ok(match row {
            Some(row) => SwitchPrecheck::Valid {
                client_id: row.get("client_id"),
                switch_subject: row.get("switch_subject"),
            },
            None => SwitchPrecheck::Invalid,
        })
    }

    async fn redeem_switch_ticket(
        &self,
        c: &mut Self::Connection,
        request: &SwitchRedeem,
    ) -> error_stack::Result<SwitchRedeemOutcome, KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("a switch ticket is redeemed inside a transaction"));
        }
        if !try_lock_challenge(c, &request.challenge_digest).await? {
            return Ok(SwitchRedeemOutcome::Busy);
        }
        #[cfg(test)]
        stop::at(&request.challenge_digest, "switch_redeem_locked").await;
        let updated = sqlx::query(
            "UPDATE link_consent_challenges SET switch_ticket_used_at = clock_timestamp() \
              WHERE challenge_digest = $1 AND switch_ticket_digest = $2 AND switch_ticket_used_at IS NULL \
                AND switch_ticket_expires_at > clock_timestamp() AND client_id = $3 AND switch_subject = $4 \
                AND NOT EXISTS (SELECT 1 FROM link_consent_attempts WHERE challenge_digest = $1)",
        )
        .bind(&request.challenge_digest)
        .bind(&request.ticket_digest)
        .bind(&request.client_id)
        .bind(&request.switch_subject)
        .execute(&mut **c)
        .await
        .convert_error()?;
        Ok(if updated.rows_affected() == 1 {
            SwitchRedeemOutcome::Redeemed
        } else {
            SwitchRedeemOutcome::Invalid
        })
    }

    async fn acquire_accept(
        &self,
        c: &mut Self::Connection,
        attempt_id: &str,
        lease: std::time::Duration,
    ) -> error_stack::Result<Option<(AttemptRecord, String)>, KernelError> {
        let owner = new_id();
        let row = sqlx::query(
            "UPDATE link_consent_attempts \
                SET accept_lease_until = clock_timestamp() + make_interval(secs => $2), \
                    accept_lease_owner = $3 \
              WHERE id = $1 AND state = 'committed' \
                AND (accept_lease_until IS NULL OR accept_lease_until <= clock_timestamp()) \
          RETURNING *",
        )
        .bind(attempt_id)
        .bind(lease.as_secs_f64())
        .bind(&owner)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?;
        row.map(|r| attempt_from_row(&r).map(|a| (a, owner)))
            .transpose()
    }

    async fn finish_accept(
        &self,
        c: &mut Self::Connection,
        attempt_id: &str,
        lease_owner: &str,
        redirect_to: &str,
    ) -> error_stack::Result<AttemptRecord, KernelError> {
        sqlx::query(
            "UPDATE link_consent_attempts \
                SET state = 'verified', redirect_to = $2, verified_at = clock_timestamp(), \
                    accept_lease_until = NULL, accept_lease_owner = NULL \
              WHERE id = $1 AND redirect_to IS NULL AND accept_lease_owner = $3",
        )
        .bind(attempt_id)
        .bind(redirect_to)
        .bind(lease_owner)
        .execute(&mut **c)
        .await
        .convert_error()?;
        attempt_by_id(c, attempt_id)
            .await?
            .ok_or_else(|| Report::new(KernelError::NotFound))
    }

    async fn release_accept(
        &self,
        c: &mut Self::Connection,
        attempt_id: &str,
        lease_owner: &str,
    ) -> error_stack::Result<(), KernelError> {
        sqlx::query(
            "UPDATE link_consent_attempts SET accept_lease_until = NULL, accept_lease_owner = NULL \
              WHERE id = $1 AND state = 'committed' AND accept_lease_owner = $2",
        )
        .bind(attempt_id)
        .bind(lease_owner)
        .execute(&mut **c)
        .await
        .convert_error()?;
        Ok(())
    }
}

impl LinkPrivateSetting for PostgresLinkPrivateSetting {
    type Connection = PostgresConnection;

    async fn set_receive_private(
        &self,
        c: &mut Self::Connection,
        link_id: &str,
        enabled: bool,
    ) -> error_stack::Result<PrivateSettingOutcome, KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("the private setting changes inside a transaction"));
        }
        let row = sqlx::query(
            "SELECT profile_id, owner_account_id, state, generation, perm_receive, \
                    perm_receive_private, private_requested \
               FROM profile_links WHERE id = $1 FOR UPDATE",
        )
        .bind(link_id)
        .fetch_optional(&mut **c)
        .await
        .convert_error()?;
        let Some(row) = row else {
            return Ok(PrivateSettingOutcome::NotActive);
        };
        if row.get::<String, _>("state") != "active" {
            return Ok(PrivateSettingOutcome::NotActive);
        }
        let on: bool = row.get("perm_receive_private");
        if enabled {
            if on {
                return Ok(PrivateSettingOutcome::Unchanged);
            }
            if !row.get::<bool, _>("private_requested") || !row.get::<bool, _>("perm_receive") {
                return Ok(PrivateSettingOutcome::Refused);
            }
            sqlx::query("UPDATE profile_links SET perm_receive_private = true WHERE id = $1")
                .bind(link_id)
                .execute(&mut **c)
                .await
                .convert_error()?;
            return Ok(PrivateSettingOutcome::Changed {
                cancelled_bodies: 0,
            });
        }
        if on {
            sqlx::query("UPDATE profile_links SET perm_receive_private = false WHERE id = $1")
                .bind(link_id)
                .execute(&mut **c)
                .await
                .convert_error()?;
        }
        let cancelled = cancel_unsent_private(
            c,
            link_id,
            row.get("generation"),
            row.get("profile_id"),
            row.get("owner_account_id"),
        )
        .await?;
        Ok(if on || cancelled > 0 {
            PrivateSettingOutcome::Changed {
                cancelled_bodies: cancelled,
            }
        } else {
            PrivateSettingOutcome::Unchanged
        })
    }
}

impl OrganizationRoleLock for PostgresOrganizationRoleLock {
    type Connection = PostgresConnection;

    async fn lock_active_role(
        &self,
        c: &mut Self::Connection,
        organization: &AccountId,
        members: &[AccountId],
    ) -> error_stack::Result<Option<(AccountId, OrgRole)>, KernelError> {
        if !c.is_transaction() {
            return Err(Report::new(KernelError::Internal)
                .attach_printable("the membership lock lives until the transaction ends"));
        }
        let ids: Vec<i64> = members.iter().map(|m| *m.as_ref()).collect();
        let rows = sqlx::query(
            "SELECT member_account_id, role FROM organization_members \
             WHERE org_account_id = $1 AND member_account_id = ANY($2) AND status = 'active' \
             ORDER BY member_account_id FOR SHARE",
        )
        .bind(organization.as_ref())
        .bind(&ids)
        .fetch_all(&mut **c)
        .await
        .convert_error()?;
        let mut best: Option<(AccountId, OrgRole)> = None;
        for row in rows {
            let role = parse_role(&row.get::<String, _>("role"))?;
            if best
                .as_ref()
                .is_none_or(|(_, r)| role_rank(role) > role_rank(*r))
            {
                best = Some((AccountId::new(row.get::<i64, _>("member_account_id")), role));
            }
        }
        Ok(best)
    }
}

impl LinkAuditStore for PostgresLinkAuditStore {
    type Connection = PostgresConnection;

    async fn record(
        &self,
        c: &mut Self::Connection,
        entry: &LinkAuditEntry,
    ) -> error_stack::Result<(), KernelError> {
        sqlx::query(
            "INSERT INTO link_audits (kind, link_id, profile_id, actor_account_id, actor_subject, actor_role, before_value, after_value) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(entry.kind.as_str())
        .bind(&entry.link_id)
        .bind(entry.profile_id)
        .bind(entry.actor_account.as_ref())
        .bind(&entry.actor_subject)
        .bind(entry.actor_role.map(role_str))
        .bind(&entry.before)
        .bind(&entry.after)
        .execute(&mut **c)
        .await
        .convert_error()?;
        Ok(())
    }
}

impl kernel::interfaces::link_consent::DependOnLinkConsentStore for PostgresDatabase {
    type LinkConsentStore = PostgresLinkConsentStore;
    fn link_consent_store(&self) -> &Self::LinkConsentStore {
        &PostgresLinkConsentStore
    }
}
impl kernel::interfaces::link_consent::DependOnLinkPrivateSetting for PostgresDatabase {
    type LinkPrivateSetting = PostgresLinkPrivateSetting;
    fn link_private_setting(&self) -> &Self::LinkPrivateSetting {
        &PostgresLinkPrivateSetting
    }
}
impl kernel::interfaces::link_consent::DependOnOrganizationRoleLock for PostgresDatabase {
    type OrganizationRoleLock = PostgresOrganizationRoleLock;
    fn organization_role_lock(&self) -> &Self::OrganizationRoleLock {
        &PostgresOrganizationRoleLock
    }
}
impl kernel::interfaces::link_consent::DependOnLinkAuditStore for PostgresDatabase {
    type LinkAuditStore = PostgresLinkAuditStore;
    fn link_audit_store(&self) -> &Self::LinkAuditStore {
        &PostgresLinkAuditStore
    }
}

/// Test-only stop points inside the consent commit (compiled into the driver's own test build only,
/// never into the server binary). A test arms a point for one challenge; the commit then waits
/// there until the test lets it go, so that another connection can race the commit.
#[cfg(test)]
pub(crate) mod stop {
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;

    type Entry = (String, &'static str, Arc<Notify>, Arc<Notify>);
    static ARMED: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

    /// Returns (reached, proceed): `reached` fires when the commit is at the point, the commit
    /// continues after `proceed.notify_one()`.
    pub(crate) fn arm(digest: &str, point: &'static str) -> (Arc<Notify>, Arc<Notify>) {
        let (reached, proceed) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        ARMED
            .lock()
            .unwrap()
            .push((digest.to_owned(), point, reached.clone(), proceed.clone()));
        (reached, proceed)
    }

    pub(crate) async fn at(digest: &str, point: &'static str) {
        // One shot: the entry is consumed so that a later commit of the same challenge is not held.
        let hit = {
            let mut armed = ARMED.lock().unwrap();
            armed
                .iter()
                .position(|e| e.0 == digest && e.1 == point)
                .map(|i| armed.remove(i))
                .map(|e| (e.2, e.3))
        };
        if let Some((reached, proceed)) = hit {
            reached.notify_one();
            proceed.notified().await;
        }
    }
}
