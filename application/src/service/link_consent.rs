//! The link consent use case (D102-D111, host contract `link-consent-api`).
//!
//! Order of every selection (R1): subject -> recorded submission -> committed challenge -> Hydra
//! checks -> one database commit -> accept with the stored content. The commit is the only point
//! of no return; a failure after it is retried from the stored content, never undone.
use super::login_consent::login::verified_session;
use super::login_consent::{ConsentOutcome, ConsentUseCase, LoginConsentError};
use base64::Engine as _;
use kernel::interfaces::config::{DependOnHydraAuthorizeEndpoint, DependOnPublicBaseUrl};
use kernel::interfaces::database::{
    DatabaseConnection, DependOnTransactionManager, TransactionManager,
};
use kernel::interfaces::link_consent::*;
use kernel::interfaces::login_consent::{
    AcceptConsent, ConsentChallenge, ConsentRequest, DependOnIdentitySessionVerifier,
    OAuth2FlowGateway, Rejection, UpstreamErrorKind,
};
use kernel::prelude::entity::OrgRole;
use kernel::KernelError;
use std::future::Future;
use time::OffsetDateTime;
use url::Url;

const SELECTION_PURPOSE: &str = "selection";
const RESUME_PURPOSE: &str = "resume";
/// Longer than one Hydra call (`driver::hydra::ACCEPT_TIMEOUT`): a lease outlives its accept.
const ACCEPT_LEASE: std::time::Duration = std::time::Duration::from_secs(20);
/// Observed acceptance window of a consent request (V0-H2: about 30 minutes).
const CHALLENGE_WINDOW: time::Duration = time::Duration::minutes(30);
/// How long a switch ticket (D121) can be redeemed, by the database clock.
const SWITCH_TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

#[derive(Debug)]
pub enum LinkConsentError {
    /// 403 `not_permitted`: no valid session, another subject, or no right to the Profile.
    NotPermitted,
    /// 400 `invalid_scope` / `invalid_request`: the request cannot be granted; Hydra was told to
    /// reject it and `redirect_to` is where the client continues.
    Rejected {
        code: &'static str,
        description: String,
        redirect_to: Option<String>,
    },
    CollectionMoved {
        profile_name: String,
    },
    SelectionStale,
    ProfileUnavailable,
    SubmissionMismatch,
    ConsentCommitted(CommittedView),
    ConsentInProgress,
    /// 410 `consent_expired`: before the commit.
    Expired {
        return_origin: Option<String>,
    },
    /// 410 `consent_restart_required`: committed, and Hydra no longer accepts the request.
    RestartRequired {
        return_origin: Option<String>,
    },
    /// 5xx: a failure of Hydra or of the database. Safe to retry with the same input.
    Unavailable(String),
    Login(LoginConsentError),
    /// 422 `switch_unavailable`: the challenge cannot be continued by another account (committed,
    /// not a link consent, or no continuation URL can be derived). Nothing was written.
    SwitchUnavailable,
    /// 409 `switch_ticket_invalid`: the ticket does not (or no longer) redeem this challenge.
    SwitchTicketInvalid,
}

impl From<error_stack::Report<KernelError>> for LinkConsentError {
    fn from(report: error_stack::Report<KernelError>) -> Self {
        tracing::error!("link consent storage failure: {report:?}");
        LinkConsentError::Unavailable("storage".to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedView {
    pub profile_name: String,
    pub include_private: bool,
    pub resume_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedConsent {
    pub redirect_to: String,
    pub mode: LinkMode,
}

#[derive(Debug, Clone)]
pub struct PageClient {
    pub client_id: String,
    pub name: Option<String>,
    pub logo_uri: Option<String>,
    pub origin: String,
    pub official: bool,
}

#[derive(Debug, Clone)]
pub struct PageProfile {
    pub profile_id: String,
    pub display_name: String,
    pub username: Option<String>,
    pub icon_url: Option<String>,
    pub selectable: bool,
    pub reason: Option<&'static str>,
    pub mode: Option<LinkMode>,
    pub same_client_link_id: Option<String>,
    pub collection: Option<CollectionHolder>,
    pub private_initial: Option<bool>,
    pub selection_token: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PageGroup {
    Personal {
        profiles: Vec<PageProfile>,
    },
    Organization {
        org_name: String,
        role: OrgRole,
        profiles: Vec<PageProfile>,
    },
}

#[derive(Debug, Clone)]
pub struct LinkConsentPage {
    pub client: PageClient,
    pub requests_private: bool,
    pub groups: Vec<PageGroup>,
}

pub enum LinkConsentBegin {
    /// Not a link consent: the generic outcome, unchanged.
    Generic(ConsentOutcome),
    Page(Box<LinkConsentPage>),
    Committed(CommittedView),
}

#[derive(Debug, Clone)]
pub struct LinkSelection {
    pub consent_challenge: String,
    pub submission_id: String,
    pub profile_id: String,
    pub selection_token: String,
    pub include_private: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct SelectionPayload {
    digest: String,
    subject: String,
    profile: String,
    state: SelectionState,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ResumePayload {
    digest: String,
    attempt: String,
    subject: String,
}

/// Why a request cannot be granted (D105-5, E9).
#[derive(Debug, PartialEq, Eq)]
pub struct Violation {
    pub code: &'static str,
    pub description: String,
}

pub fn signing_audience(public_base_url: &str) -> String {
    format!(
        "{}/internal/emumet/sign",
        public_base_url.trim_end_matches('/')
    )
}

/// `https://host[:port]` of a registered origin; `None` for anything else.
pub fn normalize_origin(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !(url.path().is_empty() || url.path() == "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

/// `connect_url` is kept only when it is an HTTPS URL of the registered origin (D106).
pub fn checked_connect_url(value: Option<&str>, origin: &str) -> Option<String> {
    let url = Url::parse(value?).ok()?;
    (url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.origin().ascii_serialization() == origin)
        .then(|| url.to_string())
}

/// Judges a consent request of the trusted provider response: the audience, the required scopes
/// and the three conditions of a refresh token (registration, request and grant).
pub fn inspect_request(
    request: &ConsentRequest,
    public_base_url: &str,
) -> Result<ClientSnapshot, Violation> {
    let client = request.client.as_ref().ok_or_else(|| Violation {
        code: "invalid_request",
        description: "the consent request has no client".to_owned(),
    })?;
    let client_id = client
        .client_id
        .clone()
        .filter(|id| !id.is_empty() && id.len() <= 256)
        .ok_or_else(|| Violation {
            code: "invalid_request",
            description: "the client has no id".to_owned(),
        })?;
    let origin = client
        .metadata_origin
        .as_deref()
        .and_then(normalize_origin)
        .ok_or_else(|| Violation {
            code: "invalid_request",
            description: "the client has no valid registered origin".to_owned(),
        })?;
    let audience = signing_audience(public_base_url);
    if !request
        .requested_access_token_audience
        .iter()
        .any(|a| a == &audience)
    {
        return Err(Violation {
            code: "invalid_request",
            description: "the signing audience was not requested".to_owned(),
        });
    }
    for required in REQUIRED_SCOPES {
        if !request.requested_scope.iter().any(|s| s == required) {
            return Err(Violation {
                code: "invalid_scope",
                description: format!("the scope {required} was not requested"),
            });
        }
    }
    if !client.grant_types.iter().any(|g| g == "refresh_token") {
        return Err(Violation {
            code: "invalid_scope",
            description: "the client is not registered for the refresh_token grant".to_owned(),
        });
    }
    if !request
        .requested_scope
        .iter()
        .any(|s| s == SCOPE_OFFLINE_ACCESS)
    {
        return Err(Violation {
            code: "invalid_scope",
            description: "offline_access was not requested".to_owned(),
        });
    }
    Ok(ClientSnapshot {
        client_id,
        name: client.client_name.clone(),
        logo_uri: client.logo_uri.clone(),
        connect_url: checked_connect_url(client.metadata_connect_url.as_deref(), &origin),
        origin,
        official: client.metadata_official,
        requests_private: request
            .requested_scope
            .iter()
            .any(|s| s == SCOPE_RECEIVE_PRIVATE),
    })
}

/// The URL that continues the client's authorization request after another account logged in
/// (D121, E11): the request the provider recorded, with every `prompt` replaced by `prompt=login`.
/// `None` unless the recorded URL is an absolute http(s) URL without credentials whose origin and
/// path are exactly the provider's authorization endpoint and that has exactly one `client_id`,
/// the client of the consent request. Other parameters keep their order; the fragment is dropped.
pub fn derive_resume_url(
    request_url: &str,
    client_id: &str,
    authorize_endpoint: &str,
) -> Option<String> {
    let request = Url::parse(request_url).ok()?;
    let endpoint = Url::parse(authorize_endpoint).ok()?;
    if !matches!(request.scheme(), "http" | "https")
        || request.host_str().is_none()
        || !request.username().is_empty()
        || request.password().is_some()
        || request.origin().ascii_serialization() != endpoint.origin().ascii_serialization()
        || request.path() != endpoint.path()
    {
        return None;
    }
    let mut client_ids = request
        .query_pairs()
        .filter(|(name, _)| name == "client_id");
    let only = client_ids.next()?;
    if client_ids.next().is_some() || only.1 != client_id {
        return None;
    }
    let kept: Vec<(String, String)> = request
        .query_pairs()
        .filter(|(name, _)| name != "prompt")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let mut resume = request.clone();
    resume.set_fragment(None);
    resume.set_query(None);
    {
        let mut query = resume.query_pairs_mut();
        for (name, value) in &kept {
            query.append_pair(name, value);
        }
        query.append_pair("prompt", "login");
    }
    Some(resume.to_string())
}

fn new_switch_ticket() -> String {
    use rand::RngCore as _;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn mode_private_initial(mode: LinkMode, requests_private: bool, stored: bool) -> Option<bool> {
    match mode {
        LinkMode::New => Some(requests_private),
        LinkMode::Required => Some(stored),
        LinkMode::Skip => None,
    }
}

type Conn<T> = <<T as kernel::interfaces::database::DependOnDatabaseConnection>::DatabaseConnection as DatabaseConnection>::Connection;

pub trait LinkConsentUseCase:
    ConsentUseCase
    + DependOnIdentitySessionVerifier
    + DependOnLinkConsentStore
    + DependOnLinkConsentSealer
    + DependOnTransactionManager
    + DependOnPublicBaseUrl
    + DependOnHydraAuthorizeEndpoint
    + Clone
    + 'static
{
    /// `POST /oauth2/consent/link/switch/ticket` (R-T): issues the one-time ticket that lets
    /// another account continue this challenge. Returns the ticket.
    fn link_consent_switch_ticket(
        &self,
        challenge: ConsentChallenge,
        cookie_header: String,
    ) -> impl Future<Output = Result<String, LinkConsentError>> + Send {
        let this = self.clone();
        async move { this.switch_ticket_inner(challenge, cookie_header).await }
    }

    /// `POST /oauth2/consent/link/switch/redeem` (R-X): consumes the ticket for another account's
    /// session and returns the URL that continues the client's authorization request.
    fn link_consent_switch_redeem(
        &self,
        challenge: ConsentChallenge,
        switch_ticket: String,
        cookie_header: String,
    ) -> impl Future<Output = Result<String, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            this.switch_redeem_inner(challenge, switch_ticket, cookie_header)
                .await
        }
    }

    fn switch_ticket_inner(
        &self,
        challenge: ConsentChallenge,
        cookie_header: String,
    ) -> impl Future<Output = Result<String, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            // T1
            let Some(subject) = this.session_subject(&cookie_header).await else {
                return Err(LinkConsentError::NotPermitted);
            };
            let digest = this.digest_of(&challenge);
            // T2, T3
            let attempt = {
                let digest = digest.clone();
                this.read(move |c, w| {
                    Box::pin(async move { w.link_consent_store().find_attempt(c, &digest).await })
                })
                .await?
            };
            if let Some(attempt) = attempt {
                return Err(if attempt.subject == subject {
                    LinkConsentError::SwitchUnavailable
                } else {
                    LinkConsentError::NotPermitted
                });
            }
            this.reject_redeemed(&digest, &subject).await?;
            // T4, T5
            let request = this.hydra_request(&challenge, &digest).await?;
            if request.subject != subject {
                return Err(LinkConsentError::NotPermitted);
            }
            // T6: nothing is sent to Hydra for a challenge that cannot be continued.
            if !is_link_consent(&request.requested_scope) {
                return Err(LinkConsentError::SwitchUnavailable);
            }
            let Ok(client) = inspect_request(&request, this.public_base_url().as_str()) else {
                return Err(LinkConsentError::SwitchUnavailable);
            };
            this.resume_url_of(&request, &client.client_id)?;
            // T7, T8, T9
            let ticket = new_switch_ticket();
            let issue = SwitchIssue {
                challenge_digest: digest.clone(),
                ticket_digest: this.link_consent_sealer().digest(ticket.as_bytes()),
                subject: subject.clone(),
                client,
                challenge_expires_at: OffsetDateTime::now_utc() + CHALLENGE_WINDOW,
                ticket_ttl: SWITCH_TICKET_TTL,
            };
            let worker = this.clone();
            let outcome = this
                .transaction_manager()
                .transaction(move |c| {
                    Box::pin(async move {
                        worker
                            .link_consent_store()
                            .issue_switch_ticket(c, &issue)
                            .await
                    })
                })
                .await
                .map_err(LinkConsentError::from)?;
            match outcome {
                SwitchIssueOutcome::Issued => Ok(ticket),
                SwitchIssueOutcome::Busy => Err(LinkConsentError::ConsentInProgress),
                SwitchIssueOutcome::Committed => Err(LinkConsentError::SwitchUnavailable),
                SwitchIssueOutcome::Redeemed { switch_subject } => Err(this
                    .redeemed_answer(&digest, &subject, &switch_subject)
                    .await),
            }
        }
    }

    fn switch_redeem_inner(
        &self,
        challenge: ConsentChallenge,
        switch_ticket: String,
        cookie_header: String,
    ) -> impl Future<Output = Result<String, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            // X1
            let Some(subject) = this.session_subject(&cookie_header).await else {
                return Err(LinkConsentError::NotPermitted);
            };
            let digest = this.digest_of(&challenge);
            let ticket_digest = this.link_consent_sealer().digest(switch_ticket.as_bytes());
            // X2
            let precheck = {
                let (digest, ticket_digest) = (digest.clone(), ticket_digest.clone());
                this.read(move |c, w| {
                    Box::pin(async move {
                        w.link_consent_store()
                            .precheck_switch_ticket(c, &digest, &ticket_digest)
                            .await
                    })
                })
                .await?
            };
            let SwitchPrecheck::Valid {
                client_id,
                switch_subject,
            } = precheck
            else {
                return Err(LinkConsentError::SwitchTicketInvalid);
            };
            // X3: the account that issued the ticket came back; it continues the challenge as is.
            if subject == switch_subject {
                return Err(LinkConsentError::NotPermitted);
            }
            // X4, X5
            let request = this.hydra_request(&challenge, &digest).await?;
            let same_client = request.client.as_ref().and_then(|c| c.client_id.as_deref())
                == Some(client_id.as_str());
            if request.subject != switch_subject || !same_client {
                return Err(LinkConsentError::SwitchTicketInvalid);
            }
            // X6
            if !is_link_consent(&request.requested_scope) {
                return Err(LinkConsentError::SwitchUnavailable);
            }
            let resume_url = this.resume_url_of(&request, &client_id)?;
            // X7, X8, X9
            let redeem = SwitchRedeem {
                challenge_digest: digest,
                ticket_digest,
                client_id,
                switch_subject,
            };
            let worker = this.clone();
            let outcome = this
                .transaction_manager()
                .transaction(move |c| {
                    Box::pin(async move {
                        worker
                            .link_consent_store()
                            .redeem_switch_ticket(c, &redeem)
                            .await
                    })
                })
                .await
                .map_err(LinkConsentError::from)?;
            match outcome {
                SwitchRedeemOutcome::Redeemed => Ok(resume_url),
                SwitchRedeemOutcome::Busy => Err(LinkConsentError::ConsentInProgress),
                SwitchRedeemOutcome::Invalid => Err(LinkConsentError::SwitchTicketInvalid),
            }
        }
    }

    /// The continuation URL of a consent request; `SwitchUnavailable` when there is none.
    fn resume_url_of(
        &self,
        request: &ConsentRequest,
        client_id: &str,
    ) -> Result<String, LinkConsentError> {
        request
            .request_url
            .as_deref()
            .zip(self.hydra_authorize_endpoint().as_str())
            .and_then(|(url, endpoint)| derive_resume_url(url, client_id, endpoint))
            .ok_or(LinkConsentError::SwitchUnavailable)
    }

    /// 410 for the subject the challenge was issued for, 403 for anyone else.
    fn redeemed_answer(
        &self,
        digest: &str,
        subject: &str,
        switch_subject: &str,
    ) -> impl Future<Output = LinkConsentError> + Send {
        let this = self.clone();
        let digest = digest.to_owned();
        let same = subject == switch_subject;
        async move {
            if same {
                LinkConsentError::Expired {
                    return_origin: this.return_origin(digest).await,
                }
            } else {
                LinkConsentError::NotPermitted
            }
        }
    }

    /// Fails with the answer for a redeemed challenge (a terminal state), if it is one.
    fn reject_redeemed(
        &self,
        digest: &str,
        subject: &str,
    ) -> impl Future<Output = Result<(), LinkConsentError>> + Send {
        let this = self.clone();
        let digest = digest.to_owned();
        let subject = subject.to_owned();
        async move {
            let redeemed = {
                let digest = digest.clone();
                this.read(move |c, w| {
                    Box::pin(async move {
                        w.link_consent_store()
                            .redeemed_switch_subject(c, &digest)
                            .await
                    })
                })
                .await?
            };
            match redeemed {
                Some(switch_subject) => Err(this
                    .redeemed_answer(&digest, &subject, &switch_subject)
                    .await),
                None => Ok(()),
            }
        }
    }

    /// `GET /oauth2/consent`.
    fn link_consent_begin(
        &self,
        challenge: ConsentChallenge,
        cookie_header: String,
    ) -> impl Future<Output = Result<LinkConsentBegin, LinkConsentError>> + Send {
        let this = self.clone();
        async move { this.begin_inner(challenge, cookie_header).await }
    }

    /// `POST /oauth2/consent/link` with a selection.
    fn link_consent_select(
        &self,
        selection: LinkSelection,
        cookie_header: String,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        async move { this.select_inner(selection, cookie_header).await }
    }

    /// `POST /oauth2/consent/link` with a `resume_token`.
    fn link_consent_resume(
        &self,
        challenge: ConsentChallenge,
        resume_token: String,
        cookie_header: String,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            this.resume_inner(challenge, resume_token, cookie_header)
                .await
        }
    }

    fn session_subject(&self, cookie_header: &str) -> impl Future<Output = Option<String>> + Send {
        let cookie = cookie_header.to_owned();
        async move {
            verified_session(self.identity_session_verifier(), &cookie)
                .await
                .map(|s| s.identity_id)
        }
    }

    fn digest_of(&self, challenge: &ConsentChallenge) -> String {
        self.link_consent_sealer()
            .digest(challenge.as_str().as_bytes())
    }

    fn read<T, F>(&self, op: F) -> impl Future<Output = Result<T, LinkConsentError>> + Send
    where
        T: Send + 'static,
        F: for<'c> FnOnce(
                &'c mut Conn<Self>,
                Self,
            ) -> std::pin::Pin<
                Box<dyn Future<Output = error_stack::Result<T, KernelError>> + Send + 'c>,
            > + Send
            + 'static,
    {
        let this = self.clone();
        async move {
            let worker = this.clone();
            this.transaction_manager()
                .transaction(move |c| op(c, worker))
                .await
                .map_err(LinkConsentError::from)
        }
    }

    fn return_origin(&self, digest: String) -> impl Future<Output = Option<String>> + Send {
        let this = self.clone();
        async move {
            this.read(move |c, w| {
                Box::pin(async move { w.link_consent_store().challenge_origin(c, &digest).await })
            })
            .await
            .ok()
            .flatten()
        }
    }

    fn hydra_request(
        &self,
        challenge: &ConsentChallenge,
        digest: &str,
    ) -> impl Future<Output = Result<ConsentRequest, LinkConsentError>> + Send {
        let this = self.clone();
        let challenge = challenge.clone();
        let digest = digest.to_owned();
        async move {
            match this
                .oauth2_flow_gateway()
                .get_consent_request(&challenge)
                .await
            {
                Ok(request) => Ok(request),
                Err(e)
                    if matches!(
                        e.kind(),
                        UpstreamErrorKind::Status(401) | UpstreamErrorKind::Status(404)
                    ) =>
                {
                    Err(LinkConsentError::Expired {
                        return_origin: this.return_origin(digest).await,
                    })
                }
                Err(e) => {
                    tracing::error!("Failed to get consent request from the OAuth2 provider: {e}");
                    Err(LinkConsentError::Login(LoginConsentError::Upstream(e)))
                }
            }
        }
    }

    /// The violation of a request, after telling Hydra to reject it.
    fn reject_violation(
        &self,
        challenge: &ConsentChallenge,
        violation: Violation,
    ) -> impl Future<Output = LinkConsentError> + Send {
        let this = self.clone();
        let challenge = challenge.clone();
        async move {
            match this
                .oauth2_flow_gateway()
                .reject_consent(
                    &challenge,
                    &Rejection {
                        error: violation.code.to_owned(),
                        error_description: Some(violation.description.clone()),
                    },
                )
                .await
            {
                Ok(target) => LinkConsentError::Rejected {
                    code: violation.code,
                    description: violation.description,
                    redirect_to: Some(target.into_string()),
                },
                // An invalid request that Hydra could not be told about is a retryable failure,
                // not "rejected".
                Err(e) => {
                    tracing::warn!("Failed to reject an ungrantable link consent: {e}");
                    LinkConsentError::Unavailable(
                        "the consent rejection was not accepted".to_owned(),
                    )
                }
            }
        }
    }

    fn committed_view(
        &self,
        digest: &str,
        subject: &str,
        attempt: &AttemptRecord,
    ) -> Result<CommittedView, LinkConsentError> {
        let payload = serde_json::to_vec(&ResumePayload {
            digest: digest.to_owned(),
            attempt: attempt.id.clone(),
            subject: subject.to_owned(),
        })
        .map_err(|e| LinkConsentError::Unavailable(e.to_string()))?;
        Ok(CommittedView {
            profile_name: attempt.profile_name.clone(),
            include_private: attempt.include_private,
            resume_token: self.link_consent_sealer().seal(RESUME_PURPOSE, &payload)?,
        })
    }

    fn begin_inner(
        &self,
        challenge: ConsentChallenge,
        cookie_header: String,
    ) -> impl Future<Output = Result<LinkConsentBegin, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            let digest = this.digest_of(&challenge);
            let known = {
                let digest = digest.clone();
                this.read(move |c, w| {
                    Box::pin(async move { w.link_consent_store().find_attempt(c, &digest).await })
                })
                .await?
            };
            if let Some(attempt) = known {
                let subject = this.session_subject(&cookie_header).await;
                if subject.as_deref() != Some(attempt.subject.as_str()) {
                    return Err(LinkConsentError::NotPermitted);
                }
                return Ok(LinkConsentBegin::Committed(this.committed_view(
                    &digest,
                    &attempt.subject,
                    &attempt,
                )?));
            }
            // G2: a redeemed challenge is a terminal state; Hydra is not asked.
            let redeemed = {
                let digest = digest.clone();
                this.read(move |c, w| {
                    Box::pin(async move {
                        w.link_consent_store()
                            .redeemed_switch_subject(c, &digest)
                            .await
                    })
                })
                .await?
            };
            if let Some(switch_subject) = redeemed {
                let subject = this.session_subject(&cookie_header).await;
                return Err(match subject {
                    Some(subject) => {
                        this.redeemed_answer(&digest, &subject, &switch_subject)
                            .await
                    }
                    None => LinkConsentError::NotPermitted,
                });
            }
            let request = this.hydra_request(&challenge, &digest).await?;
            if !is_link_consent(&request.requested_scope) {
                return this
                    .settle_consent(&challenge, request)
                    .await
                    .map(LinkConsentBegin::Generic)
                    .map_err(LinkConsentError::Login);
            }
            // The session is checked against the Hydra subject BEFORE anything is sent to Hydra: a
            // request without a matching session is a 403, never a reject or a redirect.
            let subject = this.session_subject(&cookie_header).await;
            if subject.as_deref() != Some(request.subject.as_str()) {
                return Err(LinkConsentError::NotPermitted);
            }
            let client = match inspect_request(&request, this.public_base_url().as_str()) {
                Ok(client) => client,
                Err(violation) => return Err(this.reject_violation(&challenge, violation).await),
            };
            let subject = request.subject.clone();
            let groups = {
                let digest = digest.clone();
                let client = client.clone();
                let subject = subject.clone();
                this.read(move |c, w| {
                    Box::pin(async move {
                        let store = w.link_consent_store();
                        store
                            .record_challenge(
                                c,
                                &digest,
                                &client,
                                OffsetDateTime::now_utc() + CHALLENGE_WINDOW,
                            )
                            .await?;
                        let groups = store.list_choices(c, &subject, &client).await?;
                        Ok(groups)
                    })
                })
                .await?
            };
            let mut page_groups = Vec::with_capacity(groups.len());
            for group in groups {
                match group {
                    ChoiceGroup::Personal { profiles } => page_groups.push(PageGroup::Personal {
                        profiles: this.page_profiles(&digest, &subject, &client, profiles)?,
                    }),
                    ChoiceGroup::Organization {
                        org_name,
                        role,
                        profiles,
                    } => page_groups.push(PageGroup::Organization {
                        org_name,
                        role,
                        profiles: this.page_profiles(&digest, &subject, &client, profiles)?,
                    }),
                }
            }
            Ok(LinkConsentBegin::Page(Box::new(LinkConsentPage {
                requests_private: client.requests_private,
                client: PageClient {
                    client_id: client.client_id,
                    name: client.name,
                    logo_uri: client.logo_uri,
                    origin: client.origin,
                    official: client.official,
                },
                groups: page_groups,
            })))
        }
    }

    fn page_profiles(
        &self,
        digest: &str,
        subject: &str,
        client: &ClientSnapshot,
        choices: Vec<ProfileChoice>,
    ) -> Result<Vec<PageProfile>, LinkConsentError> {
        let mut out = Vec::with_capacity(choices.len());
        for choice in choices {
            let selectable = choice.unselectable.is_none();
            let (mode, token) = if selectable {
                let payload = serde_json::to_vec(&SelectionPayload {
                    digest: digest.to_owned(),
                    subject: subject.to_owned(),
                    profile: choice.profile_nanoid.clone(),
                    state: choice.state.clone(),
                })
                .map_err(|e| LinkConsentError::Unavailable(e.to_string()))?;
                (
                    Some(choice.state.mode()),
                    Some(
                        self.link_consent_sealer()
                            .seal(SELECTION_PURPOSE, &payload)?,
                    ),
                )
            } else {
                (None, None)
            };
            out.push(PageProfile {
                profile_id: choice.profile_nanoid,
                display_name: choice.display_name,
                username: choice.username,
                icon_url: choice.icon_url,
                selectable,
                reason: choice.unselectable.as_ref().map(|r| match r {
                    UnselectableReason::OrgRole => "org_role",
                    UnselectableReason::ProfileUnavailable => "profile_unavailable",
                }),
                mode,
                same_client_link_id: selectable
                    .then(|| choice.same_client_link_id.clone())
                    .flatten(),
                collection: selectable.then_some(choice.collection),
                private_initial: mode.and_then(|m| {
                    mode_private_initial(m, client.requests_private, choice.stored_private)
                }),
                selection_token: token,
            });
        }
        Ok(out)
    }

    fn select_inner(
        &self,
        selection: LinkSelection,
        cookie_header: String,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            let challenge = ConsentChallenge::new(selection.consent_challenge.clone());
            let Some(subject) = this.session_subject(&cookie_header).await else {
                return Err(LinkConsentError::NotPermitted);
            };
            let digest = this.digest_of(&challenge);
            let body_digest = this.link_consent_sealer().digest(
                format!(
                    "{}\n{}\n{}",
                    selection.profile_id, selection.selection_token, selection.include_private
                )
                .as_bytes(),
            );
            let prior = {
                let (digest, subject) = (digest.clone(), subject.clone());
                let (submission, body) = (selection.submission_id.clone(), body_digest.clone());
                this.read(move |c, w| {
                    Box::pin(async move {
                        w.link_consent_store()
                            .prior(c, &digest, &subject, &submission, &body)
                            .await
                    })
                })
                .await?
            };
            if !matches!(prior, Prior::Fresh) {
                return this
                    .resolve_prior(&challenge, &digest, &subject, prior)
                    .await;
            }

            let request = this.hydra_request(&challenge, &digest).await?;
            if !is_link_consent(&request.requested_scope) {
                return Err(LinkConsentError::Rejected {
                    code: "invalid_request",
                    description: "not a link consent".to_owned(),
                    redirect_to: None,
                });
            }
            if request.subject != subject {
                return Err(LinkConsentError::NotPermitted);
            }
            let client = match inspect_request(&request, this.public_base_url().as_str()) {
                Ok(client) => client,
                Err(violation) => return Err(this.reject_violation(&challenge, violation).await),
            };

            // A token that is not authentic for this challenge, subject and Profile compares as a state
            // that never matches: the permission and availability decisions still come first (E7).
            let displayed = this
                .link_consent_sealer()
                .open(SELECTION_PURPOSE, &selection.selection_token)?
                .and_then(|bytes| serde_json::from_slice::<SelectionPayload>(&bytes).ok())
                .filter(|p| {
                    p.digest == digest && p.subject == subject && p.profile == selection.profile_id
                })
                .map(|p| p.state)
                .unwrap_or(SelectionState {
                    owner_account: -1,
                    role: None,
                    same_link: None,
                    holder_link: None,
                    holder_client: None,
                });

            let commit = CommitRequest {
                challenge_digest: digest.clone(),
                subject: subject.clone(),
                client,
                grant_scope: request.requested_scope.clone(),
                grant_access_token_audience: request.requested_access_token_audience.clone(),
                submission_id: selection.submission_id.clone(),
                body_digest,
                profile_nanoid: selection.profile_id.clone(),
                displayed,
                include_private: selection.include_private,
                public_base_url: this.public_base_url().as_str().to_owned(),
            };
            let mut attempts = 0;
            let outcome = loop {
                attempts += 1;
                let request = commit.clone();
                let worker = this.clone();
                let result = this
                    .transaction_manager()
                    .transaction(move |c| {
                        Box::pin(
                            async move { worker.link_consent_store().commit(c, &request).await },
                        )
                    })
                    .await;
                match result {
                    Err(e)
                        if attempts < 3
                            && matches!(e.current_context(), KernelError::Concurrency) =>
                    {
                        continue
                    }
                    other => break other.map_err(LinkConsentError::from)?,
                }
            };
            match outcome {
                CommitOutcome::Busy => Err(LinkConsentError::ConsentInProgress),
                CommitOutcome::Prior(prior) => {
                    this.resolve_prior(&challenge, &digest, &subject, prior)
                        .await
                }
                CommitOutcome::Rejected(result) => Err(map_recorded(result)),
                CommitOutcome::Committed(attempt) => {
                    this.continue_accept(&challenge, attempt).await
                }
            }
        }
    }

    /// R1 rows 1-5 for something the records of the challenge already answer.
    fn resolve_prior(
        &self,
        challenge: &ConsentChallenge,
        digest: &str,
        subject: &str,
        prior: Prior,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        let challenge = challenge.clone();
        let digest = digest.to_owned();
        let subject = subject.to_owned();
        async move {
            match prior {
                Prior::Fresh => Err(LinkConsentError::Unavailable("unexpected state".to_owned())),
                Prior::SubjectMismatch => Err(LinkConsentError::NotPermitted),
                Prior::BodyMismatch => Err(LinkConsentError::SubmissionMismatch),
                Prior::Recorded(result) => Err(map_recorded(result)),
                Prior::Resend(attempt) => this.continue_accept(&challenge, attempt).await,
                Prior::CommittedByOther(attempt) => Err(LinkConsentError::ConsentCommitted(
                    this.committed_view(&digest, &subject, &attempt)?,
                )),
                Prior::Abandoned { switch_subject } => Err(this
                    .redeemed_answer(&digest, &subject, &switch_subject)
                    .await),
            }
        }
    }

    fn resume_inner(
        &self,
        challenge: ConsentChallenge,
        resume_token: String,
        cookie_header: String,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        async move {
            let Some(subject) = this.session_subject(&cookie_header).await else {
                return Err(LinkConsentError::NotPermitted);
            };
            let digest = this.digest_of(&challenge);
            let Some(payload) = this
                .link_consent_sealer()
                .open(RESUME_PURPOSE, &resume_token)?
                .and_then(|bytes| serde_json::from_slice::<ResumePayload>(&bytes).ok())
                .filter(|p| p.digest == digest && p.subject == subject)
            else {
                return Err(LinkConsentError::NotPermitted);
            };
            let attempt = {
                let digest = digest.clone();
                this.read(move |c, w| {
                    Box::pin(async move { w.link_consent_store().find_attempt(c, &digest).await })
                })
                .await?
            };
            match attempt {
                Some(attempt) if attempt.id == payload.attempt && attempt.subject == subject => {
                    this.continue_accept(&challenge, attempt).await
                }
                _ => Err(LinkConsentError::NotPermitted),
            }
        }
    }

    /// Hydra is asked to accept only here, only after the commit, only with the stored content.
    fn continue_accept(
        &self,
        challenge: &ConsentChallenge,
        attempt: AttemptRecord,
    ) -> impl Future<Output = Result<AcceptedConsent, LinkConsentError>> + Send {
        let this = self.clone();
        let challenge = challenge.clone();
        async move {
            if attempt.state == AttemptState::Verified {
                return stored_answer(&attempt);
            }
            let id = attempt.id.clone();
            #[cfg(feature = "test-mode")]
            test_stop("after_commit_before_accept").await;
            let lease = {
                let id = id.clone();
                this.read(move |c, w| {
                    Box::pin(async move {
                        w.link_consent_store()
                            .acquire_accept(c, &id, ACCEPT_LEASE)
                            .await
                    })
                })
                .await?
            };
            let Some((attempt, lease_owner)) = lease else {
                let current = {
                    let id = id.clone();
                    let digest = this.digest_of(&challenge);
                    let _ = id;
                    this.read(move |c, w| {
                        Box::pin(
                            async move { w.link_consent_store().find_attempt(c, &digest).await },
                        )
                    })
                    .await?
                };
                return match current {
                    Some(a) if a.state == AttemptState::Verified => stored_answer(&a),
                    _ => Err(LinkConsentError::ConsentInProgress),
                };
            };
            let accept = AcceptConsent {
                grant_scope: attempt.accept.grant_scope.clone(),
                grant_access_token_audience: attempt.accept.grant_access_token_audience.clone(),
                remember: false,
                remember_for_secs: 0,
                id_token_email: None,
                access_token_claims: vec![
                    ("link_id".to_owned(), attempt.accept.link_id.clone()),
                    (
                        "profile_actor".to_owned(),
                        attempt.accept.profile_actor.clone(),
                    ),
                    ("grant_id".to_owned(), attempt.accept.grant_id.clone()),
                ],
            };
            let result = this
                .oauth2_flow_gateway()
                .accept_consent(&challenge, &accept)
                .await;
            let release = |this: Self, id: String, owner: String| async move {
                let _ = this
                    .read(move |c, w| {
                        Box::pin(async move {
                            w.link_consent_store().release_accept(c, &id, &owner).await
                        })
                    })
                    .await;
            };
            match result {
                Ok(redirect) => {
                    let redirect = redirect.into_string();
                    // A verifier that is not a usable URL is not "verified": keep the attempt
                    // committed so that the next retry asks Hydra again.
                    if !is_usable_redirect(&redirect) {
                        tracing::error!(
                            "Hydra accepted a link consent with an unusable redirect_to"
                        );
                        release(this.clone(), id, lease_owner).await;
                        return Err(LinkConsentError::Unavailable(
                            "the consent provider returned an unusable redirect".to_owned(),
                        ));
                    }
                    let stored = this
                        .read(move |c, w| {
                            Box::pin(async move {
                                w.link_consent_store()
                                    .finish_accept(c, &id, &lease_owner, &redirect)
                                    .await
                            })
                        })
                        .await?;
                    #[cfg(feature = "test-mode")]
                    test_stop("after_verifier_stored").await;
                    stored_answer(&stored)
                }
                // Only Hydra's `request_unauthorized` (the challenge is expired or already handled)
                // means "restart"; any other 401 is an outage-like answer and is retried.
                Err(e)
                    if e.kind() == UpstreamErrorKind::Status(401)
                        && e.identifier() == Some("request_unauthorized") =>
                {
                    release(this.clone(), id, lease_owner).await;
                    Err(LinkConsentError::RestartRequired {
                        return_origin: Some(attempt.origin.clone()),
                    })
                }
                Err(e) => {
                    tracing::error!("Failed to accept a committed link consent: {e}");
                    #[cfg(feature = "test-mode")]
                    test_stop("before_release_after_failure").await;
                    release(this.clone(), id, lease_owner).await;
                    Err(LinkConsentError::Login(LoginConsentError::Upstream(e)))
                }
            }
        }
    }
}

impl<T> LinkConsentUseCase for T where
    T: ConsentUseCase
        + DependOnIdentitySessionVerifier
        + DependOnLinkConsentStore
        + DependOnLinkConsentSealer
        + DependOnTransactionManager
        + DependOnPublicBaseUrl
        + DependOnHydraAuthorizeEndpoint
        + Clone
        + 'static
{
}

/// Test-mode only (never in a production build): a one-shot stop point in the accept path. The test
/// arms it by creating `<point>.arm` in the directory named by `EMUMET_TEST_LINK_CONSENT_STOPS`; the
/// process then writes `<point>.reached` and waits (at most 120 s) for `<point>.go`. The test may also
/// kill the process while it waits.
#[cfg(feature = "test-mode")]
pub(super) async fn test_stop(point: &str) {
    let Some(dir) = std::env::var_os("EMUMET_TEST_LINK_CONSENT_STOPS") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    if std::fs::remove_file(dir.join(format!("{point}.arm"))).is_err() {
        return;
    }
    let _ = std::fs::write(dir.join(format!("{point}.reached")), b"");
    let go = dir.join(format!("{point}.go"));
    for _ in 0..2400 {
        if go.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A continuation URL the user agent can follow: an absolute http(s) URL with a host.
fn is_usable_redirect(redirect: &str) -> bool {
    url::Url::parse(redirect.trim()).is_ok_and(|u| {
        redirect.trim() == redirect && matches!(u.scheme(), "http" | "https") && u.host().is_some()
    })
}

fn stored_answer(attempt: &AttemptRecord) -> Result<AcceptedConsent, LinkConsentError> {
    match &attempt.redirect_to {
        Some(redirect_to) => Ok(AcceptedConsent {
            redirect_to: redirect_to.clone(),
            mode: attempt.mode,
        }),
        None => Err(LinkConsentError::Unavailable(
            "verified without a stored redirect".to_owned(),
        )),
    }
}

fn map_recorded(result: RecordedResult) -> LinkConsentError {
    match result.kind {
        RecordedKind::CollectionMoved => LinkConsentError::CollectionMoved {
            profile_name: result.profile_name.unwrap_or_default(),
        },
        RecordedKind::SelectionStale => LinkConsentError::SelectionStale,
        RecordedKind::NotPermitted => LinkConsentError::NotPermitted,
        RecordedKind::ProfileUnavailable => LinkConsentError::ProfileUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel::interfaces::login_consent::{ConsentClient, LoginContext};

    const BASE: &str = "https://emumet.example";

    fn request() -> ConsentRequest {
        ConsentRequest {
            skip: false,
            subject: "user-1".to_owned(),
            client: Some(ConsentClient {
                client_id: Some("client-a".to_owned()),
                client_name: Some("Shuttle A".to_owned()),
                logo_uri: None,
                skip_consent: None,
                grant_types: vec!["authorization_code".to_owned(), "refresh_token".to_owned()],
                metadata_origin: Some("https://shuttle-a.example".to_owned()),
                metadata_connect_url: Some("https://shuttle-a.example/connect".to_owned()),
                metadata_official: false,
            }),
            requested_scope: vec![
                "openid".into(),
                "offline_access".into(),
                SCOPE_SIGN.into(),
                SCOPE_RECEIVE.into(),
                SCOPE_COLLECTION.into(),
            ],
            requested_access_token_audience: vec![signing_audience(BASE)],
            context: LoginContext::default(),
            request_url: None,
        }
    }

    #[test]
    fn a_complete_request_is_granted_as_requested() {
        let client = inspect_request(&request(), BASE).unwrap();
        assert_eq!(client.client_id, "client-a");
        assert_eq!(client.origin, "https://shuttle-a.example");
        assert_eq!(
            client.connect_url.as_deref(),
            Some("https://shuttle-a.example/connect")
        );
        assert!(!client.requests_private);
    }

    #[test]
    fn private_is_requested_only_by_the_c2_scope() {
        let mut r = request();
        r.requested_scope.push(SCOPE_RECEIVE_PRIVATE.into());
        assert!(inspect_request(&r, BASE).unwrap().requests_private);
    }

    #[test]
    fn a_missing_audience_is_an_invalid_request() {
        let mut r = request();
        r.requested_access_token_audience = vec!["https://other.example".into()];
        assert_eq!(
            inspect_request(&r, BASE).unwrap_err().code,
            "invalid_request"
        );
        r.requested_access_token_audience = vec![];
        assert_eq!(
            inspect_request(&r, BASE).unwrap_err().code,
            "invalid_request"
        );
    }

    #[test]
    fn a_missing_required_scope_is_an_invalid_scope() {
        for missing in REQUIRED_SCOPES {
            let mut r = request();
            r.requested_scope.retain(|s| s != missing);
            assert_eq!(inspect_request(&r, BASE).unwrap_err().code, "invalid_scope");
        }
    }

    #[test]
    fn the_refresh_conditions_are_checked_for_the_registration_and_the_request() {
        let mut no_offline = request();
        no_offline
            .requested_scope
            .retain(|s| s != SCOPE_OFFLINE_ACCESS);
        assert_eq!(
            inspect_request(&no_offline, BASE).unwrap_err().code,
            "invalid_scope"
        );
        let mut no_grant = request();
        no_grant.client.as_mut().unwrap().grant_types = vec!["authorization_code".into()];
        assert_eq!(
            inspect_request(&no_grant, BASE).unwrap_err().code,
            "invalid_scope"
        );
    }

    #[test]
    fn a_client_without_a_valid_origin_cannot_link() {
        for origin in [
            None,
            Some("http://shuttle-a.example"),
            Some("https://a.example/path"),
        ] {
            let mut r = request();
            r.client.as_mut().unwrap().metadata_origin = origin.map(str::to_owned);
            assert_eq!(
                inspect_request(&r, BASE).unwrap_err().code,
                "invalid_request"
            );
        }
    }

    #[test]
    fn connect_url_is_kept_only_for_https_of_the_registered_origin() {
        let origin = "https://shuttle-a.example";
        assert!(checked_connect_url(Some("https://shuttle-a.example/x?y=1"), origin).is_some());
        assert!(checked_connect_url(Some("http://shuttle-a.example/x"), origin).is_none());
        assert!(checked_connect_url(Some("https://evil.example/x"), origin).is_none());
        assert!(checked_connect_url(Some("https://shuttle-a.example:8443/x"), origin).is_none());
        assert!(checked_connect_url(Some("not a url"), origin).is_none());
        assert!(checked_connect_url(None, origin).is_none());
    }

    #[test]
    fn origins_are_normalized_and_must_be_bare_https() {
        assert_eq!(
            normalize_origin("https://Shuttle.EXAMPLE/").as_deref(),
            Some("https://shuttle.example")
        );
        assert_eq!(
            normalize_origin("https://a.example:8443").as_deref(),
            Some("https://a.example:8443")
        );
        assert!(normalize_origin("https://u:p@a.example").is_none());
        assert!(normalize_origin("https://a.example/?q=1").is_none());
        assert!(normalize_origin("ftp://a.example").is_none());
    }

    #[test]
    fn private_initial_follows_the_mode() {
        assert_eq!(mode_private_initial(LinkMode::New, true, false), Some(true));
        assert_eq!(
            mode_private_initial(LinkMode::Required, true, false),
            Some(false)
        );
        assert_eq!(
            mode_private_initial(LinkMode::Required, true, true),
            Some(true)
        );
        assert_eq!(mode_private_initial(LinkMode::Skip, true, true), None);
    }

    const E11: &str = include_str!("../../../docs/contracts/link-consent-api/examples/E11.json");

    fn e11_derive() -> serde_json::Value {
        let example: serde_json::Value = serde_json::from_str(E11).unwrap();
        example["derive"].clone()
    }

    #[test]
    fn the_resume_url_of_every_positive_example_of_e11_is_derived() {
        let derive = e11_derive();
        let client_id = derive["inputs"]["client_id"].as_str().unwrap();
        let endpoint = derive["inputs"]["authorize_endpoint"].as_str().unwrap();
        let positives = derive["positive"].as_array().unwrap();
        assert_eq!(positives.len(), 5);
        for case in positives {
            assert_eq!(
                derive_resume_url(case["request_url"].as_str().unwrap(), client_id, endpoint)
                    .as_deref(),
                case["expect"].as_str(),
                "{}",
                case["id"]
            );
        }
    }

    #[test]
    fn no_resume_url_is_derived_for_any_negative_example_of_e11() {
        let derive = e11_derive();
        let client_id = derive["inputs"]["client_id"].as_str().unwrap();
        let endpoint = derive["inputs"]["authorize_endpoint"].as_str().unwrap();
        let mut urls: Vec<Option<String>> = Vec::new();
        for case in derive["negative"].as_array().unwrap() {
            match case.get("variants") {
                Some(variants) => urls.extend(
                    variants
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v["request_url"].as_str().map(str::to_owned)),
                ),
                None => urls.push(case["request_url"].as_str().map(str::to_owned)),
            }
        }
        assert_eq!(urls.len(), 8);
        for url in urls {
            let derived = url
                .as_deref()
                .and_then(|u| derive_resume_url(u, client_id, endpoint));
            assert_eq!(derived, None, "{url:?}");
        }
    }

    #[test]
    fn the_endpoint_is_compared_exactly_and_the_parameters_keep_their_order() {
        let endpoint = "https://hydra.example/hydra/oauth2/auth";
        let derived = derive_resume_url(
            "https://hydra.example/hydra/oauth2/auth?z=1&client_id=c&a=b%20c&prompt=none&scope=a+b",
            "c",
            endpoint,
        );
        assert_eq!(
            derived.as_deref(),
            Some("https://hydra.example/hydra/oauth2/auth?z=1&client_id=c&a=b+c&scope=a+b&prompt=login")
        );
        for url in [
            "https://hydra.example/hydra/oauth2/auth/?client_id=c",
            "https://hydra.example/hydra/oauth2/auth/extra?client_id=c",
            "https://hydra.example:8443/hydra/oauth2/auth?client_id=c",
            "https://hydra.example./hydra/oauth2/auth?client_id=c",
            "https://hydra.example/hydra/oauth2/auth",
            "https://hydra.example/hydra/oauth2/auth?client_id=",
            "javascript:alert(1)",
        ] {
            assert_eq!(derive_resume_url(url, "c", endpoint), None, "{url}");
        }
    }
}
