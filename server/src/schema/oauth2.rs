use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginQuery {
    pub login_challenge: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ConsentQuery {
    pub consent_challenge: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(tag = "action")]
pub enum OAuth2Response {
    #[serde(rename = "redirect")]
    Redirect { redirect_to: String },
    #[serde(rename = "show_consent")]
    ShowConsent {
        consent_challenge: String,
        client_name: Option<String>,
        requested_scope: Vec<String>,
    },
}

impl IntoResponse for OAuth2Response {
    fn into_response(self) -> axum::response::Response {
        match self {
            OAuth2Response::Redirect { redirect_to } => (
                StatusCode::FOUND,
                [(axum::http::header::LOCATION, redirect_to)],
            )
                .into_response(),
            show_consent @ OAuth2Response::ShowConsent { .. } => Json(show_consent).into_response(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ConsentDecision {
    pub consent_challenge: String,
    pub accept: bool,
    pub grant_scope: Option<Vec<String>>,
}

impl From<application::service::login_consent::ConsentOutcome> for OAuth2Response {
    fn from(outcome: application::service::login_consent::ConsentOutcome) -> Self {
        use application::service::login_consent::ConsentOutcome;
        match outcome {
            ConsentOutcome::Redirect(redirect) => OAuth2Response::Redirect {
                redirect_to: redirect.into_string(),
            },
            ConsentOutcome::Prompt(prompt) => OAuth2Response::ShowConsent {
                consent_challenge: prompt.consent_challenge.as_str().to_string(),
                client_name: prompt.client_name,
                requested_scope: prompt.requested_scope,
            },
        }
    }
}

/// `POST /oauth2/consent/link`: a selection or a resume.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum LinkConsentPostBody {
    Resume {
        consent_challenge: String,
        resume_token: String,
    },
    Select {
        consent_challenge: String,
        submission_id: String,
        profile_id: String,
        selection_token: String,
        include_private: bool,
    },
}

/// `POST /oauth2/consent/link/switch/ticket`: issue the one-time ticket for another account (D121).
#[derive(Debug, Deserialize, ToSchema)]
pub struct LinkConsentSwitchTicketBody {
    pub consent_challenge: String,
}

/// `POST /oauth2/consent/link/switch/redeem`: redeem the ticket with another account's session.
#[derive(Debug, Deserialize, ToSchema)]
pub struct LinkConsentSwitchRedeemBody {
    pub consent_challenge: String,
    pub switch_ticket: String,
}
