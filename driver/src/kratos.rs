//! Ory Kratos public API client (`/sessions/whoami`): the `IdentitySessionVerifier` of the consent
//! side and the `AssuranceSessionReader` that also reads the authentication history.

use kernel::interfaces::auth_assurance::{
    AssuranceSession, AssuranceSessionReader, AuthenticationMethod, AuthenticationRecord,
};
use kernel::interfaces::login_consent::{
    IdentitySessionVerifier, UpstreamError, UpstreamErrorKind, VerifiedSession,
};
use reqwest::Client;
use serde::Deserialize;
use std::time::Duration;
use time::OffsetDateTime;
use url::Url;

const ASSURANCE_DEADLINE: Duration = Duration::from_millis(2500);

#[derive(Clone)]
pub struct KratosSessionClient {
    public_url: String,
    http_client: Client,
}

impl KratosSessionClient {
    /// Create a new client. Panics if `public_url` is not a valid URL.
    pub fn new(public_url: String) -> Self {
        let public_url = public_url.trim_end_matches('/').to_string();
        Url::parse(&public_url)
            .unwrap_or_else(|e| panic!("KRATOS_PUBLIC_URL is not a valid URL ({public_url}): {e}"));
        Self {
            public_url,
            http_client: Client::new(),
        }
    }
}

fn upstream_error(error: reqwest::Error) -> UpstreamError {
    let kind = if let Some(status) = error.status() {
        UpstreamErrorKind::Status(status.as_u16())
    } else if error.is_decode() {
        UpstreamErrorKind::InvalidResponse
    } else {
        UpstreamErrorKind::Unreachable
    };
    UpstreamError::new(kind, format!("Kratos whoami request failed: {error}"))
}

impl IdentitySessionVerifier for KratosSessionClient {
    /// Calls `/sessions/whoami` with only `session_cookie` as the `Cookie` header. No session
    /// (401) and an inactive session are `Ok(None)`.
    async fn verify_session(
        &self,
        session_cookie: &str,
    ) -> Result<Option<VerifiedSession>, UpstreamError> {
        let url = format!("{}/sessions/whoami", self.public_url);
        tracing::debug!("Calling Kratos whoami: url={url}");

        let response = self
            .http_client
            .get(&url)
            .header("cookie", session_cookie)
            .send()
            .await
            .map_err(upstream_error)?;

        let status = response.status();
        tracing::debug!("Kratos whoami response: status={status}");

        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(None);
        }

        let session = response
            .error_for_status()
            .map_err(upstream_error)?
            .json::<WireSession>()
            .await
            .map_err(upstream_error)?;
        tracing::debug!(
            "Kratos whoami session: id={}, active={}",
            session.id,
            session.active
        );
        if !session.active {
            tracing::debug!("Kratos whoami: session is not active, treating as unauthenticated");
            return Ok(None);
        }
        Ok(Some(VerifiedSession {
            identity_id: session.identity.id,
            email: session
                .identity
                .traits
                .get("email")
                .and_then(|value| value.as_str())
                .map(String::from),
        }))
    }
}

impl AssuranceSessionReader for KratosSessionClient {
    /// No session (401) is `Ok(None)`; an inactive one is returned with `active: false`.
    async fn read_session(
        &self,
        session_cookie: &str,
    ) -> Result<Option<AssuranceSession>, UpstreamError> {
        let response = self
            .http_client
            .get(format!("{}/sessions/whoami", self.public_url))
            .header("cookie", session_cookie)
            .timeout(ASSURANCE_DEADLINE)
            .send()
            .await
            .map_err(upstream_error)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            return Ok(None);
        }
        let body = response
            .error_for_status()
            .map_err(upstream_error)?
            .json::<serde_json::Value>()
            .await
            .map_err(upstream_error)?;
        assurance_session_from_whoami(body).map(Some)
    }
}

/// The assurance view of a `/sessions/whoami` body.
pub fn assurance_session_from_whoami(
    body: serde_json::Value,
) -> Result<AssuranceSession, UpstreamError> {
    let session: WireAssuranceSession = serde_json::from_value(body).map_err(|_| {
        UpstreamError::new(
            UpstreamErrorKind::InvalidResponse,
            "Kratos whoami answered with an unexpected body",
        )
    })?;
    Ok(AssuranceSession {
        session_id: session.id,
        identity_id: session.identity.id,
        email: session
            .identity
            .traits
            .get("email")
            .and_then(|value| value.as_str())
            .map(String::from),
        active: session.active,
        authenticated_at: session.authenticated_at,
        authentication_methods: session
            .authentication_methods
            .unwrap_or_default()
            .into_iter()
            .map(|record| AuthenticationRecord {
                method: AuthenticationMethod::parse(&record.method),
                completed_at: record.completed_at,
            })
            .collect(),
    })
}

#[derive(Debug, Deserialize)]
struct WireAssuranceSession {
    id: String,
    #[serde(default)]
    active: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    authenticated_at: Option<OffsetDateTime>,
    #[serde(default)]
    authentication_methods: Option<Vec<WireAuthenticationMethod>>,
    identity: WireIdentity,
}

#[derive(Debug, Deserialize)]
struct WireAuthenticationMethod {
    method: String,
    #[serde(default, with = "time::serde::rfc3339::option")]
    completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize)]
struct WireSession {
    id: String,
    #[serde(default)]
    active: bool,
    identity: WireIdentity,
}

#[derive(Debug, Deserialize)]
struct WireIdentity {
    id: String,
    #[serde(default)]
    traits: serde_json::Value,
}

#[cfg(test)]
#[path = "kratos/tests.rs"]
mod tests;
