use application::service::session_context::OrganizationContext;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use jsonwebtoken::jwk::KeyAlgorithm;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};

#[cfg(test)]
#[path = "auth_outage_tests.rs"]
mod outage_tests;

// ---------------------------------------------------------------------------
// OidcConfig
// ---------------------------------------------------------------------------

pub struct OidcConfig {
    pub issuer_url: String,
    pub expected_audience: String,
    /// Minimum interval between JWKS re-fetches. Set to 0 in tests.
    pub jwks_refetch_interval_secs: u64,
}

/// The issuer of the access tokens, and so the auth host their holders belong to.
pub(crate) fn issuer_url_from_env() -> String {
    dotenvy::var("HYDRA_ISSUER_URL").unwrap_or_else(|_| "http://localhost:4444".to_string())
}

impl OidcConfig {
    /// Initialize from environment variables `HYDRA_ISSUER_URL` and `EXPECTED_AUDIENCE`.
    pub fn from_env() -> Self {
        let issuer_url = issuer_url_from_env();
        if dotenvy::var("HYDRA_ISSUER_URL").is_err() {
            tracing::warn!("HYDRA_ISSUER_URL not set, using default: {issuer_url}");
        }
        let expected_audience = dotenvy::var("EXPECTED_AUDIENCE").unwrap_or_else(|_| {
            let default = "emumet".to_string();
            tracing::warn!("EXPECTED_AUDIENCE not set, using default: {default}");
            default
        });
        Self {
            issuer_url,
            expected_audience,
            jwks_refetch_interval_secs: 300,
        }
    }
}

// ---------------------------------------------------------------------------
// AuthClaims
// ---------------------------------------------------------------------------

/// JWT claims issued by Hydra.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct AuthClaims {
    pub iss: String,
    pub sub: String,
    /// `aud` may be a single string or an array of strings.
    pub aud: OneOrMany,
    pub exp: u64,
}

/// Represents a JSON value that can be either a single string or a list of strings.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    #[cfg(test)]
    pub fn contains(&self, value: &str) -> bool {
        match self {
            OneOrMany::One(s) => s == value,
            OneOrMany::Many(v) => v.iter().any(|s| s == value),
        }
    }
}

// ---------------------------------------------------------------------------
// OidcAuthInfo
// ---------------------------------------------------------------------------

/// Extracted auth info consumed by `resolve_auth_account_id` (task 5.1).
pub struct OidcAuthInfo {
    /// Hydra issuer URL → used as `AuthHost.url`
    pub issuer: String,
    /// Kratos identity UUID → used as `AuthAccount.client_id`
    pub subject: String,
}

pub const ORGANIZATION_ID_HEADER: &str = "X-Organization-Id";

#[derive(Debug, Clone, Default)]
pub struct RequestOrganizationContext(pub Option<OrganizationContext>);

impl From<AuthClaims> for OidcAuthInfo {
    fn from(claims: AuthClaims) -> Self {
        Self {
            issuer: claims.iss,
            subject: claims.sub,
        }
    }
}

// ---------------------------------------------------------------------------
// OIDC Discovery response
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct OidcDiscovery {
    jwks_uri: String,
}

// ---------------------------------------------------------------------------
// JwkSet wrapper (re-export from jsonwebtoken)
// ---------------------------------------------------------------------------

pub use jsonwebtoken::jwk::JwkSet;

// ---------------------------------------------------------------------------
// JwksCache
// ---------------------------------------------------------------------------

struct JwksCacheInner {
    jwks: Option<JwkSet>,
    jwks_uri: Option<String>,
    last_fetch: Instant,
}

pub struct JwksCache {
    inner: RwLock<JwksCacheInner>,
    /// Serialises refresh attempts to prevent thundering herd.
    refresh_mutex: Mutex<()>,
    issuer_url: String,
    http_client: reqwest::Client,
    min_refetch_interval: Duration,
    timeout: Duration,
}

impl JwksCache {
    #[cfg(test)]
    pub fn new(issuer_url: String, min_refetch_interval: Duration) -> Self {
        Self::with_timeout(issuer_url, min_refetch_interval, Duration::from_secs(3))
    }

    pub fn with_timeout(
        issuer_url: String,
        min_refetch_interval: Duration,
        timeout: Duration,
    ) -> Self {
        let initial_last_fetch = Instant::now()
            .checked_sub(min_refetch_interval + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        Self {
            inner: RwLock::new(JwksCacheInner {
                jwks: None,
                jwks_uri: None,
                last_fetch: initial_last_fetch,
            }),
            refresh_mutex: Mutex::new(()),
            issuer_url,
            http_client: reqwest::Client::builder()
                .connect_timeout(timeout)
                .timeout(timeout)
                .build()
                .expect("JWKS HTTP client configuration"),
            min_refetch_interval,
            timeout,
        }
    }

    /// Pre-populated process-local keys; never a disk cache of authentication material.
    #[cfg(test)]
    pub fn new_with_jwks(issuer_url: String, jwks: JwkSet) -> Self {
        let mut cache = Self::new(issuer_url, Duration::ZERO);
        cache.inner.get_mut().jwks = Some(jwks);
        cache
    }

    pub fn spawn_warmup(self: Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move { self.try_init().await })
    }

    /// Best-effort warm-up/lazy refresh, never a listener readiness requirement.
    /// One deadline includes mutex wait, discovery, headers AND response bodies. Failures retain
    /// known keys, but never create a key or bypass JWT validation. Failed discovery is throttled
    /// too, so an uncached outage cannot turn concurrent authentication requests into a herd.
    pub async fn try_init(&self) {
        let started = Instant::now();
        match tokio::time::timeout(self.timeout, self.refresh_if_due()).await {
            Ok(Ok(())) => {}
            Ok(Err(())) => tracing::warn!(state = "unavailable", "JWKS refresh failed"),
            Err(_) => tracing::warn!(state = "timeout", "JWKS refresh deadline exceeded"),
        }
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis(),
            "JWKS refresh completed"
        );
    }

    async fn refresh_if_due(&self) -> Result<(), ()> {
        let _guard = self.refresh_mutex.lock().await;
        let uri = {
            let mut inner = self.inner.write().await;
            // A cold/unusable cache must recover promptly after Ory starts. Keep unknown-kid
            // refreshes against populated caches at the existing interval, without a cold outage
            // forcing five minutes of authentication failure after the provider recovers.
            let interval = if inner.jwks.as_ref().is_none_or(|jwks| jwks.keys.is_empty()) {
                self.min_refetch_interval.min(Duration::from_secs(1))
            } else {
                self.min_refetch_interval
            };
            if inner.last_fetch.elapsed() < interval {
                return Ok(());
            }
            // Record every attempted acquisition, including discovery failure/cancellation.
            inner.last_fetch = Instant::now();
            inner.jwks_uri.clone()
        };
        let uri = if let Some(uri) = uri {
            uri
        } else {
            let discovery_url = format!(
                "{}/.well-known/openid-configuration",
                self.issuer_url.trim_end_matches('/')
            );
            let discovery: OidcDiscovery = self
                .http_client
                .get(discovery_url)
                .send()
                .await
                .map_err(|_| ())?
                .error_for_status()
                .map_err(|_| ())?
                .json()
                .await
                .map_err(|_| ())?;
            self.inner.write().await.jwks_uri = Some(discovery.jwks_uri.clone());
            discovery.jwks_uri
        };
        let jwks: JwkSet = self
            .http_client
            .get(uri)
            .send()
            .await
            .map_err(|_| ())?
            .error_for_status()
            .map_err(|_| ())?
            .json()
            .await
            .map_err(|_| ())?;
        self.inner.write().await.jwks = Some(jwks);
        tracing::info!(state = "ready", "JWKS refreshed");
        Ok(())
    }

    /// Cached hits perform no network I/O. Misses get one bounded, single-flight refresh.
    pub async fn get_key(&self, kid: &str) -> Option<DecodingKey> {
        if let Some(key) = self.key_from_cache(kid).await {
            return Some(key);
        }
        self.try_init().await;
        self.key_from_cache(kid).await
    }

    /// Extract a `DecodingKey` for the given `kid` from the current in-memory cache.
    /// Rejects JWKs whose `alg` field does not match RS256.
    async fn key_from_cache(&self, kid: &str) -> Option<DecodingKey> {
        let inner = self.inner.read().await;
        let jwks = inner.jwks.as_ref()?;
        let jwk = jwks.find(kid)?;
        if let Some(alg) = &jwk.common.key_algorithm {
            if *alg != KeyAlgorithm::RS256 {
                tracing::warn!("JwksCache: JWK kid={kid} has unexpected algorithm {alg:?}");
                return None;
            }
        }
        DecodingKey::from_jwk(jwk).ok()
    }
}

#[cfg(test)]
pub(crate) struct TestKeys {
    pub(crate) encoding_key: jsonwebtoken::EncodingKey,
    pub(crate) jwk_set: JwkSet,
    pub(crate) kid: String,
}

#[cfg(test)]
pub(crate) fn generate_test_keys() -> TestKeys {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use jsonwebtoken::jwk::{
        AlgorithmParameters, CommonParameters, Jwk, KeyAlgorithm, PublicKeyUse, RSAKeyParameters,
    };
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::RsaPrivateKey;

    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
    let pem = private_key
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .expect("encode pkcs1 pem");
    let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())
        .expect("parse EncodingKey from PEM");
    let public_key = private_key.to_public_key();
    let kid = "test-key-1".to_string();
    let jwk = Jwk {
        common: CommonParameters {
            public_key_use: Some(PublicKeyUse::Signature),
            key_id: Some(kid.clone()),
            key_algorithm: Some(KeyAlgorithm::RS256),
            ..Default::default()
        },
        algorithm: AlgorithmParameters::RSA(RSAKeyParameters {
            n: URL_SAFE_NO_PAD.encode(public_key.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(public_key.e().to_bytes_be()),
            ..Default::default()
        }),
    };

    TestKeys {
        encoding_key,
        jwk_set: JwkSet { keys: vec![jwk] },
        kid,
    }
}

#[cfg(test)]
pub(crate) fn encode_test_jwt(
    claims: &AuthClaims,
    encoding_key: &jsonwebtoken::EncodingKey,
    kid: &str,
) -> String {
    let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, claims, encoding_key).expect("encode JWT")
}

// ---------------------------------------------------------------------------
// auth_middleware (axum middleware layer)
// ---------------------------------------------------------------------------

/// Axum middleware that validates Bearer JWTs and inserts
/// [`Extension<AuthClaims>`] into the request.
///
/// Usage with router:
/// ```ignore
/// let state = (config, jwks_cache);
/// router.layer(axum::middleware::from_fn_with_state(state, auth_middleware))
/// ```
pub async fn auth_middleware(
    State((config, jwks_cache)): State<(Arc<OidcConfig>, Arc<JwksCache>)>,
    mut request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    auth_middleware_core(config, jwks_cache, &mut request).await?;
    Ok(next.run(request).await)
}

/// Core middleware logic: extracts and validates the Bearer token, then
/// inserts `Extension<AuthClaims>` into the request extensions.
async fn auth_middleware_core(
    config: Arc<OidcConfig>,
    jwks_cache: Arc<JwksCache>,
    request: &mut Request<Body>,
) -> Result<(), StatusCode> {
    // 1. Extract the Bearer token from the Authorization header.
    let token = extract_bearer_token(request)?;

    // 2. Decode the JWT header to obtain the `kid`.
    let header = decode_header(token).map_err(|e| {
        tracing::warn!("auth_middleware: failed to decode JWT header: {e}");
        StatusCode::UNAUTHORIZED
    })?;

    let kid = header.kid.ok_or_else(|| {
        tracing::warn!("auth_middleware: JWT header missing 'kid'");
        StatusCode::UNAUTHORIZED
    })?;

    // 3. Fetch the public key from JWKS cache.
    let decoding_key = jwks_cache.get_key(&kid).await.ok_or_else(|| {
        tracing::warn!("auth_middleware: no JWKS key found for kid='{kid}'");
        StatusCode::UNAUTHORIZED
    })?;

    // 4. Validate the JWT (RS256, iss, aud, exp).
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[&config.expected_audience]);
    validation.set_issuer(&[&config.issuer_url]);

    let token_data = decode::<AuthClaims>(token, &decoding_key, &validation).map_err(|e| {
        tracing::warn!("auth_middleware: JWT validation failed: {e}");
        StatusCode::UNAUTHORIZED
    })?;

    // 5. Insert claims as request extension.
    request.extensions_mut().insert(token_data.claims);

    Ok(())
}

/// Extract the raw Bearer token string from the `Authorization` header.
fn extract_bearer_token(request: &Request<Body>) -> Result<&str, StatusCode> {
    let header_value = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| {
            tracing::warn!("auth_middleware: missing Authorization header");
            StatusCode::UNAUTHORIZED
        })?;

    let header_str = header_value.to_str().map_err(|_| {
        tracing::warn!("auth_middleware: Authorization header is not valid UTF-8");
        StatusCode::UNAUTHORIZED
    })?;

    let token = header_str.strip_prefix("Bearer ").ok_or_else(|| {
        tracing::warn!("auth_middleware: Authorization header does not start with 'Bearer '");
        StatusCode::UNAUTHORIZED
    })?;

    Ok(token)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn make_claims(iss: &str, aud: &str, sub: &str, exp_offset_secs: i64) -> AuthClaims {
        let exp = (unix_now() as i64 + exp_offset_secs) as u64;
        AuthClaims {
            iss: iss.to_string(),
            sub: sub.to_string(),
            aud: OneOrMany::One(aud.to_string()),
            exp,
        }
    }

    fn make_config(issuer: &str, audience: &str) -> Arc<OidcConfig> {
        Arc::new(OidcConfig {
            issuer_url: issuer.to_string(),
            expected_audience: audience.to_string(),
            jwks_refetch_interval_secs: 0,
        })
    }

    async fn validate(
        config: Arc<OidcConfig>,
        cache: Arc<JwksCache>,
        token: &str,
    ) -> Result<AuthClaims, StatusCode> {
        let mut req: Request<Body> = Request::builder()
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        auth_middleware_core(config, cache, &mut req).await?;
        Ok(req.extensions().get::<AuthClaims>().unwrap().clone())
    }

    // -----------------------------------------------------------------------
    // Test cases
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn valid_jwt_succeeds() {
        let keys = generate_test_keys();
        let issuer = "https://hydra.example.com";
        let audience = "emumet";
        let config = make_config(issuer, audience);
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        let claims = make_claims(issuer, audience, "kratos-uuid-123", 3600);
        let token = encode_test_jwt(&claims, &keys.encoding_key, &keys.kid);

        let result = validate(config, cache, &token).await;
        assert!(result.is_ok(), "expected Ok, got {result:?}");
        let decoded = result.unwrap();
        assert_eq!(decoded.sub, "kratos-uuid-123");
        assert_eq!(decoded.iss, issuer);
    }

    #[tokio::test]
    async fn expired_jwt_fails() {
        let keys = generate_test_keys();
        let issuer = "https://hydra.example.com";
        let audience = "emumet";
        let config = make_config(issuer, audience);
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        // exp well in the past (beyond default 60s leeway)
        let claims = make_claims(issuer, audience, "sub", -120);
        let token = encode_test_jwt(&claims, &keys.encoding_key, &keys.kid);

        let result = validate(config, cache, &token).await;
        assert_eq!(result, Err(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn wrong_audience_fails() {
        let keys = generate_test_keys();
        let issuer = "https://hydra.example.com";
        let config = make_config(issuer, "emumet");
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        let claims = make_claims(issuer, "wrong-audience", "sub", 3600);
        let token = encode_test_jwt(&claims, &keys.encoding_key, &keys.kid);

        let result = validate(config, cache, &token).await;
        assert_eq!(result, Err(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn wrong_issuer_fails() {
        let keys = generate_test_keys();
        let issuer = "https://hydra.example.com";
        let audience = "emumet";
        let config = make_config(issuer, audience);
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        let claims = make_claims("https://evil-issuer.example.com", audience, "sub", 3600);
        let token = encode_test_jwt(&claims, &keys.encoding_key, &keys.kid);

        let result = validate(config, cache, &token).await;
        assert_eq!(result, Err(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn missing_authorization_header_fails() {
        let keys = generate_test_keys();
        let issuer = "https://hydra.example.com";
        let config = make_config(issuer, "emumet");
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        let mut req: Request<Body> = Request::builder().body(Body::empty()).unwrap();
        let result = auth_middleware_core(config, cache, &mut req).await;
        assert_eq!(result, Err(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn wrong_signing_key_fails() {
        let keys = generate_test_keys();
        let wrong_keys = generate_test_keys(); // different RSA key pair
        let issuer = "https://hydra.example.com";
        let audience = "emumet";
        let config = make_config(issuer, audience);
        // Cache has `keys.jwk_set`, but token is signed with `wrong_keys`
        let cache = Arc::new(JwksCache::new_with_jwks(issuer.to_string(), keys.jwk_set));

        let claims = make_claims(issuer, audience, "sub", 3600);
        // Sign with wrong key but use the kid from the cached keyset
        let token = encode_test_jwt(&claims, &wrong_keys.encoding_key, &keys.kid);

        let result = validate(config, cache, &token).await;
        assert_eq!(result, Err(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn oidc_auth_info_from_claims() {
        let claims = AuthClaims {
            iss: "https://hydra.example.com".to_string(),
            sub: "kratos-uuid-abc".to_string(),
            aud: OneOrMany::One("emumet".to_string()),
            exp: unix_now() + 3600,
        };
        let info: OidcAuthInfo = claims.into();
        assert_eq!(info.issuer, "https://hydra.example.com");
        assert_eq!(info.subject, "kratos-uuid-abc");
    }

    #[test]
    fn one_or_many_variants() {
        let one = OneOrMany::One("emumet".to_string());
        assert!(one.contains("emumet"));
        assert!(!one.contains("other"));

        let many = OneOrMany::Many(vec!["emumet".to_string(), "other".to_string()]);
        assert!(many.contains("emumet"));
        assert!(many.contains("other"));
        assert!(!many.contains("missing"));
    }
}
