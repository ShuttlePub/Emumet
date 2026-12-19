#[derive(Debug, Clone)]
pub struct PublicBaseUrl(pub String);

impl PublicBaseUrl {
    pub fn new(url: String) -> Self {
        let url = url.trim_end_matches('/').to_string();
        Self(url)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub trait DependOnPublicBaseUrl: Send + Sync {
    fn public_base_url(&self) -> &PublicBaseUrl;
}

/// The public authorization endpoint of the OAuth2 provider (`<HYDRA_ISSUER_URL origin and path>/oauth2/auth`).
/// A link consent continued by another account (D121) only follows an authorization request that
/// the provider recorded for exactly this endpoint.
#[derive(Debug, Clone)]
pub struct HydraAuthorizeEndpoint(Option<String>);

impl HydraAuthorizeEndpoint {
    /// `None` inside when `issuer_url` is not an absolute http(s) URL without credentials: no
    /// request can then be continued.
    pub fn from_issuer_url(issuer_url: &str) -> Self {
        let endpoint = url::Url::parse(issuer_url.trim()).ok().and_then(|url| {
            let plain = matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none();
            plain.then(|| {
                format!(
                    "{}{}/oauth2/auth",
                    url.origin().ascii_serialization(),
                    url.path().trim_end_matches('/')
                )
            })
        });
        Self(endpoint)
    }

    pub fn as_str(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

pub trait DependOnHydraAuthorizeEndpoint: Send + Sync {
    fn hydra_authorize_endpoint(&self) -> &HydraAuthorizeEndpoint;
}

#[cfg(test)]
mod tests {
    use super::HydraAuthorizeEndpoint;

    fn endpoint(issuer: &str) -> Option<String> {
        HydraAuthorizeEndpoint::from_issuer_url(issuer)
            .as_str()
            .map(str::to_owned)
    }

    #[test]
    fn the_endpoint_is_the_origin_and_path_of_the_issuer_with_the_authorization_path() {
        assert_eq!(
            endpoint("http://127.0.0.1:14444/").as_deref(),
            Some("http://127.0.0.1:14444/oauth2/auth")
        );
        assert_eq!(
            endpoint("http://localhost:4444").as_deref(),
            Some("http://localhost:4444/oauth2/auth")
        );
        assert_eq!(
            endpoint("https://auth.example/hydra/").as_deref(),
            Some("https://auth.example/hydra/oauth2/auth")
        );
        assert_eq!(
            endpoint("https://auth.example:8443/").as_deref(),
            Some("https://auth.example:8443/oauth2/auth")
        );
    }

    #[test]
    fn an_issuer_that_is_not_a_plain_http_url_has_no_endpoint() {
        for issuer in [
            "",
            "not a url",
            "ftp://auth.example/",
            "https://user:pw@auth.example/",
        ] {
            assert_eq!(endpoint(issuer), None, "{issuer}");
        }
    }
}
