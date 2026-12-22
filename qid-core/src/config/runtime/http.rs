//! HTTP surface configuration: HSTS, message signatures and CORS.

use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HstsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_hsts_max_age_seconds")]
    pub max_age_seconds: u64,
    #[serde(default = "default_true")]
    pub include_subdomains: bool,
    #[serde(default)]
    pub preload: bool,
}

impl Default for HstsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_age_seconds: default_hsts_max_age_seconds(),
            include_subdomains: true,
            preload: false,
        }
    }
}

fn default_hsts_max_age_seconds() -> u64 {
    31_536_000
}

impl HstsConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        // An enabled policy with `max-age=0` is the RFC 6797 section 6.1.1
        // removal signal, so zero is valid; the middleware emits
        // `max-age=0` for it. Disabled HSTS emits nothing.
        Ok(())
    }
}

/// Derive the effective HSTS policy from the deployment public scheme.
///
/// Transport trust comes from `server.public_base_url` resolved at wiring
/// (per RFC 6797 s7.2); behind a TLS proxy the configured URL declares the
/// external scheme. Returns a disabled clone unless the scheme is `https`.
pub fn effective_hsts_config(config: &HstsConfig, public_base_url: &str) -> HstsConfig {
    let https = url::Url::parse(public_base_url)
        .map(|url| url.scheme() == "https")
        .unwrap_or(false);
    if https {
        config.clone()
    } else {
        HstsConfig {
            enabled: false,
            ..config.clone()
        }
    }
}

/// Resolve the deployment public scheme used as the last-resort expected
/// scheme for same-origin CSRF checks.
///
/// Only a successfully parsed URL with scheme exactly `http` returns `http`.
/// Https, invalid and unsupported URLs fall back to `https` so a bad
/// configuration cannot weaken the check.
pub fn public_url_scheme(public_base_url: &str) -> &'static str {
    if url::Url::parse(public_base_url).is_ok_and(|url| url.scheme() == "http") {
        "http"
    } else {
        "https"
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpMessageSignaturesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub shared_secret: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    #[serde(default)]
    pub keys: Vec<HttpMessageSignatureKeyConfig>,
    #[serde(default = "default_http_message_signature_max_age_seconds")]
    pub max_age_seconds: u64,
    #[serde(default = "default_true")]
    pub require_content_digest: bool,
}

impl Default for HttpMessageSignaturesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            shared_secret: None,
            key_id: None,
            keys: Vec::new(),
            max_age_seconds: default_http_message_signature_max_age_seconds(),
            require_content_digest: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpMessageSignatureKeyConfig {
    pub key_id: String,
    #[serde(default)]
    pub shared_secret: Option<String>,
    #[serde(default)]
    pub public_key_jwk: Option<String>,
}

fn default_http_message_signature_max_age_seconds() -> u64 {
    300
}

impl HttpMessageSignaturesConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.enabled {
            if self.shared_secret.is_none() && self.keys.is_empty() {
                return Err(QidError::Config {
                    message:
                        "server.http_message_signatures.shared_secret or keys is required when enabled"
                            .to_string(),
                });
            }
            if let Some(secret) = self.shared_secret.as_deref()
                && secret.len() < 32
            {
                return Err(QidError::Config {
                    message:
                        "server.http_message_signatures.shared_secret must be at least 32 bytes"
                            .to_string(),
                });
            }
            let mut key_ids = std::collections::HashSet::new();
            for key in &self.keys {
                if key.key_id.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "server.http_message_signatures.keys.key_id must not be empty"
                            .to_string(),
                    });
                }
                match (key.shared_secret.as_deref(), key.public_key_jwk.as_deref()) {
                    (Some(secret), None) if secret.len() >= 32 => {}
                    (Some(_), None) => return Err(QidError::Config {
                        message: "server.http_message_signatures.keys.shared_secret must be at least 32 bytes".to_string(),
                    }),
                    (None, Some(raw)) => {
                        let valid = serde_json::from_str::<serde_json::Value>(raw).is_ok_and(|jwk| {
                            let coordinate = |name: &str| jwk[name].as_str().is_some_and(|v| !v.is_empty());
                            coordinate("x") && match (jwk["kty"].as_str(), jwk["crv"].as_str()) {
                                (Some("OKP"), Some("Ed25519")) => true,
                                (Some("EC"), Some("P-256")) => coordinate("y"),
                                _ => false,
                            }
                        });
                        if !valid {
                            return Err(QidError::Config {
                                message: "server.http_message_signatures.keys.public_key_jwk must be an Ed25519 or P-256 public JWK".to_string(),
                            });
                        }
                    }
                    _ => return Err(QidError::Config {
                        message: "server.http_message_signatures.keys requires exactly one of shared_secret or public_key_jwk per key".to_string(),
                    }),
                }
                if !key_ids.insert(key.key_id.as_str()) {
                    return Err(QidError::Config {
                        message: "server.http_message_signatures.keys.key_id values must be unique"
                            .to_string(),
                    });
                }
            }
            if self.max_age_seconds == 0 {
                return Err(QidError::Config {
                    message:
                        "server.http_message_signatures.max_age_seconds must be greater than zero"
                            .to_string(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CorsConfig {
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allowed_methods: Vec<String>,
    #[serde(default = "default_cors_headers")]
    pub allowed_headers: Vec<String>,
    #[serde(default)]
    pub allow_credentials: bool,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            allowed_methods: default_cors_methods(),
            allowed_headers: default_cors_headers(),
            allow_credentials: false,
        }
    }
}

impl CorsConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.allowed_origins.iter().any(|origin| origin == "*") && self.allow_credentials {
            return Err(QidError::Config {
                message: "server.cors.allow_credentials cannot be used with wildcard origin"
                    .to_string(),
            });
        }
        for origin in &self.allowed_origins {
            if origin == "*" {
                continue;
            }
            let parsed = url::Url::parse(origin).map_err(|e| QidError::Config {
                message: format!("server.cors.allowed_origins contains invalid origin: {e}"),
            })?;
            if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                return Err(QidError::Config {
                    message: "server.cors.allowed_origins must contain absolute HTTP origins"
                        .to_string(),
                });
            }
            if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(QidError::Config {
                    message:
                        "server.cors.allowed_origins must not include path, query, or fragment"
                            .to_string(),
                });
            }
        }
        for method in &self.allowed_methods {
            if !is_http_token(method) {
                return Err(QidError::Config {
                    message: format!(
                        "server.cors.allowed_methods contains invalid method: {method}"
                    ),
                });
            }
        }
        for header in &self.allowed_headers {
            if header != "*" && !is_http_token(header) {
                return Err(QidError::Config {
                    message: format!(
                        "server.cors.allowed_headers contains invalid header: {header}"
                    ),
                });
            }
        }
        Ok(())
    }
}

fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'0'..=b'9'
                    | b'A'..=b'Z'
                    | b'a'..=b'z'
            )
        })
}

fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".to_string(),
        "POST".to_string(),
        "PUT".to_string(),
        "DELETE".to_string(),
        "PATCH".to_string(),
        "OPTIONS".to_string(),
    ]
}

fn default_cors_headers() -> Vec<String> {
    vec![
        "authorization".to_string(),
        "content-type".to_string(),
        "dpop".to_string(),
    ]
}
