use super::*;

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default)]
    pub security: AdminSecurityConfig,
    #[serde(default = "default_false")]
    pub audit_fail_closed: bool,
}

impl AdminConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        self.security.validate()
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminSecurityConfig {
    #[serde(default = "default_true")]
    pub require_reason: bool,
    #[serde(default = "default_true")]
    pub require_step_up: bool,
    #[serde(default = "default_admin_required_acr")]
    pub required_acr: String,
    #[serde(default = "default_admin_required_amr")]
    pub required_amr: Vec<String>,
    #[serde(default = "default_admin_max_elevation_seconds")]
    pub max_elevation_seconds: u64,
    #[serde(default = "default_false")]
    pub require_approval: bool,
    #[serde(default = "default_admin_max_approval_age_seconds")]
    pub max_approval_age_seconds: u64,
    #[serde(default = "default_true")]
    pub breakglass_enabled: bool,
}

impl Default for AdminSecurityConfig {
    fn default() -> Self {
        Self {
            require_reason: default_true(),
            require_step_up: default_true(),
            required_acr: default_admin_required_acr(),
            required_amr: default_admin_required_amr(),
            max_elevation_seconds: default_admin_max_elevation_seconds(),
            require_approval: default_false(),
            max_approval_age_seconds: default_admin_max_approval_age_seconds(),
            breakglass_enabled: default_true(),
        }
    }
}

impl AdminSecurityConfig {
    fn validate(&self) -> QidResult<()> {
        if self.require_step_up {
            if self.required_acr.trim().is_empty() {
                return Err(QidError::Config {
                    message:
                        "admin.security.required_acr must not be empty when step-up is required"
                            .to_string(),
                });
            }
            if self.required_amr.is_empty() {
                return Err(QidError::Config {
                    message:
                        "admin.security.required_amr must not be empty when step-up is required"
                            .to_string(),
                });
            }
            for method in &self.required_amr {
                if method.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "admin.security.required_amr must not contain empty values"
                            .to_string(),
                    });
                }
            }
        }
        if self.max_elevation_seconds == 0 {
            return Err(QidError::Config {
                message: "admin.security.max_elevation_seconds must be greater than zero"
                    .to_string(),
            });
        }
        if self.require_approval && self.max_approval_age_seconds == 0 {
            return Err(QidError::Config {
                message: "admin.security.max_approval_age_seconds must be greater than zero when approval is required"
                    .to_string(),
            });
        }
        Ok(())
    }
}

pub fn default_admin_required_acr() -> String {
    "phr".to_string()
}

pub fn default_admin_required_amr() -> Vec<String> {
    vec!["webauthn".to_string()]
}

fn default_admin_max_elevation_seconds() -> u64 {
    900
}

fn default_admin_max_approval_age_seconds() -> u64 {
    3600
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsConfig {
    #[serde(default)]
    pub cache: OpsCacheConfig,
    #[serde(default)]
    pub cluster: OpsClusterConfig,
    #[serde(default)]
    pub backup: OpsBackupConfig,
    #[serde(default)]
    pub emergency: OpsEmergencyConfig,
}

impl OpsConfig {
    pub fn validate(&self) -> QidResult<()> {
        self.cache.validate()?;
        self.cluster.validate()?;
        self.backup.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsCacheConfig {
    #[serde(default = "default_ops_cache_kind")]
    pub kind: String,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default = "default_ops_cache_key_prefix")]
    pub key_prefix: String,
    #[serde(default = "default_ops_cache_ttl_seconds")]
    pub ttl_seconds: u64,
}

impl Default for OpsCacheConfig {
    fn default() -> Self {
        Self {
            kind: default_ops_cache_kind(),
            endpoints: Vec::new(),
            key_prefix: default_ops_cache_key_prefix(),
            ttl_seconds: default_ops_cache_ttl_seconds(),
        }
    }
}

impl OpsCacheConfig {
    fn validate(&self) -> QidResult<()> {
        match self.kind.as_str() {
            "disabled" => Ok(()),
            "redis" | "valkey" => {
                if self.endpoints.is_empty() {
                    return Err(QidError::Config {
                        message: format!("ops.cache.kind={} requires endpoints", self.kind),
                    });
                }
                if self.endpoints.iter().any(|e| e.trim().is_empty()) {
                    return Err(QidError::Config {
                        message: "ops.cache.endpoints must not contain blank entries".to_string(),
                    });
                }
                if self.key_prefix.trim().is_empty() {
                    return Err(QidError::Config {
                        message: "ops.cache.key_prefix must not be empty".to_string(),
                    });
                }
                if self.ttl_seconds == 0 {
                    return Err(QidError::Config {
                        message: "ops.cache.ttl_seconds must be greater than zero".to_string(),
                    });
                }
                Ok(())
            }
            other => Err(QidError::Config {
                message: format!("unsupported ops.cache.kind: {other}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsClusterConfig {
    #[serde(default)]
    pub cluster_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default = "default_leader_lease_ttl_seconds")]
    pub leader_lease_ttl_seconds: u64,
    #[serde(default)]
    pub multi_region_active_active: bool,
}

impl Default for OpsClusterConfig {
    fn default() -> Self {
        Self {
            cluster_id: None,
            region: None,
            node_id: None,
            leader_lease_ttl_seconds: default_leader_lease_ttl_seconds(),
            multi_region_active_active: false,
        }
    }
}

impl OpsClusterConfig {
    fn validate(&self) -> QidResult<()> {
        if self.leader_lease_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: "ops.cluster.leader_lease_ttl_seconds must be greater than zero"
                    .to_string(),
            });
        }
        if self.multi_region_active_active {
            for (name, value) in [
                ("cluster_id", &self.cluster_id),
                ("region", &self.region),
                ("node_id", &self.node_id),
            ] {
                if value.as_deref().unwrap_or_default().trim().is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "ops.cluster.{name} is required when multi_region_active_active is enabled"
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsBackupConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub object_store_uri: Option<String>,
    #[serde(default)]
    pub migration_version: Option<String>,
}

impl OpsBackupConfig {
    fn validate(&self) -> QidResult<()> {
        if self.enabled {
            if self
                .object_store_uri
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Err(QidError::Config {
                    message: "ops.backup.object_store_uri is required when backup is enabled"
                        .to_string(),
                });
            }
            if self
                .migration_version
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                return Err(QidError::Config {
                    message: "ops.backup.migration_version is required when backup is enabled"
                        .to_string(),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpsEmergencyConfig {
    #[serde(default)]
    pub read_only: bool,
}

pub(crate) fn default_ops_cache_kind() -> String {
    "disabled".to_string()
}

pub(crate) fn default_ops_cache_key_prefix() -> String {
    "qid".to_string()
}

pub(crate) fn default_ops_cache_ttl_seconds() -> u64 {
    60
}

fn default_leader_lease_ttl_seconds() -> u64 {
    30
}

pub const DEFAULT_MAX_DCR_REQUEST_BYTES: usize = 2 * 1024 * 1024;

pub const DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS: u64 = 3600;

/// Largest request body the HTTP message signature content-digest verifier
/// buffers in memory before hashing (qid-http middleware). Configured
/// per-route body limits above this cannot be honored while content-digest
/// verification is required, so configuration load rejects that combination.
pub const CONTENT_DIGEST_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum number of statements in a federation trust chain.
pub const DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH: u64 = 5;

fn default_federation_trust_chain_max_depth() -> u64 {
    DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH
}
fn default_max_dcr_request_bytes() -> usize {
    DEFAULT_MAX_DCR_REQUEST_BYTES
}

fn default_dcr_registration_access_token_ttl_seconds() -> u64 {
    DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: String,
    pub public_base_url: String,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub notification: Option<ServerNotificationConfig>,
    #[serde(default)]
    pub http_message_signatures: HttpMessageSignaturesConfig,
    #[serde(default)]
    pub cors: CorsConfig,
    #[serde(default)]
    pub paths: ServerPaths,
    #[serde(default)]
    pub hsts: HstsConfig,
    #[serde(default)]
    pub quic: QuicConfig,
    #[serde(default = "default_max_dcr_request_bytes")]
    pub max_dcr_request_bytes: usize,
    #[serde(default = "default_dcr_registration_access_token_ttl_seconds")]
    pub dcr_registration_access_token_ttl_seconds: u64,
    /// Maximum statements including leaf and anchor (positive, default 5).
    #[serde(default = "default_federation_trust_chain_max_depth")]
    pub trust_chain_max_depth: u64,
}

/// Optional server notification transport. Absent means no transport is
/// composed; a present value must name a supported provider and a positive
/// timeout. Secrets never appear in errors or serialization.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerNotificationConfig {
    pub provider: String,
    #[serde(default = "default_notification_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_max_concurrent_deliveries")]
    pub max_concurrent_deliveries: usize,
}

impl std::fmt::Debug for ServerNotificationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerNotificationConfig")
            .field("provider", &"<redacted>")
            .field("timeout_seconds", &self.timeout_seconds)
            .field("max_concurrent_deliveries", &self.max_concurrent_deliveries)
            .finish()
    }
}

fn default_max_concurrent_deliveries() -> usize {
    16
}

fn default_notification_timeout_seconds() -> u64 {
    10
}

impl ServerNotificationConfig {
    pub fn validate(&self) -> QidResult<()> {
        if self.max_concurrent_deliveries == 0 {
            return Err(QidError::Config {
                message: "server.notification.max_concurrent_deliveries must be positive".into(),
            });
        }
        if self.timeout_seconds == 0 {
            return Err(QidError::Config {
                message: "server.notification.timeout_seconds must be greater than zero"
                    .to_string(),
            });
        }
        if self.provider.trim() != self.provider {
            return Err(QidError::Config {
                message: "server.notification.provider must not contain surrounding whitespace"
                    .to_string(),
            });
        }
        let url = url::Url::parse(&self.provider).map_err(|_| QidError::Config {
            message: "server.notification.provider must be an absolute https:// or smtp(s):// URL"
                .to_string(),
        })?;
        match url.scheme() {
            "https" => {
                if url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                {
                    return Err(QidError::Config {
                        message:
                            "server.notification.provider must be https:// without user information, query or fragment"
                                .to_string(),
                    });
                }
                Ok(())
            }
            "smtp" | "smtps" => {
                if !url.username().is_empty() || url.password().is_some() {
                    return Err(QidError::Config {
                        message: "server.notification.provider must not contain credentials"
                            .to_string(),
                    });
                }
                if url.query().is_some() || url.fragment().is_some() {
                    return Err(QidError::Config {
                        message: "server.notification.provider must not contain query or fragment"
                            .to_string(),
                    });
                }
                if !url.path().is_empty() && url.path() != "/" {
                    return Err(QidError::Config {
                        message: "server.notification.provider must not contain a path".to_string(),
                    });
                }
                if url.host_str().is_none_or(|host| host.trim().is_empty()) {
                    return Err(QidError::Config {
                        message: "server.notification.provider must name a server host".to_string(),
                    });
                }
                Ok(())
            }
            _ => Err(QidError::Config {
                message: "server.notification.provider must use https://, smtp:// or smtps://"
                    .to_string(),
            }),
        }
    }
}

impl ServerConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.trust_chain_max_depth == 0 {
            return Err(QidError::Config {
                message: "server.trust_chain_max_depth must be positive".to_string(),
            });
        }
        if self.max_dcr_request_bytes == 0 {
            return Err(QidError::Config {
                message: "server.max_dcr_request_bytes must be positive".to_string(),
            });
        }
        if self.dcr_registration_access_token_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: "server.dcr_registration_access_token_ttl_seconds must be positive"
                    .to_string(),
            });
        }
        if usize::try_from(self.dcr_registration_access_token_ttl_seconds).is_err() {
            return Err(QidError::Config {
                message: "server.dcr_registration_access_token_ttl_seconds must fit the expiry claim representation (usize)"
                    .to_string(),
            });
        }
        if self.http_message_signatures.enabled
            && self.http_message_signatures.require_content_digest
            && self.max_dcr_request_bytes > CONTENT_DIGEST_MAX_BODY_BYTES
        {
            return Err(QidError::Config {
                message: format!(
                    "server.max_dcr_request_bytes {} exceeds the {CONTENT_DIGEST_MAX_BODY_BYTES}-byte content-digest buffering limit; lower it to at most {CONTENT_DIGEST_MAX_BODY_BYTES} or disable http_message_signatures.require_content_digest",
                    self.max_dcr_request_bytes
                ),
            });
        }
        self.listen
            .parse::<std::net::SocketAddr>()
            .map_err(|e| QidError::Config {
                message: format!("server.listen must be a valid socket address: {e}"),
            })?;
        url::Url::parse(&self.public_base_url).map_err(|e| QidError::Config {
            message: format!("server.public_base_url must be a valid URL: {e}"),
        })?;
        self.cors.validate()?;
        self.hsts.validate()?;
        self.http_message_signatures.validate()?;
        self.paths.validate(&self.public_base_url)?;
        self.quic.validate()?;
        if let Some(tls) = &self.tls {
            tls.validate()?;
        }
        if let Some(notification) = &self.notification {
            notification.validate()?;
        }
        Ok(())
    }
}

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
    fn validate(&self) -> QidResult<()> {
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

/// Default maximum number of entries in one Authorization API 1.0 §7 boxcar.
pub const DEFAULT_AUTHZEN_EVALUATIONS_MAX: usize = 100;
/// Default maximum page size (results returned) for one Authorization API
/// 1.0 §8 search request. Per-request evaluation work is bounded separately by
/// `authzen_search_scan_max`.
pub const DEFAULT_AUTHZEN_SEARCH_MAX: usize = 100;
/// Default per-request evaluation budget for one Authorization API 1.0 §8
/// search request: at most this many universe candidates are verified through
/// the evaluation core before the page closes (possibly partially) with a
/// continuation token.
pub const DEFAULT_AUTHZEN_SEARCH_SCAN_MAX: usize = 1000;

mod paths;
pub use paths::*;

/// QUIC transport for qidd (helper-level listener, opt-in).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QuicConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_quic_bind")]
    pub bind: String,
    #[serde(default)]
    pub certificate_path: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default = "default_quic_max_bidi_streams")]
    pub max_bidi_streams: u32,
}

impl Default for QuicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: default_quic_bind(),
            certificate_path: None,
            private_key_path: None,
            max_bidi_streams: default_quic_max_bidi_streams(),
        }
    }
}

fn default_quic_bind() -> String {
    "[::]:4433".to_string()
}

fn default_quic_max_bidi_streams() -> u32 {
    100
}

impl QuicConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if !self.enabled {
            return Ok(());
        }
        self.bind
            .parse::<std::net::SocketAddr>()
            .map_err(|e| QidError::Config {
                message: format!("server.quic.bind must be a valid socket address: {e}"),
            })?;
        if self
            .certificate_path
            .as_deref()
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            return Err(QidError::Config {
                message: "server.quic.certificate_path is required when QUIC is enabled"
                    .to_string(),
            });
        }
        if self
            .private_key_path
            .as_deref()
            .unwrap_or_default()
            .trim()
            .is_empty()
        {
            return Err(QidError::Config {
                message: "server.quic.private_key_path is required when QUIC is enabled"
                    .to_string(),
            });
        }
        if self.max_bidi_streams == 0 {
            return Err(QidError::Config {
                message: "server.quic.max_bidi_streams must be greater than zero".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: String,
    pub key: String,
    /// PEM bundle containing trust anchors for optional native client authentication.
    #[serde(default)]
    pub client_ca: Option<String>,
    /// PEM or DER certificate revocation lists enforced during client path validation.
    #[serde(default)]
    pub client_crls: Vec<String>,
    /// DER OCSP response paths in certificate-chain order; only the leaf may have a response.
    /// Later entries must be null.
    #[serde(default)]
    pub ocsp_responses: Vec<Option<String>>,
}

impl TlsConfig {
    fn validate(&self) -> QidResult<()> {
        if self.cert.trim().is_empty() || self.key.trim().is_empty() {
            return Err(QidError::Config {
                message: "server.tls.cert and server.tls.key must not be empty".to_string(),
            });
        }
        if self
            .client_ca
            .as_deref()
            .is_some_and(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: "server.tls.client_ca must not be empty".to_string(),
            });
        }
        if self.client_crls.iter().any(|path| path.trim().is_empty()) {
            return Err(QidError::Config {
                message: "server.tls.client_crls entries must not be empty".to_string(),
            });
        }
        if !self.client_crls.is_empty() && self.client_ca.is_none() {
            return Err(QidError::Config {
                message: "server.tls.client_crls requires server.tls.client_ca".to_string(),
            });
        }
        if self
            .ocsp_responses
            .iter()
            .flatten()
            .any(|path| path.trim().is_empty())
        {
            return Err(QidError::Config {
                message: "server.tls.ocsp_responses paths must not be empty".to_string(),
            });
        }
        if !self.ocsp_responses.is_empty() && self.ocsp_responses.iter().all(Option::is_none) {
            return Err(QidError::Config {
                message: "server.tls.ocsp_responses must contain at least one response".to_string(),
            });
        }
        Ok(())
    }
}

fn default_auth_email_magic_link_send_path() -> String {
    "/api/v1/:realm/auth/email-magic-link/send".into()
}
fn default_auth_email_magic_link_verify_path() -> String {
    "/api/v1/:realm/auth/email-magic-link/verify".into()
}
