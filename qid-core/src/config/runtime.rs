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

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerPaths {
    #[serde(default = "default_health_path")]
    pub health: String,
    #[serde(default = "default_ready_path")]
    pub ready: String,
    #[serde(default = "default_jwks_path")]
    pub jwks: String,
    #[serde(default = "default_well_known_openid_configuration")]
    pub well_known_openid_configuration: String,
    #[serde(default = "default_well_known_oauth_authorization_server")]
    pub well_known_oauth_authorization_server: String,
    #[serde(default = "default_well_known_oauth_protected_resource")]
    pub well_known_oauth_protected_resource: String,
    #[serde(default = "default_well_known_authzen_configuration")]
    pub well_known_authzen_configuration: String,
    #[serde(default = "default_authorize_path")]
    pub authorize: String,
    #[serde(default = "default_par_path")]
    pub par: String,
    #[serde(default = "default_device_authorization_path")]
    pub device_authorization: String,
    #[serde(default = "default_device_verification_path")]
    pub device_verification: String,
    #[serde(default = "default_backchannel_authentication_path")]
    pub backchannel_authentication: String,
    #[serde(default = "default_dynamic_client_registration_path")]
    pub dynamic_client_registration: String,
    #[serde(default = "default_dynamic_client_registration_management_path")]
    pub dynamic_client_registration_management: String,
    #[serde(default = "default_userinfo_path")]
    pub userinfo: String,
    #[serde(default = "default_token_path")]
    pub token: String,
    #[serde(default = "default_introspect_path")]
    pub introspect: String,
    #[serde(default = "default_revoke_path")]
    pub revoke: String,
    #[serde(default = "default_pep_decision_path")]
    pub pep_decision: String,
    #[serde(default = "default_authzen_evaluation_path")]
    pub authzen_evaluation: String,
    #[serde(default = "default_authzen_evaluations_path")]
    pub authzen_evaluations: String,
    #[serde(default = "default_authzen_evaluations_max")]
    pub authzen_evaluations_max: usize,
    #[serde(default = "default_authzen_search_subject_path")]
    pub authzen_search_subject: String,
    #[serde(default = "default_authzen_search_resource_path")]
    pub authzen_search_resource: String,
    #[serde(default = "default_authzen_search_action_path")]
    pub authzen_search_action: String,
    #[serde(default = "default_authzen_search_max")]
    pub authzen_search_max: usize,
    #[serde(default = "default_authzen_search_scan_max")]
    pub authzen_search_scan_max: usize,
    #[serde(default = "default_assertion_path")]
    pub assertion: String,
    #[serde(default = "default_auth_password_path")]
    pub auth_password: String,
    #[serde(default = "default_auth_email_magic_link_send_path")]
    pub auth_email_magic_link_send: String,
    #[serde(default = "default_auth_email_magic_link_verify_path")]
    pub auth_email_magic_link_verify: String,
    #[serde(default = "default_auth_session_refresh_path")]
    pub auth_session_refresh: String,
    #[serde(default = "default_auth_session_revoke_path")]
    pub auth_session_revoke: String,
    #[serde(default = "default_logout_path")]
    pub logout: String,
    #[serde(default = "default_backchannel_logout_path")]
    pub backchannel_logout: String,
    #[serde(default = "default_auth_webauthn_start_path")]
    pub auth_webauthn_start: String,
    #[serde(default = "default_auth_webauthn_finish_path")]
    pub auth_webauthn_finish: String,
    #[serde(default = "default_auth_webauthn_auth_start_path")]
    pub auth_webauthn_auth_start: String,
    #[serde(default = "default_auth_webauthn_auth_finish_path")]
    pub auth_webauthn_auth_finish: String,
    #[serde(default = "default_auth_webauthn_discoverable_start_path")]
    pub auth_webauthn_discoverable_start: String,
    #[serde(default = "default_auth_webauthn_discoverable_finish_path")]
    pub auth_webauthn_discoverable_finish: String,
    #[serde(default = "default_capport_details_path")]
    pub capport_details: String,
}

impl Default for ServerPaths {
    fn default() -> Self {
        Self {
            health: default_health_path(),
            ready: default_ready_path(),
            jwks: default_jwks_path(),
            well_known_openid_configuration: default_well_known_openid_configuration(),
            well_known_oauth_authorization_server: default_well_known_oauth_authorization_server(),
            well_known_oauth_protected_resource: default_well_known_oauth_protected_resource(),
            well_known_authzen_configuration: default_well_known_authzen_configuration(),
            authorize: default_authorize_path(),
            par: default_par_path(),
            device_authorization: default_device_authorization_path(),
            device_verification: default_device_verification_path(),
            backchannel_authentication: default_backchannel_authentication_path(),
            dynamic_client_registration: default_dynamic_client_registration_path(),
            dynamic_client_registration_management:
                default_dynamic_client_registration_management_path(),
            userinfo: default_userinfo_path(),
            token: default_token_path(),
            introspect: default_introspect_path(),
            revoke: default_revoke_path(),
            pep_decision: default_pep_decision_path(),
            authzen_evaluation: default_authzen_evaluation_path(),
            authzen_evaluations: default_authzen_evaluations_path(),
            authzen_evaluations_max: default_authzen_evaluations_max(),
            authzen_search_subject: default_authzen_search_subject_path(),
            authzen_search_resource: default_authzen_search_resource_path(),
            authzen_search_action: default_authzen_search_action_path(),
            authzen_search_max: default_authzen_search_max(),
            authzen_search_scan_max: default_authzen_search_scan_max(),
            assertion: default_assertion_path(),
            auth_password: default_auth_password_path(),
            auth_email_magic_link_send: default_auth_email_magic_link_send_path(),
            auth_email_magic_link_verify: default_auth_email_magic_link_verify_path(),
            auth_session_refresh: default_auth_session_refresh_path(),
            auth_session_revoke: default_auth_session_revoke_path(),
            logout: default_logout_path(),
            backchannel_logout: default_backchannel_logout_path(),
            auth_webauthn_start: default_auth_webauthn_start_path(),
            auth_webauthn_finish: default_auth_webauthn_finish_path(),
            auth_webauthn_auth_start: default_auth_webauthn_auth_start_path(),
            auth_webauthn_auth_finish: default_auth_webauthn_auth_finish_path(),
            auth_webauthn_discoverable_start: default_auth_webauthn_discoverable_start_path(),
            auth_webauthn_discoverable_finish: default_auth_webauthn_discoverable_finish_path(),
            capport_details: default_capport_details_path(),
        }
    }
}

/// Axum 0.7 treats `:` (path params) and `*` (wildcards) as router syntax
/// anywhere in a route pattern, so a literally-mounted `server.paths` value
/// containing either would mount a parameter/wildcard route instead of the
/// intended fixed path. Shared by [`ServerPaths::validate`], which rejects
/// such values before any router construction, regardless of collision
/// outcome.
fn contains_router_metacharacters(value: &str) -> bool {
    value.contains(':') || value.contains('*')
}

/// Identifier path for Authorization API 1.0 §9.2 discovery routing: the
/// path component of the configured PDP identifier
/// (`server.public_base_url`). A root identifier yields `""`;
/// `https://example.com/tenant` yields `"/tenant"`. Shared with
/// `qid-proxy::pep_decision::pep_decision_routes`, which mounts the computed
/// discovery route; keep the derivation identical here so validation rejects
/// every collision the router would panic on.
pub fn authzen_identifier_path(public_base_url: &str) -> String {
    let after_scheme = match public_base_url.find("://") {
        Some(idx) => &public_base_url[idx + 3..],
        None => match public_base_url.find('/') {
            Some(slash) => return public_base_url[slash..].trim_end_matches('/').to_string(),
            None => return String::new(),
        },
    };
    match after_scheme.find('/') {
        Some(slash) => after_scheme[slash..].trim_end_matches('/').to_string(),
        None => String::new(),
    }
}

impl ServerPaths {
    /// Computed AuthZEN discovery route mounted by
    /// `qid-proxy::pep_decision::pep_decision_routes`: the trimmed
    /// `well_known_authzen_configuration` base plus
    /// [`authzen_identifier_path`]. Shares the exact derivation the router
    /// uses so validation and routing cannot drift.
    pub fn authzen_discovery_route(&self, public_base_url: &str) -> String {
        format!(
            "{}{}",
            self.well_known_authzen_configuration.trim_end_matches('/'),
            authzen_identifier_path(public_base_url)
        )
    }

    fn validate(&self, public_base_url: &str) -> QidResult<()> {
        let paths = self.validate_path_entries()?;
        self.validate_literal_paths()?;
        self.validate_authzen_base()?;
        self.validate_authzen_trimmed_collisions(public_base_url, &paths)?;
        self.validate_authzen_discovery_collisions(public_base_url, &paths)?;
        self.validate_authzen_limits()?;
        self.validate_email_magic_link_paths()?;
        self.validate_capport_paths()?;
        Ok(())
    }

    fn validate_path_entries(&self) -> QidResult<Vec<(&str, &str)>> {
        let mut seen = std::collections::HashSet::new();
        let paths: Vec<(&str, &str)> = vec![
            ("health", self.health.as_str()),
            ("ready", self.ready.as_str()),
            ("jwks", self.jwks.as_str()),
            (
                "well_known_openid_configuration",
                self.well_known_openid_configuration.as_str(),
            ),
            (
                "well_known_oauth_authorization_server",
                self.well_known_oauth_authorization_server.as_str(),
            ),
            (
                "well_known_oauth_protected_resource",
                self.well_known_oauth_protected_resource.as_str(),
            ),
            (
                "well_known_authzen_configuration",
                self.well_known_authzen_configuration.as_str(),
            ),
            ("authorize", self.authorize.as_str()),
            ("par", self.par.as_str()),
            ("device_authorization", self.device_authorization.as_str()),
            ("device_verification", self.device_verification.as_str()),
            (
                "backchannel_authentication",
                self.backchannel_authentication.as_str(),
            ),
            (
                "dynamic_client_registration",
                self.dynamic_client_registration.as_str(),
            ),
            (
                "dynamic_client_registration_management",
                self.dynamic_client_registration_management.as_str(),
            ),
            ("userinfo", self.userinfo.as_str()),
            ("token", self.token.as_str()),
            ("introspect", self.introspect.as_str()),
            ("revoke", self.revoke.as_str()),
            ("pep_decision", self.pep_decision.as_str()),
            ("authzen_evaluation", self.authzen_evaluation.as_str()),
            ("authzen_evaluations", self.authzen_evaluations.as_str()),
            (
                "authzen_search_subject",
                self.authzen_search_subject.as_str(),
            ),
            (
                "authzen_search_resource",
                self.authzen_search_resource.as_str(),
            ),
            ("authzen_search_action", self.authzen_search_action.as_str()),
            ("assertion", self.assertion.as_str()),
            ("auth_password", self.auth_password.as_str()),
            (
                "auth_email_magic_link_send",
                self.auth_email_magic_link_send.as_str(),
            ),
            (
                "auth_email_magic_link_verify",
                self.auth_email_magic_link_verify.as_str(),
            ),
            ("auth_session_refresh", self.auth_session_refresh.as_str()),
            ("auth_session_revoke", self.auth_session_revoke.as_str()),
            ("logout", self.logout.as_str()),
            ("backchannel_logout", self.backchannel_logout.as_str()),
            ("auth_webauthn_start", self.auth_webauthn_start.as_str()),
            ("auth_webauthn_finish", self.auth_webauthn_finish.as_str()),
            (
                "auth_webauthn_auth_start",
                self.auth_webauthn_auth_start.as_str(),
            ),
            (
                "auth_webauthn_auth_finish",
                self.auth_webauthn_auth_finish.as_str(),
            ),
            (
                "auth_webauthn_discoverable_start",
                self.auth_webauthn_discoverable_start.as_str(),
            ),
            (
                "auth_webauthn_discoverable_finish",
                self.auth_webauthn_discoverable_finish.as_str(),
            ),
            ("capport_details", self.capport_details.as_str()),
        ];
        for (_, p) in &paths {
            if p.is_empty() {
                return Err(QidError::Config {
                    message: "server.paths value must not be empty".to_string(),
                });
            }
            if !p.starts_with('/') {
                return Err(QidError::Config {
                    message: format!("server.paths value must start with '/': {p}"),
                });
            }
            if !seen.insert(*p) {
                return Err(QidError::Config {
                    message: format!("server.paths contains duplicate value: {p}"),
                });
            }
        }
        Ok(paths)
    }

    fn validate_literal_paths(&self) -> QidResult<()> {
        // Axum 0.7 treats `:` and `*` as router syntax anywhere in a route
        // pattern, so a literally-mounted path containing either would mount
        // a parameter/wildcard route instead of the intended fixed path
        // (the seq915 defect class). The fields below are contractually
        // literal: each is mounted as-is with `.route(&paths.<name>, ..)`
        // and its handler (or CSRF/URL-building use) treats the value as a
        // fixed string, while no default, test, or example config gives any
        // of them an intentional `:param` use. Intentional-pattern fields
        // (`assertion`, `auth_password`, `auth_email_magic_link_*`,
        // `auth_session_*`, `auth_webauthn_*`, `capport_details`,
        // `dynamic_client_registration_management`) are excluded here and
        // keep their own per-field rules. Reject before any collision check,
        // regardless of collision outcome; derivation and collision logic
        // below are unchanged for accepted inputs.
        let literal_paths: Vec<(&str, &str)> = vec![
            ("health", self.health.as_str()),
            ("ready", self.ready.as_str()),
            ("jwks", self.jwks.as_str()),
            (
                "well_known_openid_configuration",
                self.well_known_openid_configuration.as_str(),
            ),
            (
                "well_known_oauth_authorization_server",
                self.well_known_oauth_authorization_server.as_str(),
            ),
            (
                "well_known_oauth_protected_resource",
                self.well_known_oauth_protected_resource.as_str(),
            ),
            ("authorize", self.authorize.as_str()),
            ("par", self.par.as_str()),
            ("device_authorization", self.device_authorization.as_str()),
            ("device_verification", self.device_verification.as_str()),
            (
                "backchannel_authentication",
                self.backchannel_authentication.as_str(),
            ),
            (
                "dynamic_client_registration",
                self.dynamic_client_registration.as_str(),
            ),
            ("userinfo", self.userinfo.as_str()),
            ("token", self.token.as_str()),
            ("introspect", self.introspect.as_str()),
            ("revoke", self.revoke.as_str()),
            ("pep_decision", self.pep_decision.as_str()),
            ("authzen_evaluation", self.authzen_evaluation.as_str()),
            ("authzen_evaluations", self.authzen_evaluations.as_str()),
            (
                "authzen_search_subject",
                self.authzen_search_subject.as_str(),
            ),
            (
                "authzen_search_resource",
                self.authzen_search_resource.as_str(),
            ),
            ("authzen_search_action", self.authzen_search_action.as_str()),
            ("logout", self.logout.as_str()),
            ("backchannel_logout", self.backchannel_logout.as_str()),
        ];
        for (name, value) in &literal_paths {
            if contains_router_metacharacters(value) {
                return Err(QidError::Config {
                    message: format!(
                        "server.paths.{name} '{value}' must not contain ':' or '*' (route would be interpreted as a router pattern)"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_authzen_base(&self) -> QidResult<()> {
        // The discovery base is literal by contract: it is concatenated with
        // the identifier path and mounted by `pep_decision_routes`, so a `:`
        // or `*` anywhere in the trimmed base would silently become Axum
        // param/wildcard syntax. Reject it here like the identifier path.
        if contains_router_metacharacters(
            self.well_known_authzen_configuration.trim_end_matches('/'),
        ) {
            return Err(QidError::Config {
                message: format!(
                    "server.paths.well_known_authzen_configuration '{}' must not contain ':' or '*' (AuthZEN discovery route would be interpreted as a router pattern)",
                    self.well_known_authzen_configuration.trim_end_matches('/'),
                ),
            });
        }
        Ok(())
    }

    fn validate_authzen_trimmed_collisions(
        &self,
        public_base_url: &str,
        paths: &[(&str, &str)],
    ) -> QidResult<()> {
        // pep_decision_routes registers the trimmed well-known authzen
        // configuration plus the PDP identifier path as exact GET routes
        // (plus the trailing-slash form), so a trimmed collision with any
        // other exact path would panic at router construction. The raw
        // duplicate check above stays unchanged; only the trimmed exact
        // forms are compared here.
        let effective = self.well_known_authzen_configuration.trim_end_matches('/');
        if effective.is_empty() {
            return Err(QidError::Config {
                message: "server.paths.well_known_authzen_configuration must not be empty: trimmed route is empty"
                    .to_string(),
            });
        }
        // Axum 0.7 treats `:` (path params) and `*` (wildcard) in the
        // route pattern as router syntax, so an identifier path containing
        // either would mount a parameter/wildcard route instead of the
        // literal discovery route. Reject it here, before any router
        // construction, regardless of collision outcome. A root
        // identifier (empty path) always passes.
        let identifier = authzen_identifier_path(public_base_url);
        if !identifier.is_empty() && (identifier.contains(':') || identifier.contains('*')) {
            return Err(QidError::Config {
                message: format!(
                    "server.public_base_url identifier path '{identifier}' must not contain ':' or '*' (AuthZEN discovery route would be interpreted as a router pattern)"
                ),
            });
        }
        let slash_form = format!("{effective}/");
        for (name, value) in paths {
            if *name == "well_known_authzen_configuration" {
                continue;
            }
            if *value == effective || *value == slash_form {
                return Err(QidError::Config {
                    message: format!(
                        "server.paths.{name} collides with server.paths.well_known_authzen_configuration: trimmed route '{effective}' collision with '{value}'"
                    ),
                });
            }
        }
        Ok(())
    }

    fn validate_authzen_discovery_collisions(
        &self,
        public_base_url: &str,
        paths: &[(&str, &str)],
    ) -> QidResult<()> {
        let effective = self.well_known_authzen_configuration.trim_end_matches('/');
        // The router mounts the computed discovery route (trimmed base
        // plus the identifier path derived from `public_base_url`) and
        // its trailing-slash form, using the shared
        // `authzen_discovery_route` derivation. A non-root identifier
        // moves the mounted route off the bare base, so collisions there
        // are invisible to the trimmed-base check above and must be
        // rejected here with the same exact-match normalization (other
        // values compare untrimmed against the discovery route and its
        // slash form). When the identifier is root, discovery equals the
        // trimmed base already checked above, so there is nothing more
        // to compare.
        let discovery = self.authzen_discovery_route(public_base_url);
        if discovery != effective {
            let discovery_slash = format!("{discovery}/");
            for (name, value) in paths {
                if *name == "well_known_authzen_configuration" {
                    continue;
                }
                if *value == discovery || *value == discovery_slash {
                    return Err(QidError::Config {
                        message: format!(
                            "server.paths.{name} collides with server.paths.well_known_authzen_configuration: computed discovery route '{discovery}' collision with '{value}'"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn validate_authzen_limits(&self) -> QidResult<()> {
        if self.authzen_evaluations_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_evaluations_max must be at least 1".to_string(),
            });
        }
        if self.authzen_search_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_search_max must be at least 1".to_string(),
            });
        }
        if self.authzen_search_scan_max == 0 {
            return Err(QidError::Config {
                message: "server.paths.authzen_search_scan_max must be at least 1".to_string(),
            });
        }
        Ok(())
    }

    fn validate_email_magic_link_paths(&self) -> QidResult<()> {
        for path in [
            &self.auth_email_magic_link_send,
            &self.auth_email_magic_link_verify,
        ] {
            let segments: Vec<_> = path[1..].split('/').collect();
            if segments.iter().filter(|s| **s == ":realm").count() != 1
                || segments.iter().any(|s| {
                    *s != ":realm"
                        && (s.is_empty()
                            || *s == "."
                            || *s == ".."
                            || !s
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_~.".contains(&b)))
                })
            {
                return Err(QidError::Config { message: "email magic link paths require one :realm segment and literal URL-safe path segments".into() });
            }
        }
        Ok(())
    }

    fn validate_capport_paths(&self) -> QidResult<()> {
        if !self
            .capport_details
            .split('/')
            .any(|segment| segment == ":realm")
        {
            return Err(QidError::Config {
                message: "server.paths.capport_details must contain a ':realm' segment".to_string(),
            });
        }
        if [CAPPORT_BIND_PATH, CAPPORT_UNBIND_PATH, CAPPORT_LOOKUP_PATH]
            .contains(&self.capport_details.as_str())
        {
            return Err(QidError::Config {
                message:
                    "server.paths.capport_details must not overlap a fixed CAPPORT control route"
                        .to_string(),
            });
        }
        Ok(())
    }
}

fn default_health_path() -> String {
    "/health".to_string()
}
fn default_ready_path() -> String {
    "/ready".to_string()
}
fn default_jwks_path() -> String {
    "/jwks".to_string()
}
fn default_well_known_openid_configuration() -> String {
    "/.well-known/openid-configuration".to_string()
}
fn default_well_known_oauth_authorization_server() -> String {
    "/.well-known/oauth-authorization-server".to_string()
}
fn default_well_known_oauth_protected_resource() -> String {
    "/.well-known/oauth-protected-resource".to_string()
}
fn default_well_known_authzen_configuration() -> String {
    "/.well-known/authzen-configuration".to_string()
}
fn default_authorize_path() -> String {
    "/oauth2/authorize".to_string()
}
fn default_par_path() -> String {
    "/oauth2/par".to_string()
}
fn default_device_authorization_path() -> String {
    "/oauth2/device_authorization".to_string()
}

fn default_device_verification_path() -> String {
    "/oauth2/device".to_string()
}
fn default_backchannel_authentication_path() -> String {
    "/oauth2/backchannel-authentication".to_string()
}
fn default_dynamic_client_registration_path() -> String {
    "/oauth2/register".to_string()
}
fn default_dynamic_client_registration_management_path() -> String {
    "/oauth2/register/:client_id".to_string()
}
fn default_userinfo_path() -> String {
    "/oidc/userinfo".to_string()
}
fn default_token_path() -> String {
    "/oauth2/token".to_string()
}
fn default_introspect_path() -> String {
    "/oauth2/introspect".to_string()
}
fn default_revoke_path() -> String {
    "/oauth2/revoke".to_string()
}
fn default_pep_decision_path() -> String {
    "/pep/decision/v1/evaluate".to_string()
}
fn default_authzen_evaluation_path() -> String {
    "/access/v1/evaluation".to_string()
}
fn default_authzen_evaluations_path() -> String {
    "/access/v1/evaluations".to_string()
}
fn default_authzen_evaluations_max() -> usize {
    DEFAULT_AUTHZEN_EVALUATIONS_MAX
}
fn default_authzen_search_subject_path() -> String {
    "/access/v1/search/subject".to_string()
}
fn default_authzen_search_resource_path() -> String {
    "/access/v1/search/resource".to_string()
}
fn default_authzen_search_action_path() -> String {
    "/access/v1/search/action".to_string()
}
fn default_authzen_search_max() -> usize {
    DEFAULT_AUTHZEN_SEARCH_MAX
}
fn default_authzen_search_scan_max() -> usize {
    DEFAULT_AUTHZEN_SEARCH_SCAN_MAX
}
fn default_assertion_path() -> String {
    "/pep/:realm/assertion".to_string()
}
fn default_logout_path() -> String {
    "/oidc/logout".to_string()
}
fn default_backchannel_logout_path() -> String {
    "/oidc/logout/backchannel".to_string()
}
fn default_auth_password_path() -> String {
    "/api/v1/:realm/auth/password".to_string()
}
fn default_auth_session_refresh_path() -> String {
    "/api/v1/:realm/auth/session/refresh".to_string()
}
fn default_auth_session_revoke_path() -> String {
    "/api/v1/:realm/auth/session/revoke".to_string()
}
fn default_auth_webauthn_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/start".to_string()
}
fn default_auth_webauthn_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/finish".to_string()
}
fn default_auth_webauthn_auth_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/auth/start".to_string()
}
fn default_auth_webauthn_auth_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/auth/finish".to_string()
}
fn default_auth_webauthn_discoverable_start_path() -> String {
    "/api/v1/:realm/auth/webauthn/discoverable/start".to_string()
}
fn default_auth_webauthn_discoverable_finish_path() -> String {
    "/api/v1/:realm/auth/webauthn/discoverable/finish".to_string()
}
fn default_capport_details_path() -> String {
    "/api/v1/:realm/captive-portal/api/v1/details".to_string()
}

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
