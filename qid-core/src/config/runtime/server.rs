//! Server configuration.

use super::*;

pub const DEFAULT_MAX_DCR_REQUEST_BYTES: usize = 2 * 1024 * 1024;

pub const DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS: u64 = 3600;

pub const DEFAULT_DEVICE_VERIFICATION_USER_CODE_MAX_ATTEMPTS_PER_IP: u32 = 20;
pub const DEFAULT_DEVICE_VERIFICATION_USER_CODE_WINDOW_SECONDS: u64 = 300;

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
#[serde(default, deny_unknown_fields)]
pub struct DeviceVerificationUserCodeRateLimitConfig {
    /// Maximum submitted user codes per TCP peer address in one fixed window.
    pub max_attempts_per_ip: u32,
    /// Fixed rate-limit window in seconds.
    pub window_seconds: u64,
}

impl Default for DeviceVerificationUserCodeRateLimitConfig {
    fn default() -> Self {
        Self {
            max_attempts_per_ip: DEFAULT_DEVICE_VERIFICATION_USER_CODE_MAX_ATTEMPTS_PER_IP,
            window_seconds: DEFAULT_DEVICE_VERIFICATION_USER_CODE_WINDOW_SECONDS,
        }
    }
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
    /// Process-local budget for device user-code lookups, keyed by TCP peer IP.
    #[serde(default)]
    pub device_verification_user_code_rate_limit: DeviceVerificationUserCodeRateLimitConfig,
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
        if self
            .device_verification_user_code_rate_limit
            .max_attempts_per_ip
            == 0
        {
            return Err(QidError::Config {
                message: "server.device_verification_user_code_rate_limit.max_attempts_per_ip must be positive".to_string(),
            });
        }
        if self.device_verification_user_code_rate_limit.window_seconds == 0 {
            return Err(QidError::Config {
                message: "server.device_verification_user_code_rate_limit.window_seconds must be positive".to_string(),
            });
        }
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
