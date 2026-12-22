//! QUIC and TLS configuration.

use super::*;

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
    pub(crate) fn validate(&self) -> QidResult<()> {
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
