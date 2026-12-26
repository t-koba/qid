use super::*;
use std::time::{Duration, Instant};

/// Client-certificate revocation policy for EAP-TLS.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EapTlsClientRevocationMode {
    /// Require CRLs covering every non-anchor certificate and deny unknown status.
    #[default]
    RequireCrl,
    /// Do not check client-certificate revocation. Use only with an accepted
    /// alternate certificate lifecycle, such as very short certificate validity.
    Disabled,
}

/// Server OCSP stapling policy for EAP-TLS.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EapTlsServerOcspMode {
    /// Require a validated Basic OCSP response for the server leaf.
    #[default]
    Required,
    /// Staple a response when configured, but permit none when absent.
    /// Peers may reject handshakes without a staple.
    Optional,
}

/// Load-time freshness policy for a configured EAP-TLS server staple.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EapTlsServerOcspFreshness {
    /// Maximum interval from thisUpdate to nextUpdate (default: seven days).
    pub max_validity_seconds: u32,
    /// Allowed future skew for producedAt and thisUpdate (default: five minutes).
    pub clock_skew_seconds: u32,
}

impl Default for EapTlsServerOcspFreshness {
    fn default() -> Self {
        Self {
            max_validity_seconds: 7 * 24 * 60 * 60,
            clock_skew_seconds: 5 * 60,
        }
    }
}

/// Per-realm bounds for concurrent EAP-TLS handshakes and TLS flights.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EapTlsSessionLimitsConfig {
    pub max_sessions: usize,
    /// Lifetime measured from session admission.
    pub session_ttl_seconds: u64,
    pub max_tls_input_bytes: usize,
    pub max_tls_output_bytes: usize,
}

impl Default for EapTlsSessionLimitsConfig {
    fn default() -> Self {
        Self {
            max_sessions: 256,
            session_ttl_seconds: 60,
            max_tls_input_bytes: 262_144,
            max_tls_output_bytes: 262_144,
        }
    }
}

/// Per-realm bounds for encoded UDP Access-Request responses.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RadiusUdpDuplicateCacheConfig {
    pub max_entries: usize,
    /// Lifetime measured from response insertion; replays do not extend it.
    pub ttl_seconds: u64,
}

impl Default for RadiusUdpDuplicateCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 256,
            ttl_seconds: 5,
        }
    }
}

impl RadiusUdpDuplicateCacheConfig {
    /// Validate the bounds and return the response lifetime for a UDP listener.
    pub fn validated_ttl(&self) -> Result<Duration, &'static str> {
        if self.max_entries == 0 {
            return Err("max_entries must be nonzero");
        }
        let ttl = Duration::from_secs(self.ttl_seconds);
        if ttl.is_zero() || Instant::now().checked_add(ttl).is_none() {
            return Err("ttl_seconds must be nonzero and fit a monotonic deadline");
        }
        Ok(ttl)
    }
}

/// Protocol profile for the realm's RADIUS/TLS listener.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RadiusTlsProfile {
    #[default]
    Rfc6614,
    RadiusV11,
}

/// Per-realm limits for persistent RadSec streams.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RadiusTlsConnectionLimitsConfig {
    /// Maximum simultaneous authenticated or handshaking TCP connections.
    pub max_connections: usize,
    /// Maximum time allowed for the TLS handshake.
    pub handshake_timeout_seconds: u64,
    /// Maximum wait for the first byte of the next RADIUS packet.
    pub idle_timeout_seconds: u64,
    /// Maximum time to finish a RADIUS packet after its first byte.
    pub frame_timeout_seconds: u64,
    /// Maximum time to write and flush a RADIUS response.
    pub write_timeout_seconds: u64,
}

impl Default for RadiusTlsConnectionLimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 128,
            handshake_timeout_seconds: 10,
            idle_timeout_seconds: 300,
            frame_timeout_seconds: 30,
            write_timeout_seconds: 30,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkAaaProtocolConfig {
    /// Enable RADIUS authentication over UDP.
    #[serde(default)]
    pub radius: bool,
    #[serde(default)]
    pub radius_authentication_bind: Option<String>,
    #[serde(default)]
    pub radius_udp_duplicate_cache: RadiusUdpDuplicateCacheConfig,
    /// Enable RADIUS authentication over mutual TLS (RadSec).
    #[serde(default)]
    pub radius_tls: bool,
    #[serde(default)]
    pub radius_tls_profile: RadiusTlsProfile,
    #[serde(default)]
    pub radius_tls_bind: Option<String>,
    #[serde(default)]
    pub radius_tls_certificate_path: Option<String>,
    #[serde(default)]
    pub radius_tls_private_key_path: Option<String>,
    #[serde(default)]
    pub radius_tls_client_ca_path: Option<String>,
    /// SHA-256 of each permitted RadSec client leaf in DER, as 64 hex digits.
    #[serde(default)]
    pub radius_tls_client_fingerprints: Vec<String>,
    #[serde(default)]
    pub radius_tls_connection_limits: RadiusTlsConnectionLimitsConfig,
    #[serde(default)]
    pub eap: bool,
    #[serde(default)]
    pub eap_tls: bool,
    #[serde(default)]
    pub eap_tls_session_limits: EapTlsSessionLimitsConfig,
    /// Default: require client CRLs and deny unknown revocation status.
    #[serde(default)]
    pub eap_tls_client_revocation_mode: EapTlsClientRevocationMode,
    /// Default: require a server-leaf OCSP response.
    #[serde(default)]
    pub eap_tls_server_ocsp_mode: EapTlsServerOcspMode,
    #[serde(default)]
    pub eap_tls_server_ocsp_freshness: EapTlsServerOcspFreshness,
    #[serde(default)]
    pub eap_tls_certificate_path: Option<String>,
    #[serde(default)]
    pub eap_tls_private_key_path: Option<String>,
    #[serde(default)]
    pub eap_tls_client_ca_path: Option<String>,
    #[serde(default)]
    pub eap_tls_client_crl_paths: Vec<String>,
    #[serde(default)]
    pub eap_tls_server_ocsp_response_path: Option<String>,
    #[serde(default)]
    pub eap_tls_user_mappings: Vec<EapTlsUserMappingConfig>,
    #[serde(default)]
    pub capport: bool,
    #[serde(default = "default_capport_binding_ttl")]
    pub capport_binding_ttl_seconds: std::num::NonZeroU64,
    #[serde(default = "default_capport_binding_max_ttl")]
    pub capport_binding_max_ttl_seconds: std::num::NonZeroU64,
    #[serde(default)]
    pub coa: bool,
    #[serde(default)]
    pub coa_bind: Option<String>,
    /// Answer CoA/Disconnect-Request packets over the RadSec (TLS)
    /// listener instead of dropping them. Requires `radius_tls`;
    /// independent of the UDP CoA listener gated by `coa`.
    #[serde(default)]
    pub coa_tls: bool,
    #[serde(default)]
    pub accounting: bool,
    #[serde(default)]
    pub accounting_bind: Option<String>,
    /// Enable TACACS+ (RFC 8907) over TCP.
    #[serde(default)]
    pub tacacs_plus: bool,
    #[serde(default)]
    pub tacacs_plus_bind: Option<String>,
    #[serde(default = "default_tacacs_plus_max_priv_lvl")]
    pub tacacs_plus_max_priv_lvl: u8,
    #[serde(default = "default_tacacs_plus_single_connect_idle_timeout_seconds")]
    pub tacacs_plus_single_connect_idle_timeout_seconds: u64,
    /// Bounded async accounting sink queue capacity (lines). Paired with
    /// `qid_network::server::ACCOUNTING_LINE_QUEUE_CAPACITY`: qid-core cannot
    /// depend on qid-network, so keep both defaults in sync (1024).
    #[serde(default = "default_accounting_sink_queue_capacity")]
    pub accounting_sink_queue_capacity: u64,
    /// Per-record accounting sink timeout (seconds). Paired with
    /// `qid_network::server::ACCOUNTING_LINE_RECORD_TIMEOUT`: qid-core cannot
    /// depend on qid-network, so keep both defaults in sync (5s).
    #[serde(default = "default_accounting_sink_record_timeout_seconds")]
    pub accounting_sink_record_timeout_seconds: u64,
    #[serde(default)]
    pub directory_authority: bool,
    #[serde(default)]
    pub shared_secret: Option<String>,
}

fn default_tacacs_plus_max_priv_lvl() -> u8 {
    1
}

fn default_tacacs_plus_single_connect_idle_timeout_seconds() -> u64 {
    300
}

fn default_accounting_sink_queue_capacity() -> u64 {
    1024
}

fn default_accounting_sink_record_timeout_seconds() -> u64 {
    5
}

fn default_capport_binding_ttl() -> std::num::NonZeroU64 {
    std::num::NonZeroU64::new(3600).unwrap_or(std::num::NonZeroU64::MIN)
}

fn default_capport_binding_max_ttl() -> std::num::NonZeroU64 {
    std::num::NonZeroU64::new(86400).unwrap_or(std::num::NonZeroU64::MIN)
}

impl Default for NetworkAaaProtocolConfig {
    fn default() -> Self {
        Self {
            radius: false,
            radius_authentication_bind: None,
            radius_udp_duplicate_cache: RadiusUdpDuplicateCacheConfig::default(),
            radius_tls: false,
            radius_tls_profile: RadiusTlsProfile::default(),
            radius_tls_bind: None,
            radius_tls_certificate_path: None,
            radius_tls_private_key_path: None,
            radius_tls_client_ca_path: None,
            radius_tls_client_fingerprints: Vec::new(),
            radius_tls_connection_limits: RadiusTlsConnectionLimitsConfig::default(),
            eap: false,
            eap_tls: false,
            eap_tls_session_limits: EapTlsSessionLimitsConfig::default(),
            eap_tls_client_revocation_mode: EapTlsClientRevocationMode::default(),
            eap_tls_server_ocsp_mode: EapTlsServerOcspMode::default(),
            eap_tls_server_ocsp_freshness: EapTlsServerOcspFreshness::default(),
            eap_tls_certificate_path: None,
            eap_tls_private_key_path: None,
            eap_tls_client_ca_path: None,
            eap_tls_client_crl_paths: Vec::new(),
            eap_tls_server_ocsp_response_path: None,
            eap_tls_user_mappings: Vec::new(),
            capport: false,
            capport_binding_ttl_seconds: default_capport_binding_ttl(),
            capport_binding_max_ttl_seconds: default_capport_binding_max_ttl(),
            coa: false,
            coa_bind: None,
            coa_tls: false,
            accounting: false,
            accounting_bind: None,
            tacacs_plus: false,
            tacacs_plus_bind: None,
            tacacs_plus_max_priv_lvl: default_tacacs_plus_max_priv_lvl(),
            tacacs_plus_single_connect_idle_timeout_seconds:
                default_tacacs_plus_single_connect_idle_timeout_seconds(),
            accounting_sink_queue_capacity: default_accounting_sink_queue_capacity(),
            accounting_sink_record_timeout_seconds: default_accounting_sink_record_timeout_seconds(
            ),
            directory_authority: false,
            shared_secret: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EapTlsUserMappingConfig {
    /// SHA-256 of the complete leaf certificate in DER, as 64 hex digits.
    pub sha256_fingerprint: String,
    /// Exact ID of a user in this realm.
    pub user_id: String,
}

/// EAP-TLS paths selected by the configured revocation and stapling policies.
pub struct EapTlsMaterialPaths<'a> {
    pub certificate: &'a str,
    pub private_key: &'a str,
    pub client_ca: &'a str,
    pub client_revocation_mode: EapTlsClientRevocationMode,
    pub client_crls: &'a [String],
    pub server_ocsp_response: Option<&'a str>,
}

impl NetworkAaaProtocolConfig {
    pub(in crate::config) fn validate_coa_tls(&self, realm: &str) -> QidResult<()> {
        if self.coa_tls && !self.radius_tls {
            return Err(QidError::Config {
                message: format!("realm {realm} protocols.network_aaa.coa_tls requires radius_tls"),
            });
        }
        Ok(())
    }

    pub(in crate::config) fn validate_tacacs_plus_max_priv_lvl(
        &self,
        realm: &str,
    ) -> QidResult<()> {
        if self.tacacs_plus_max_priv_lvl > 15 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.tacacs_plus_max_priv_lvl must not exceed 15"
                ),
            });
        }
        Ok(())
    }

    pub(in crate::config) fn validate_tacacs_plus_single_connect_idle_timeout(
        &self,
        realm: &str,
    ) -> QidResult<()> {
        // Deployment policy (how long a NAS may pause between exchanges on
        // one single-connect connection): any positive value is enforced
        // exactly as configured; there is no format ceiling.
        if self.tacacs_plus_single_connect_idle_timeout_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.tacacs_plus_single_connect_idle_timeout_seconds must be positive"
                ),
            });
        }
        Ok(())
    }

    pub(in crate::config) fn validate_accounting_sink_queue_capacity(
        &self,
        realm: &str,
    ) -> QidResult<()> {
        // Deployment policy: the queue cap is compared against the live
        // queue length and allocates only for jobs actually enqueued, so
        // any positive value is honored exactly. The only mechanism limit
        // is the platform representation: the value must fit in `usize`.
        if self.accounting_sink_queue_capacity == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.accounting_sink_queue_capacity must be positive"
                ),
            });
        }
        if usize::try_from(self.accounting_sink_queue_capacity).is_err() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.accounting_sink_queue_capacity must fit in usize on this platform"
                ),
            });
        }
        Ok(())
    }

    pub(in crate::config) fn validate_accounting_sink_record_timeout_seconds(
        &self,
        realm: &str,
    ) -> QidResult<()> {
        if self.accounting_sink_record_timeout_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.accounting_sink_record_timeout_seconds must be positive"
                ),
            });
        }
        Ok(())
    }

    pub(in crate::config) fn validate_eap_tls_session_limits(&self, realm: &str) -> QidResult<()> {
        if !self.eap_tls {
            return Ok(());
        }
        let invalid = |field: &str, reason: &str| QidError::Config {
            message: format!(
                "realm {realm} protocols.network_aaa.eap_tls_session_limits.{field} {reason}"
            ),
        };
        let limits = self.eap_tls_session_limits;
        if limits.max_sessions == 0 {
            return Err(invalid("max_sessions", "must be nonzero"));
        }
        let ttl = Duration::from_secs(limits.session_ttl_seconds);
        if ttl.is_zero() || Instant::now().checked_add(ttl).is_none() {
            return Err(invalid(
                "session_ttl_seconds",
                "must be nonzero and fit a monotonic deadline",
            ));
        }
        for (field, bytes) in [
            ("max_tls_input_bytes", limits.max_tls_input_bytes),
            ("max_tls_output_bytes", limits.max_tls_output_bytes),
        ] {
            if bytes == 0 || u32::try_from(bytes).is_err() || isize::try_from(bytes).is_err() {
                return Err(invalid(
                    field,
                    "must be nonzero and fit the EAP-TLS length field and platform buffer size",
                ));
            }
        }
        Ok(())
    }

    /// Validate the required paths without opening files; disabled EAP-TLS has no material.
    pub fn eap_tls_material<'a>(
        &'a self,
        realm: &str,
    ) -> QidResult<Option<EapTlsMaterialPaths<'a>>> {
        if !self.eap_tls {
            return Ok(None);
        }
        let invalid = |field: &str, reason: &str| QidError::Config {
            message: format!("realm {realm} protocols.network_aaa.{field} {reason}"),
        };
        let required = |path: Option<&'a str>, field: &str| {
            path.filter(|path| !path.trim().is_empty())
                .ok_or_else(|| invalid(field, "requires a nonblank path when eap_tls is enabled"))
        };
        let certificate = required(
            self.eap_tls_certificate_path.as_deref(),
            "eap_tls_certificate_path",
        )?;
        let private_key = required(
            self.eap_tls_private_key_path.as_deref(),
            "eap_tls_private_key_path",
        )?;
        let client_ca = required(
            self.eap_tls_client_ca_path.as_deref(),
            "eap_tls_client_ca_path",
        )?;
        if self
            .eap_tls_client_crl_paths
            .iter()
            .any(|path| path.trim().is_empty())
        {
            return Err(invalid(
                "eap_tls_client_crl_paths",
                "must not contain blank paths",
            ));
        }
        match self.eap_tls_client_revocation_mode {
            EapTlsClientRevocationMode::RequireCrl if self.eap_tls_client_crl_paths.is_empty() => {
                return Err(invalid(
                    "eap_tls_client_crl_paths",
                    "requires at least one CRL when client revocation mode is require_crl",
                ));
            }
            EapTlsClientRevocationMode::Disabled if !self.eap_tls_client_crl_paths.is_empty() => {
                return Err(invalid(
                    "eap_tls_client_crl_paths",
                    "must be empty when client revocation mode is disabled",
                ));
            }
            _ => {}
        }
        let server_ocsp_response = match (
            self.eap_tls_server_ocsp_mode,
            self.eap_tls_server_ocsp_response_path.as_deref(),
        ) {
            (EapTlsServerOcspMode::Required, path) => {
                Some(required(path, "eap_tls_server_ocsp_response_path")?)
            }
            (EapTlsServerOcspMode::Optional, Some(path)) if path.trim().is_empty() => {
                return Err(invalid(
                    "eap_tls_server_ocsp_response_path",
                    "must not be blank when configured",
                ));
            }
            (EapTlsServerOcspMode::Optional, path) => path,
        };
        Ok(Some(EapTlsMaterialPaths {
            certificate,
            private_key,
            client_ca,
            client_revocation_mode: self.eap_tls_client_revocation_mode,
            client_crls: &self.eap_tls_client_crl_paths,
            server_ocsp_response,
        }))
    }

    /// Validate configured RadSec connection bounds.
    pub fn validate_radius_tls_connection_limits(&self, realm: &str) -> QidResult<()> {
        if !self.radius_tls {
            return Ok(());
        }
        let invalid = |field: &str, reason: &str| QidError::Config {
            message: format!(
                "realm {realm} protocols.network_aaa.radius_tls_connection_limits.{field} {reason}"
            ),
        };
        let limits = self.radius_tls_connection_limits;
        if limits.max_connections == 0 {
            return Err(invalid("max_connections", "must be nonzero"));
        }
        let now = Instant::now();
        for (field, seconds) in [
            (
                "handshake_timeout_seconds",
                limits.handshake_timeout_seconds,
            ),
            ("idle_timeout_seconds", limits.idle_timeout_seconds),
            ("frame_timeout_seconds", limits.frame_timeout_seconds),
            ("write_timeout_seconds", limits.write_timeout_seconds),
        ] {
            if seconds == 0 || now.checked_add(Duration::from_secs(seconds)).is_none() {
                return Err(invalid(
                    field,
                    "must be nonzero and fit a monotonic deadline",
                ));
            }
        }
        Ok(())
    }

    /// Validate the realm's RadSec client pins and normalize hex case for lookup.
    pub fn radius_tls_client_pins(&self, realm: &str) -> QidResult<HashSet<String>> {
        let field = format!("realm {realm} protocols.network_aaa.radius_tls_client_fingerprints");
        if self.radius_tls && self.radius_tls_client_fingerprints.is_empty() {
            return Err(QidError::Config {
                message: format!("{field} must not be empty when radius_tls is enabled"),
            });
        }
        let mut pins = HashSet::with_capacity(self.radius_tls_client_fingerprints.len());
        for (index, fingerprint) in self.radius_tls_client_fingerprints.iter().enumerate() {
            let invalid = |reason| QidError::Config {
                message: format!("{field}[{index}]: {reason}"),
            };
            let pin = normalize_sha256_fingerprint(fingerprint)
                .ok_or_else(|| invalid("fingerprint must be exactly 64 hex digits"))?;
            if !pins.insert(pin) {
                return Err(invalid("duplicate fingerprint"));
            }
        }
        Ok(pins)
    }

    /// Validate and index the realm's mappings by lowercase SHA-256 fingerprint.
    pub fn eap_tls_users_by_fingerprint(&self, realm: &str) -> QidResult<HashMap<String, String>> {
        let mut users = HashMap::with_capacity(self.eap_tls_user_mappings.len());
        for (index, mapping) in self.eap_tls_user_mappings.iter().enumerate() {
            let invalid = |reason| QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.eap_tls_user_mappings[{index}]: {reason}"
                ),
            };
            let fingerprint = normalize_sha256_fingerprint(&mapping.sha256_fingerprint)
                .ok_or_else(|| invalid("sha256_fingerprint must be exactly 64 hex digits"))?;
            if mapping.user_id.trim().is_empty() {
                return Err(invalid("user_id must not be blank"));
            }
            if users.insert(fingerprint, mapping.user_id.clone()).is_some() {
                return Err(invalid("duplicate sha256_fingerprint"));
            }
        }
        Ok(users)
    }
}

fn normalize_sha256_fingerprint(fingerprint: &str) -> Option<String> {
    (fingerprint.len() == 64 && fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| fingerprint.to_ascii_lowercase())
}
