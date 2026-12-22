use super::*;
use std::collections::{BTreeMap, HashSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthProtocolConfig {
    #[serde(default)]
    pub introspection: IntrospectionConfig,
    #[serde(default)]
    pub revocation: RevocationConfig,
    #[serde(default)]
    pub par: ParConfig,
    #[serde(default)]
    pub rar: ProtocolFeatureConfig,
    #[serde(default)]
    pub dpop: DpopProtocolConfig,
    #[serde(default)]
    pub mtls: ProtocolFeatureConfig,
    #[serde(default)]
    pub device_authorization: ProtocolFeatureConfig,
    #[serde(default)]
    pub ciba: CibaConfig,
    #[serde(default)]
    pub dynamic_client_registration: DynamicClientRegistrationConfig,
    #[serde(default)]
    pub private_key_jwt: ProtocolFeatureConfig,
    #[serde(default)]
    pub jarm: ProtocolFeatureConfig,
    #[serde(default = "default_oauth_scope")]
    pub default_scope: String,
    #[serde(default)]
    pub tokens: TokenTtlConfig,
    #[serde(default)]
    pub resource_servers: Vec<OAuthResourceServerConfig>,
    /// Declares, per AuthZEN resource type, the resource identifiers belonging
    /// to that type for Authorization API 1.0 §8 resource search.
    /// Only the identifiers listed under the requested type are enumerated;
    /// a requested type with no entry enumerates empty.
    #[serde(default)]
    pub authzen_resource_types: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub cimd_clients: Vec<CimdClientConfig>,
    #[serde(default)]
    pub cimd_boundary: Option<CimdBoundaryConfig>,
    /// Client IDs configured to use the OAuth 2.1 draft authorization-code
    /// redemption shape (omitting `redirect_uri` at the token endpoint).
    /// Empty by default: other clients continue to follow RFC 6749.
    #[serde(default)]
    pub oauth2_1_code_redemption_client_ids: Vec<String>,
    /// When true, authorization endpoint requires pushed authorization requests (PAR).
    /// Per FAPI 2.0 Security Profile §5.2.2.
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
}

impl Default for OAuthProtocolConfig {
    fn default() -> Self {
        Self {
            introspection: IntrospectionConfig::default(),
            revocation: RevocationConfig::default(),
            par: ParConfig::default(),
            rar: ProtocolFeatureConfig::default(),
            dpop: DpopProtocolConfig::default(),
            mtls: ProtocolFeatureConfig::default(),
            device_authorization: ProtocolFeatureConfig::default(),
            ciba: CibaConfig::default(),
            dynamic_client_registration: DynamicClientRegistrationConfig::default(),
            private_key_jwt: ProtocolFeatureConfig::default(),
            jarm: ProtocolFeatureConfig::default(),
            default_scope: default_oauth_scope(),
            tokens: TokenTtlConfig::default(),
            resource_servers: Vec::new(),
            authzen_resource_types: BTreeMap::new(),
            cimd_clients: Vec::new(),
            cimd_boundary: None,
            oauth2_1_code_redemption_client_ids: Vec::new(),
            require_pushed_authorization_requests: false,
        }
    }
}

impl OAuthProtocolConfig {
    pub(crate) fn validate(&self, realm_id: &str) -> crate::error::QidResult<()> {
        self.tokens.validate(realm_id)?;
        const PATH: &str = "protocols.oauth.authzen_resource_types";
        for (resource_type, identifiers) in &self.authzen_resource_types {
            if resource_type.trim().is_empty() {
                return Err(crate::error::QidError::Config {
                    message: format!("realm {realm_id} {PATH}: resource type must not be blank"),
                });
            }
            // An empty identifier list declares an empty set and is allowed,
            // matching the empty-by-default `resources` list on a resource
            // server. Duplicates are deduplicated at read time, not rejected.
            for identifier in identifiers {
                if identifier.trim().is_empty() {
                    return Err(crate::error::QidError::Config {
                        message: format!(
                            "realm {realm_id} {PATH}[{resource_type}]: resource identifier must not be blank"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Exact lookup in this validated realm. Never normalize the supplied ID.
    pub fn cimd_client(&self, client_id: &str) -> Option<&CimdClientConfig> {
        self.cimd_clients
            .iter()
            .find(|policy| policy.client_id == client_id)
    }

    /// Realm admission for a CIMD identifier: an exact entry wins first with
    /// existing semantics, otherwise the realm boundary suffix match applies.
    /// Returns `None` when this realm admits nothing for the identifier.
    pub fn cimd_admission(&self, client_id: &str) -> Option<CimdAdmission<'_>> {
        if let Some(exact) = self.cimd_client(client_id) {
            return Some(CimdAdmission::Exact(exact));
        }
        let boundary = self.cimd_boundary.as_ref()?;
        let url = crate::oauth::cimd::identifier(client_id)?;
        let host = url.domain()?;
        boundary
            .matches_host(host)
            .then_some(CimdAdmission::Boundary(boundary))
    }
}

/// Which configured trust admitted a CIMD identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdAdmissionKind {
    Exact,
    Boundary,
}

/// Borrowed admission for one identifier in one realm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CimdAdmission<'a> {
    Exact(&'a CimdClientConfig),
    Boundary(&'a CimdBoundaryConfig),
}

impl<'a> CimdAdmission<'a> {
    pub fn kind(&self) -> CimdAdmissionKind {
        match self {
            CimdAdmission::Exact(_) => CimdAdmissionKind::Exact,
            CimdAdmission::Boundary(_) => CimdAdmissionKind::Boundary,
        }
    }

    pub fn is_boundary(&self) -> bool {
        matches!(self, CimdAdmission::Boundary(_))
    }

    pub fn timeout(&self) -> Duration {
        match self {
            CimdAdmission::Exact(policy) => policy.timeout(),
            CimdAdmission::Boundary(boundary) => boundary.timeout(),
        }
    }

    pub fn max_bytes(&self) -> usize {
        match self {
            CimdAdmission::Exact(policy) => policy.max_bytes,
            CimdAdmission::Boundary(boundary) => boundary.max_bytes,
        }
    }

    pub fn resource(&self) -> &str {
        match self {
            CimdAdmission::Exact(policy) => &policy.resource,
            CimdAdmission::Boundary(boundary) => &boundary.resource,
        }
    }

    pub fn allowed_scopes(&self) -> &[String] {
        match self {
            CimdAdmission::Exact(policy) => &policy.allowed_scopes,
            CimdAdmission::Boundary(boundary) => &boundary.allowed_scopes,
        }
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        match self {
            CimdAdmission::Exact(policy) => policy.allows(resources, scopes),
            CimdAdmission::Boundary(boundary) => boundary.allows(resources, scopes),
        }
    }
}

/// Whether a suffix is a registrable-looking domain: lowercase ASCII labels of
/// `[a-z0-9-]` separated by dots, at least two labels, no leading or trailing
/// hyphen or dot, each label at most 63 bytes, total at most 253 bytes, and
/// never an IP literal.
fn is_valid_cimd_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix.len() > 253 {
        return false;
    }
    if suffix.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if !suffix
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
    {
        return false;
    }
    if suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.starts_with('-')
        || suffix.ends_with('-')
        || suffix.contains("..")
    {
        return false;
    }
    let mut labels = suffix.split('.');
    let mut count = 0;
    for label in labels.by_ref() {
        count += 1;
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    count >= 2
}

fn validate_cimd_limits(
    timeout_seconds: u64,
    max_bytes: usize,
    realm_id: &str,
    path: &str,
) -> QidResult<()> {
    let timeout = Duration::from_secs(timeout_seconds);
    if max_bytes == 0 || timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
        return Err(QidError::Config {
            message: format!("realm {realm_id} {path}: invalid timeout_seconds or max_bytes"),
        });
    }
    Ok(())
}

fn validate_cimd_target(
    realm: &RealmConfig,
    resource: &str,
    allowed_scopes: &[String],
    realm_id: &str,
    path: &str,
) -> QidResult<()> {
    let mut seen = HashSet::new();
    // RFC 6749 §3.3 scope-token; this profile neither authenticates users nor issues refresh tokens.
    if allowed_scopes.is_empty()
        || allowed_scopes.iter().any(|scope| {
            scope.is_empty()
                || matches!(scope.as_str(), "openid" | "offline_access")
                || !scope
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
                || !seen.insert(scope)
        })
    {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} {path}: empty, invalid, reserved or duplicate allowed_scopes"
            ),
        });
    }
    // Realm validation already established unique resource indicators.
    crate::oauth::resolve_authorization_audience(
        realm,
        &[],
        std::slice::from_ref(&resource.to_string()),
        allowed_scopes,
    )
    .map_err(|_| QidError::Config {
        message: format!(
            "realm {realm_id} {path}: unknown resource or allowed_scopes exceed server limits"
        ),
    })?;
    Ok(())
}

/// Local limits for one public Client ID Metadata Document, not a registration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CimdClientConfig {
    pub client_id: String,
    pub address: std::net::IpAddr,
    pub timeout_seconds: u64,
    pub max_bytes: usize,
    pub resource: String,
    pub allowed_scopes: Vec<String>,
}

impl CimdClientConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        resources == std::slice::from_ref(&self.resource)
            && !scopes.is_empty()
            && scopes
                .iter()
                .all(|scope| self.allowed_scopes.contains(scope))
    }

    pub(in crate::config) fn validate(&self, realm: &RealmConfig, index: usize) -> QidResult<()> {
        let path = format!("protocols.oauth.cimd_clients[{index}]");
        let invalid = |reason: &str| QidError::Config {
            message: format!("realm {} {path}: {reason}", realm.id),
        };
        if crate::oauth::cimd::source_url(
            &self.client_id,
            self.address,
            self.timeout(),
            self.max_bytes,
        )
        .is_none()
        {
            return Err(invalid(
                "invalid client_id, address, timeout_seconds or max_bytes",
            ));
        }
        validate_cimd_target(
            realm,
            &self.resource,
            &self.allowed_scopes,
            &realm.id,
            &path,
        )?;
        Ok(())
    }
}

/// Realm-level CIMD trust boundary admitting clients without per-client records.
/// No concrete identifiers are configured here; admission is by host suffix.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CimdBoundaryConfig {
    pub allowed_host_suffixes: Vec<String>,
    pub timeout_seconds: u64,
    pub max_bytes: usize,
    pub resource: String,
    pub allowed_scopes: Vec<String>,
}

impl CimdBoundaryConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_seconds)
    }

    /// Require one explicit target and a nonempty subset of the validated scope ceiling.
    pub fn allows(&self, resources: &[String], scopes: &[String]) -> bool {
        resources == std::slice::from_ref(&self.resource)
            && !scopes.is_empty()
            && scopes
                .iter()
                .all(|scope| self.allowed_scopes.contains(scope))
    }

    /// Suffix match for a validated identifier host: exact or subdomain only.
    /// IP literals never match; lookalikes without a dot boundary do not match.
    pub fn matches_host(&self, host: &str) -> bool {
        let host_lower = host.to_ascii_lowercase();
        if host_lower.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        self.allowed_host_suffixes
            .iter()
            .any(|suffix| host_lower == *suffix || host_lower.ends_with(&format!(".{suffix}")))
    }

    pub(in crate::config) fn validate(&self, realm: &RealmConfig) -> QidResult<()> {
        const PATH: &str = "protocols.oauth.cimd_boundary";
        let invalid = |reason: &str| QidError::Config {
            message: format!("realm {} {PATH}: {reason}", realm.id),
        };
        if self.allowed_host_suffixes.is_empty() {
            return Err(invalid("allowed_host_suffixes must not be empty"));
        }
        let mut seen = HashSet::new();
        for suffix in &self.allowed_host_suffixes {
            if !seen.insert(suffix) || !is_valid_cimd_suffix(suffix) {
                return Err(invalid("empty, invalid or duplicate allowed_host_suffixes"));
            }
        }
        validate_cimd_limits(self.timeout_seconds, self.max_bytes, &realm.id, PATH)?;
        validate_cimd_target(realm, &self.resource, &self.allowed_scopes, &realm.id, PATH)?;
        Ok(())
    }
}

fn default_oauth_scope() -> String {
    "api".to_string()
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthResourceServerConfig {
    pub audience: String,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub introspection_client_ids: Vec<String>,
    /// Clients explicitly allowed to exchange access tokens targeted to this
    /// audience. Defaults to an empty allowlist (no cross-client exchange).
    #[serde(default)]
    pub token_exchange_requester_client_ids: Vec<String>,
    #[serde(default)]
    pub require_sender_constraint: bool,
    #[serde(default)]
    pub high_risk: bool,
}

impl OAuthResourceServerConfig {
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if self.audience.trim().is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} OAuth resource server audience must not be empty"
                ),
            });
        }
        let mut seen_resources = std::collections::HashSet::new();
        for resource in &self.resources {
            if resource.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty resource indicator",
                        self.audience
                    ),
                });
            }
            if !seen_resources.insert(resource) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has duplicate resource indicator {resource}",
                        self.audience
                    ),
                });
            }
        }
        for scope in &self.scopes {
            if scope.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty scope",
                        self.audience
                    ),
                });
            }
        }
        let mut seen_clients = std::collections::HashSet::new();
        for client_id in &self.introspection_client_ids {
            if client_id.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has an empty introspection client id",
                        self.audience
                    ),
                });
            }
            if !seen_clients.insert(client_id) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} OAuth resource server {} has duplicate introspection client id {client_id}",
                        self.audience
                    ),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicClientRegistrationConfig {
    pub enabled: bool,
    /// Allow dynamic client registration without an initial access token; default `false`.
    pub allow_open_registration: bool,
    /// Maximum successful registrations per initial access token. Absent means unlimited.
    pub initial_access_token_max_registrations: Option<NonZeroU32>,
    /// Maximum tokenless (open) registrations persisted per realm. Absent means unlimited.
    pub open_registration_max_clients: Option<NonZeroUsize>,
}

impl<'de> Deserialize<'de> for DynamicClientRegistrationConfig {
    enabled_or_object!(enabled = "bool::default";
        allow_open_registration: bool = "bool::default",
        initial_access_token_max_registrations: Option<NonZeroU32> = "Option::default",
        open_registration_max_clients: Option<NonZeroUsize> = "Option::default",
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CibaMode {
    #[default]
    Poll,
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CibaConfig {
    pub enabled: bool,
    pub mode: CibaMode,
}

impl Default for CibaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: CibaMode::Poll,
        }
    }
}

impl<'de> Deserialize<'de> for CibaConfig {
    enabled_or_object!(enabled = "bool::default"; mode: CibaMode = "CibaMode::default");
}

/// The realm's pushed authorization request setting.
///
/// Realm-wide enforcement uses `require_pushed_authorization_requests`, while
/// RFC 9126 also defines the separate per-client metadata on `Client`. The
/// former config list named clients the product never read, so it was removed:
/// a configuration that still sets `required_for` is a configuration error
/// naming the key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParConfig {
    pub enabled: bool,
}

impl<'de> Deserialize<'de> for ParConfig {
    enabled_or_object!(enabled = "bool::default";);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionConfig {
    pub enabled: bool,
    pub jwt_response: bool,
    /// RFC 9701 signing policy for this realm's resource servers.
    pub signed_response_alg: IntrospectionSigningAlgorithm,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
pub enum IntrospectionSigningAlgorithm {
    #[default]
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "EdDSA")]
    EdDsa,
}

impl IntrospectionConfig {
    pub fn supported_signing_algorithm(
        &self,
        signer: &dyn crate::jwt::Signer,
    ) -> Option<&'static str> {
        let configured = match self.signed_response_alg {
            IntrospectionSigningAlgorithm::Rs256 => "RS256",
            IntrospectionSigningAlgorithm::Es256 => "ES256",
            IntrospectionSigningAlgorithm::EdDsa => "EdDSA",
        };
        (self.enabled && self.jwt_response && signer.algorithm() == configured)
            .then_some(configured)
    }
}

impl Default for IntrospectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            jwt_response: false,
            signed_response_alg: IntrospectionSigningAlgorithm::default(),
        }
    }
}

impl<'de> Deserialize<'de> for IntrospectionConfig {
    enabled_or_object!(enabled = "default_true";
        jwt_response: bool = "bool::default",
        signed_response_alg: IntrospectionSigningAlgorithm = "IntrospectionSigningAlgorithm::default",
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProtocolConfig {
    pub enabled: bool,
    pub replay_cache: bool,
    pub nonce: bool,
}

impl Default for DpopProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            replay_cache: true,
            nonce: false,
        }
    }
}

impl<'de> Deserialize<'de> for DpopProtocolConfig {
    enabled_or_object!(enabled = "bool::default"; replay_cache: bool = "default_true", nonce: bool = "bool::default");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationConfig {
    pub enabled: bool,
}

impl Default for RevocationConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl<'de> Deserialize<'de> for RevocationConfig {
    enabled_or_object!(enabled = "default_true";);
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenTtlConfig {
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl_seconds: u64,
    /// Refresh lifetime at issuance. Persisted with each token family as its
    /// initial expiration; rotation never extends past it, and later TTL
    /// changes do not extend existing grants.
    #[serde(default = "default_refresh_token_ttl")]
    pub refresh_token_ttl_seconds: u64,
    #[serde(default = "default_id_token_ttl")]
    pub id_token_ttl_seconds: u64,
    #[serde(default = "default_auth_code_ttl")]
    pub auth_code_ttl_seconds: u64,
    #[serde(default = "default_par_request_ttl")]
    pub par_request_ttl_seconds: u64,
    #[serde(default = "default_device_code_ttl")]
    pub device_code_ttl_seconds: u64,
    #[serde(default = "default_access_token_format")]
    pub access_token_format: TokenFormat,
}

impl Default for TokenTtlConfig {
    fn default() -> Self {
        Self {
            access_token_ttl_seconds: default_access_token_ttl(),
            refresh_token_ttl_seconds: default_refresh_token_ttl(),
            id_token_ttl_seconds: default_id_token_ttl(),
            auth_code_ttl_seconds: default_auth_code_ttl(),
            par_request_ttl_seconds: default_par_request_ttl(),
            device_code_ttl_seconds: default_device_code_ttl(),
            access_token_format: default_access_token_format(),
        }
    }
}

impl TokenTtlConfig {
    pub(crate) fn validate(&self, realm_id: &str) -> crate::error::QidResult<()> {
        if self.access_token_ttl_seconds == 0
            || self.refresh_token_ttl_seconds == 0
            || self.id_token_ttl_seconds == 0
            || self.auth_code_ttl_seconds == 0
            || self.par_request_ttl_seconds == 0
            || self.device_code_ttl_seconds == 0
        {
            return Err(crate::error::QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.tokens requires positive access_token_ttl_seconds, refresh_token_ttl_seconds, id_token_ttl_seconds, auth_code_ttl_seconds, par_request_ttl_seconds and device_code_ttl_seconds"
                ),
            });
        }
        for (field, ttl_seconds) in [
            ("access_token_ttl_seconds", self.access_token_ttl_seconds),
            ("refresh_token_ttl_seconds", self.refresh_token_ttl_seconds),
            ("id_token_ttl_seconds", self.id_token_ttl_seconds),
            ("auth_code_ttl_seconds", self.auth_code_ttl_seconds),
            ("par_request_ttl_seconds", self.par_request_ttl_seconds),
            ("device_code_ttl_seconds", self.device_code_ttl_seconds),
        ] {
            if !ttl_expiry_representable(ttl_seconds) {
                return Err(crate::error::QidError::Config {
                    message: format!(
                        "realm {realm_id} protocols.oauth.tokens.{field} is not representable: stored expiries are i64 epoch seconds; {field} must not exceed i64::MAX"
                    ),
                });
            }
        }
        Ok(())
    }
}

fn default_access_token_ttl() -> u64 {
    3600
}
fn default_refresh_token_ttl() -> u64 {
    86400
}
fn default_id_token_ttl() -> u64 {
    3600
}
fn default_auth_code_ttl() -> u64 {
    300
}
fn default_par_request_ttl() -> u64 {
    300
}
fn default_device_code_ttl() -> u64 {
    1800
}
fn default_access_token_format() -> TokenFormat {
    TokenFormat::Jwt
}
