use super::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::{NonZeroU32, NonZeroUsize};
use std::time::{Duration, Instant};

/// A configuration that may be written as a bare boolean or as an object with
/// `enabled` plus its own settings. One owned shape for that idiom: the object
/// form rejects an unknown key like every other configuration, the settings
/// keep their own defaults, and a bare boolean takes the defaults of the
/// configuration itself.
macro_rules! enabled_or_object {
    (enabled = $enabled_default:literal; $($field:ident : $ty:ty = $default:literal),* $(,)?) => {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Settings {
                #[serde(default = $enabled_default)]
                enabled: bool,
                $(
                    #[serde(default = $default)]
                    $field: $ty,
                )*
            }
            // The two forms are read without an untagged enum, so an unknown
            // key or a wrong type is reported as itself.
            enum Form {
                Bool(bool),
                Object(Settings),
            }
            struct FormVisitor;
            impl<'de> serde::de::Visitor<'de> for FormVisitor {
                type Value = Form;
                fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                    formatter.write_str("a boolean or a map of settings")
                }
                fn visit_bool<E: serde::de::Error>(self, enabled: bool) -> Result<Form, E> {
                    Ok(Form::Bool(enabled))
                }
                fn visit_map<M: serde::de::MapAccess<'de>>(
                    self,
                    map: M,
                ) -> Result<Form, M::Error> {
                    let settings =
                        Settings::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                    Ok(Form::Object(settings))
                }
            }
            match deserializer.deserialize_any(FormVisitor)? {
                Form::Bool(enabled) => {
                    let mut value = Self::default();
                    value.enabled = enabled;
                    Ok(value)
                }
                Form::Object(settings) => Ok(Self {
                    enabled: settings.enabled,
                    $($field: settings.$field,)*
                }),
            }
        }
    };
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProtocolConfig {
    #[serde(default)]
    pub oidc: OidcProtocolConfig,
    #[serde(default)]
    pub oauth: OAuthProtocolConfig,
    #[serde(default)]
    pub saml: SamlProtocolConfig,
    #[serde(default)]
    pub scim: ScimProtocolConfig,
    #[serde(default)]
    pub fedcm: FedCmProtocolConfig,
    #[serde(default)]
    pub federation: FederationProtocolConfig,
    #[serde(default)]
    pub directory: DirectoryConfig,
    #[serde(default)]
    pub ciam: CiamProtocolConfig,
    #[serde(default)]
    pub vc: VcProtocolConfig,
    #[serde(default)]
    pub iga: IgaProtocolConfig,
    #[serde(default)]
    pub workload: WorkloadProtocolConfig,
    #[serde(default)]
    pub network_aaa: NetworkAaaProtocolConfig,
    #[serde(default)]
    pub aauth: AauthProtocolConfig,
}

/// Permission for bearer-authenticated IGA self-service access requests.
pub const IGA_ACCESS_REQUEST_SCOPE: &str = "qid_iga_access_request";

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IgaProtocolConfig {
    /// Absent disables bearer self-service; admin sessions remain independent.
    #[serde(default)]
    pub access_request_audience: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcProtocolConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub authorization_code: OidcAuthorizationCodeConfig,
    #[serde(default)]
    pub implicit: ProtocolFeatureConfig,
    #[serde(default)]
    pub ropc: ProtocolFeatureConfig,
    #[serde(default = "default_true")]
    pub discovery: bool,
    #[serde(default = "default_true")]
    pub userinfo: bool,
    #[serde(default)]
    pub logout: OidcLogoutConfig,
    #[serde(default = "default_oidc_scope")]
    pub default_scope: String,
    #[serde(default)]
    pub session_management: bool,
}

impl Default for OidcProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            authorization_code: OidcAuthorizationCodeConfig::default(),
            implicit: ProtocolFeatureConfig::default(),
            ropc: ProtocolFeatureConfig::default(),
            discovery: default_true(),
            userinfo: default_true(),
            logout: OidcLogoutConfig::default(),
            default_scope: default_oidc_scope(),
            session_management: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcAuthorizationCodeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub pkce_required: bool,
    /// FAPI 2.0 Security Profile §5.2.3: when true, the authorization
    /// endpoint MUST receive the request parameters inside a signed request
    /// object (JAR, RFC 9101). Unsigned authorization requests are rejected.
    #[serde(default)]
    pub require_signed_request_object: bool,
    /// Algorithms that are accepted when verifying the JAR signature. The
    /// metadata advertises these under
    /// `request_object_signing_alg_values_supported`.
    #[serde(default = "default_request_object_alg_values")]
    pub request_object_signing_alg_values: Vec<String>,
}

impl Default for OidcAuthorizationCodeConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            pkce_required: default_true(),
            require_signed_request_object: false,
            request_object_signing_alg_values: default_request_object_alg_values(),
        }
    }
}

fn default_request_object_alg_values() -> Vec<String> {
    vec![
        "ES256".to_string(),
        "EdDSA".to_string(),
        "RS256".to_string(),
    ]
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcLogoutConfig {
    #[serde(default = "default_true")]
    pub backchannel: bool,
    #[serde(default = "default_true")]
    pub frontchannel: bool,
}

impl Default for OidcLogoutConfig {
    fn default() -> Self {
        Self {
            backchannel: default_true(),
            frontchannel: default_true(),
        }
    }
}

fn default_oidc_scope() -> String {
    "openid".to_string()
}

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
        if host.parse::<std::net::IpAddr>().is_ok() {
            return None;
        }
        let host_lower = host.to_ascii_lowercase();
        let matched = boundary
            .allowed_host_suffixes
            .iter()
            .any(|suffix| host_lower == *suffix || host_lower.ends_with(&format!(".{suffix}")));
        matched.then_some(CimdAdmission::Boundary(boundary))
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

    pub fn is_exact(&self) -> bool {
        matches!(self, CimdAdmission::Exact(_))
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

    pub(super) fn validate(&self, realm: &RealmConfig, index: usize) -> QidResult<()> {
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
        self.allowed_host_suffixes
            .iter()
            .any(|suffix| host_lower == *suffix || host_lower.ends_with(&format!(".{suffix}")))
    }

    pub(super) fn validate(&self, realm: &RealmConfig) -> QidResult<()> {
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
pub struct ProtocolFeatureConfig {
    pub enabled: bool,
}

impl ProtocolFeatureConfig {
    pub fn enabled() -> Self {
        Self { enabled: true }
    }
}

impl<'de> Deserialize<'de> for ProtocolFeatureConfig {
    enabled_or_object!(enabled = "bool::default";);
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

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SamlProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub sign_assertions: bool,
    #[serde(default)]
    pub encrypt_assertions: Option<String>,
    /// Maximum clock skew in seconds for SAML assertion validation.
    /// Applied to Conditions NotBefore / NotOnOrAfter and
    /// SubjectConfirmationData NotOnOrAfter.
    /// Default: 60 (OASIS SAML 2.0 profile recommendation).
    #[serde(default = "default_saml_clock_skew")]
    pub max_clock_skew_seconds: u64,
    /// Whether to include a W3C XMLDSig signature in the IdP metadata.
    /// Requires `idp_signing_key_pem_path`.
    #[serde(default)]
    pub sign_metadata: bool,
    /// Path to a PKCS#8 PEM private key used to produce W3C XMLDSig
    /// signatures on SAML Responses, Assertions, and the IdP metadata
    /// document. Required when SAML response/assertion signing or
    /// metadata signing is enabled. Also required whenever SAML is enabled
    /// for SSO/SLO SessionIndex binding, even when response/assertion and
    /// metadata signing are disabled. Rotating this key invalidates
    /// outstanding SessionIndexes.
    #[serde(default)]
    pub idp_signing_key_pem_path: Option<String>,
    /// Path to a PKCS#8 PEM private key used to decrypt incoming
    /// `<saml:EncryptedAssertion>` elements in the SAML bearer grant
    /// flow (RFC 7522). When set, the IdP will use this key to decrypt
    /// encrypted assertions submitted via
    /// `urn:ietf:params:oauth:grant-type:saml2-bearer`.
    #[serde(default)]
    pub idp_encryption_key_pem_path: Option<String>,
    /// Maximum number of incoming encrypted SAML assertion decryptions within
    /// one window, counted per configured realm and decryption key path.
    /// Absent means [`DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS`].
    #[serde(default)]
    pub decrypt_rate_limit_max_attempts: Option<u32>,
    /// Length in seconds of one encrypted assertion decryption window.
    /// Absent means [`DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS`].
    #[serde(default)]
    pub decrypt_rate_limit_window_seconds: Option<u64>,
    #[serde(default)]
    pub service_providers: Vec<SamlServiceProviderConfig>,
}

/// Default cap on RSA-OAEP decryptions of attacker-submitted SAML assertions.
pub const DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS: u32 = 60;

/// Default window for encrypted SAML assertion decryption attempts.
pub const DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS: u64 = 60;

fn default_saml_clock_skew() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SamlServiceProviderConfig {
    pub entity_id: String,
    pub acs_url: String,
    #[serde(default)]
    pub slo_url: Option<String>,
    #[serde(default)]
    pub name_id_formats: Vec<String>,
    #[serde(default)]
    pub attribute_release_policy: Vec<String>,
    #[serde(default)]
    pub signing_certificates: Vec<String>,
    #[serde(default)]
    pub encryption_certificates: Vec<String>,
    #[serde(default)]
    pub want_assertions_signed: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ScimProtocolConfig {
    pub enabled: bool,
    pub base_path: String,
    pub max_bulk_operations: usize,
    pub max_bulk_payload_size_bytes: usize,
    pub cursor_secret: Option<String>,
    /// Host allowlist for SCIM EventSubscription callback URLs.
    ///
    /// Entries are host names only. Exact hosts are matched literally and
    /// wildcard entries must be of the form `*.example.com`.
    pub event_callback_allowed_hosts: Vec<String>,
    /// Optional, realm-local SCIM User extensions with flat attributes.
    pub custom_schemas: Vec<CustomScimSchemaConfig>,
}

impl Default for ScimProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_path: "/scim/v2".to_string(),
            max_bulk_operations: 100,
            max_bulk_payload_size_bytes: 1024 * 1024,
            cursor_secret: None,
            event_callback_allowed_hosts: Vec::new(),
            custom_schemas: Vec::new(),
        }
    }
}

/// A configurable SCIM User extension.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomScimSchemaConfig {
    /// The schema URN, e.g. "urn:ietf:params:scim:schemas:extension:custom:2.0:Profile"
    pub id: String,
    /// Stable storage and filter key; defaults to the ASCII-lowercased schema URN.
    #[serde(default)]
    pub storage_key: Option<String>,
    /// Human-readable name.
    pub name: String,
    /// Brief description.
    pub description: String,
    /// Attribute definitions following SCIM 2.0 attribute format.
    #[serde(default)]
    pub attributes: Vec<CustomScimAttributeConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CustomScimAttributeConfig {
    pub name: String,
    #[serde(default = "default_scim_attr_type")]
    pub r#type: String,
    #[serde(default)]
    pub multi_valued: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub case_exact: bool,
    #[serde(default)]
    pub mutability: String,
    #[serde(default)]
    pub returned: String,
}

fn default_scim_attr_type() -> String {
    "string".to_string()
}

impl CustomScimSchemaConfig {
    /// Storage/query key for [`crate::models::ScimCustomAttributes`].
    pub fn storage_key(&self) -> String {
        self.storage_key
            .clone()
            .unwrap_or_else(|| self.id.to_ascii_lowercase())
    }
}

impl CustomScimAttributeConfig {
    pub fn mutability(&self) -> &str {
        if self.mutability.is_empty() {
            "readWrite"
        } else {
            &self.mutability
        }
    }

    pub fn returned(&self) -> &str {
        if !self.returned.is_empty() {
            &self.returned
        } else if self.mutability() == "writeOnly" {
            "never"
        } else {
            "default"
        }
    }
}

impl ScimProtocolConfig {
    pub(super) fn validate_custom_schemas(&self, realm: &str) -> crate::error::QidResult<()> {
        use crate::util::urn_lexically_eq;
        let error = |detail: &str| crate::error::QidError::Config {
            message: format!("realm {realm} SCIM custom_schemas: {detail}"),
        };
        // Group by the case-insensitive path prefix, but check identity within each group.
        let mut ids: HashMap<_, Vec<&CustomScimSchemaConfig>> = HashMap::new();
        let mut storage_keys = HashSet::new();
        for schema in &self.custom_schemas {
            let id = schema.id.to_ascii_lowercase();
            if !valid_scim_schema_urn(&id)
                || id.starts_with("urn:ietf:params:scim:schemas:core:")
                || id.starts_with("urn:ietf:params:scim:api:messages:")
                || matches!(
                    id.as_str(),
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user"
                        | "urn:ietf:params:scim:schemas:extension:device:2.0:device"
                )
            {
                return Err(error("expected a unique, non-reserved schema URN"));
            }
            let variants = ids.entry(id).or_default();
            if variants
                .iter()
                .any(|other| urn_lexically_eq(&schema.id, &other.id))
            {
                return Err(error("expected a unique, non-reserved schema URN"));
            }
            variants.push(schema);
            let key = schema.storage_key();
            // SQLite filters address these keys as quoted JSON path labels.
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|ch| ch.is_ascii_graphic() && !matches!(ch, b'"' | b'\\'))
            {
                return Err(error(
                    "expected a non-blank storage key using printable ASCII without spaces, double quotes, or backslashes",
                ));
            }
            if !storage_keys.insert(key) {
                return Err(error("expected a unique storage key"));
            }
            if schema.name.trim().is_empty() || schema.name.chars().any(char::is_control) {
                return Err(error(
                    "expected a non-blank schema name without control characters",
                ));
            }
            if schema.attributes.is_empty() {
                return Err(error("each schema must define at least one attribute"));
            }
            let mut attributes = HashSet::new();
            for attr in &schema.attributes {
                let mut name = attr.name.bytes();
                if !name.next().is_some_and(|ch| ch.is_ascii_alphabetic())
                    || !name.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'-'))
                    || !attributes.insert(attr.name.to_ascii_lowercase())
                {
                    return Err(error(
                        "expected a unique SCIM attribute name within each schema",
                    ));
                }
                if attr.r#type == "complex" {
                    return Err(error(
                        "complex attributes require subattributes and are unsupported",
                    ));
                }
                if !matches!(
                    attr.r#type.as_str(),
                    "string"
                        | "boolean"
                        | "integer"
                        | "decimal"
                        | "dateTime"
                        | "binary"
                        | "reference"
                ) {
                    return Err(error("unsupported attribute type"));
                }
                if !matches!(
                    attr.mutability(),
                    "readWrite" | "readOnly" | "immutable" | "writeOnly"
                ) || (attr.required && attr.mutability() == "readOnly")
                {
                    return Err(error(
                        "invalid attribute mutability (readOnly cannot be required)",
                    ));
                }
                if !matches!(attr.returned(), "always" | "never" | "default" | "request")
                    || (attr.mutability() == "writeOnly" && attr.returned() != "never")
                {
                    return Err(error(
                        "invalid returned metadata (writeOnly must be never returned)",
                    ));
                }
                if attr.case_exact && attr.r#type != "string" {
                    return Err(error("case_exact applies only to string attributes"));
                }
            }
        }
        if ids.keys().any(|id| {
            id.rsplit_once(':').is_some_and(|(prefix, name)| {
                ids.get(prefix).is_some_and(|schemas| {
                    schemas.iter().any(|schema| {
                        schema
                            .attributes
                            .iter()
                            .any(|attr| attr.name.eq_ignore_ascii_case(name))
                    })
                })
            })
        }) {
            return Err(error(
                "a schema URN conflicts with a qualified attribute path",
            ));
        }
        Ok(())
    }
}

// RFC 8141 assigned-name syntax, without optional URI components or literal commas, which
// collide with SCIM attribute paths or query selectors.
fn valid_scim_schema_urn(id: &str) -> bool {
    let Some((nid, nss)) = id.strip_prefix("urn:").and_then(|id| id.split_once(':')) else {
        return false;
    };
    let nid = nid.as_bytes();
    if !(2..=32).contains(&nid.len())
        || nid == b"urn"
        || !nid[0].is_ascii_alphanumeric()
        || !nid[nid.len() - 1].is_ascii_alphanumeric()
        || !nid
            .iter()
            .all(|ch| ch.is_ascii_alphanumeric() || *ch == b'-')
        || nss.is_empty()
        || nss.starts_with('/')
    {
        return false;
    }
    let mut bytes = nss.bytes();
    while let Some(ch) = bytes.next() {
        if ch == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|ch| ch.is_ascii_hexdigit())) {
                return false;
            }
        } else if !ch.is_ascii_alphanumeric() && !b"-._~!$&'()*+;=:@/".contains(&ch) {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FedCmProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Opt-in AAuth Person Server (draft-hardt-oauth-aauth-protocol-11, steps 1-2).
///
/// `person_server_issuer` is a dedicated Person Server identifier
/// (draft section 11.1.1): `https` scheme, lowercase ASCII host only, no
/// port, path, query, fragment, or userinfo, compared by exact string
/// equality. Absent disables the Person Server surface for the realm. One
/// realm per Person Server issuer.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AauthProtocolConfig {
    #[serde(default)]
    pub person_server_issuer: Option<String>,
    /// Filesystem path to the Person Server subject secret used to key
    /// future person-token `sub` derivation. The path string is not itself
    /// a secret. Optional and read only at state construction, never at
    /// config validation; absent means no issuance secret is loaded.
    #[serde(default)]
    pub subject_secret_file: Option<String>,
}

impl AauthProtocolConfig {
    /// Whether the Person Server discovery surface is enabled for the realm.
    pub fn person_server_enabled(&self) -> bool {
        self.person_server_issuer.is_some()
    }

    /// Normalized Person Server origin (`https://host[:port]`), if configured.
    pub fn normalized_person_server_issuer(&self) -> Option<String> {
        self.person_server_issuer
            .as_deref()
            .and_then(normalize_person_server_origin)
    }

    pub(crate) fn validate(&self, realm: &str) -> QidResult<()> {
        if let Some(path) = self.subject_secret_file.as_deref() {
            if path.trim().is_empty() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.aauth.subject_secret_file must not be blank"
                    ),
                });
            }
            if self.person_server_issuer.is_none() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.aauth.subject_secret_file requires protocols.aauth.person_server_issuer"
                    ),
                });
            }
        }
        let Some(issuer) = self.person_server_issuer.as_deref() else {
            return Ok(());
        };
        if normalize_person_server_origin(issuer).is_none() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.aauth.person_server_issuer must be a Person Server identifier (https scheme, lowercase ASCII host, no port/path/query/fragment/userinfo)"
                ),
            });
        }
        Ok(())
    }
}

/// Canonical Person Server identifier for a configured value, if valid.
///
/// Draft section 11.1.1 server identifiers are exact strings: `https`
/// scheme, lowercase host, and no port, path, query, fragment, or userinfo
/// (no trailing slash). Any other spelling is rejected rather than
/// normalized, so the configured value and the served `issuer` coincide
/// byte for byte.
pub fn normalize_person_server_origin(value: &str) -> Option<String> {
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty()
        || host != host.to_ascii_lowercase()
        || !host.is_ascii()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    let canonical = format!("https://{host}");
    (value == canonical).then_some(canonical)
}

/// Host key for cross-realm uniqueness and request Host matching.
///
/// Person Server identifiers carry no port (served over default HTTPS
/// 443), so the key is the lowercase host plus the effective port 443.
/// Request Host values match case-insensitively and may spell the default
/// port explicitly; that tolerance is HTTP-layer only and never changes
/// the configured identifier.
pub fn person_server_host_key(value: &str) -> Option<(String, u16)> {
    let canonical = normalize_person_server_origin(value)?;
    let host = canonical.strip_prefix("https://")?;
    Some((host.to_string(), 443))
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CiamProtocolConfig {
    #[serde(default)]
    pub consent: bool,
    #[serde(default)]
    pub progressive_profile: bool,
    #[serde(default)]
    pub identity_proofing: bool,
    #[serde(default)]
    pub attestation: AttestationPolicy,
    #[serde(default)]
    pub privacy_dashboard: bool,
}

#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AttestationPolicy {
    pub trusted_admin_ids: Vec<String>,
    pub release_client_ids: Vec<String>,
    pub allowed_frameworks: Vec<String>,
    pub allowed_claims: Vec<String>,
}

impl AttestationPolicy {
    pub(super) fn validate(&self, realm: &str) -> QidResult<()> {
        for (field, names) in [
            ("trusted_admin_ids", &self.trusted_admin_ids),
            ("release_client_ids", &self.release_client_ids),
            ("allowed_frameworks", &self.allowed_frameworks),
            ("allowed_claims", &self.allowed_claims),
        ] {
            let mut seen = HashSet::new();
            if names.iter().any(|name| {
                !crate::identity_assurance::valid_name(name)
                    || (field == "allowed_claims" && name == "time")
                    || !seen.insert(name)
            }) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.ciam.attestation.{field} contains an invalid, reserved or duplicate name"
                    ),
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VcProtocolConfig {
    #[serde(default)]
    /// Exact name of a dedicated `other:vc_issuer` keyring owned by this realm.
    /// Without a reference, credential issuance and verification fail closed.
    pub issuer_key_ref: Option<String>,
    /// Exact bearer-token audience for credential issuance; absent disables it.
    #[serde(default)]
    pub credential_audience: Option<String>,
    /// Exact bearer-token audience for holder status/revocation management.
    /// Absent disables revocation, not public status lookup.
    #[serde(default)]
    pub status_audience: Option<String>,
    /// Policy ceiling for requested credential lifetimes in seconds.
    /// Issuance rejects `lifetime_seconds` above this value fail-closed.
    /// Default: 86400 (24 hours, matching the default refresh-token TTL);
    /// the default issuance lifetime of 3600 stays well under it.
    #[serde(default = "default_vc_max_credential_lifetime")]
    pub max_credential_lifetime_seconds: u64,
    /// Maximum unauthenticated Nonce Endpoint issuances within one window,
    /// counted per configured realm in this process. Rejects fail closed
    /// with HTTP 429 before any nonce is generated or cached.
    /// Absent means [`DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS`].
    /// Must be positive when set.
    #[serde(default)]
    pub nonce_rate_limit_max_attempts: Option<u32>,
    /// Length in seconds of one Nonce Endpoint issuance window.
    /// Absent means [`DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS`].
    /// Must be positive when set.
    #[serde(default)]
    pub nonce_rate_limit_window_seconds: Option<u64>,
    /// Opt-in per-realm OID4VP verifier (request initiation plus public
    /// `request_uri` retrieval). Disabled by default; when `enabled` is
    /// false the remaining fields are ignored so existing configs keep
    /// working unchanged.
    #[serde(default)]
    pub verifier: VcVerifierConfig,
}

/// Opt-in OID4VP verifier for one realm: fixed `x509_san_dns` client id,
/// dedicated `other:vc_verifier` signer reference plus `x5c` chain, trusted
/// qid issuer realm, VCT, explicitly requested claim paths, client metadata
/// with selected algorithms, HTTPS `request_uri` base and `response_uri`,
/// positive session TTL, separate request-initiation bearer audience, and
/// the presentation size/freshness policy consumed by response verification.
///
/// All `Option` members are required when `enabled` is true; there is no
/// default-on behavior and no hard-coded deployment TTL or algorithm policy.
/// Validation happens at startup via `VcVerifierConfig::validate` plus the
/// realm/key-reference checks in `QidConfig::validate_vc_verifier`.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VcVerifierConfig {
    /// Master switch. `false` (default) disables the verifier endpoints.
    #[serde(default)]
    pub enabled: bool,
    /// Fixed verifier client id, e.g. `x509_san_dns:verifier.example.com`.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Exact name of a dedicated `other:vc_verifier` keyring owned by this
    /// realm. Never shares a keyring with `other:vc_issuer`.
    #[serde(default)]
    pub verifier_key_ref: Option<String>,
    /// Standard-base64 DER certificates presented in the request-object
    /// `x5c` header, leaf first.
    #[serde(default)]
    pub x5c: Vec<String>,
    /// Id of the trusted qid issuer realm whose `issuer` identifiers and VCT
    /// the verifier requests.
    #[serde(default)]
    pub issuer_realm_id: Option<String>,
    /// Expected credential `vct` requested in the DCQL query.
    #[serde(default)]
    pub vct: Option<String>,
    /// Explicitly requested claim paths; subset of `sub`/`email`/`name`,
    /// non-empty, no duplicates. Nothing is added implicitly.
    #[serde(default)]
    pub requested_claims: Vec<String>,
    /// Client metadata advertised in the request object. Must carry
    /// `vp_formats_supported."dc+sd-jwt"` with non-empty
    /// `sd-jwt_alg_values` and `kb-jwt_alg_values`; other top-level fields
    /// are kept, other formats are filtered at request time.
    #[serde(default)]
    pub client_metadata: Option<serde_json::Value>,
    /// HTTPS base URL under which qid serves request objects, e.g.
    /// `https://id.example.com/vc/v1/verifier/request`. The state token is
    /// appended as one path segment.
    #[serde(default)]
    pub request_uri_base: Option<String>,
    /// HTTPS wallet `direct_post` endpoint on the verifier DNS domain.
    #[serde(default)]
    pub response_uri: Option<String>,
    /// Session cache TTL in seconds; also the request-object `exp - iat`.
    /// Must be positive; no deployment maximum is imposed by this profile.
    #[serde(default)]
    pub session_ttl_seconds: Option<u64>,
    /// Exact bearer-token audience authorizing request initiation. Must
    /// differ from the VC credential/status audiences.
    #[serde(default)]
    pub request_audience: Option<String>,
    /// Maximum accepted presentation size in bytes for response
    /// verification. Must be positive; no deployment maximum is imposed.
    #[serde(default)]
    pub max_presentation_bytes: Option<usize>,
    /// Maximum age of the Key Binding JWT `iat` relative to `now`.
    /// Zero permits only an `iat` in the current second; no maximum is imposed.
    #[serde(default)]
    pub key_binding_max_age_seconds: Option<u64>,
    /// Accepted future clock skew for Key Binding and issuer `iat`/`nbf`.
    /// Any nonnegative value is caller-selected policy.
    #[serde(default)]
    pub clock_skew_seconds: Option<u64>,
}

/// Claim names the qid-issued VCT supports for OID4VP requests.
pub const SUPPORTED_VC_VERIFIER_CLAIM_NAMES: [&str; 3] = ["sub", "email", "name"];

/// Asymmetric algorithms currently supported for qid VC JWT signatures and
/// OID4VP `dc+sd-jwt` / Key Binding JWT verification. This is an implementation
/// capability set, not a deployment default; client metadata selects a subset.
pub const SUPPORTED_VC_JWT_ALGORITHMS: [&str; 3] = ["ES256", "EdDSA", "RS256"];

/// Deployment-specific `vct` used by qid's `dc+sd-jwt` issuer and Type Metadata.
///
/// Derived from the configured `public_base_url` as-is, trimming only
/// trailing `/`. The scheme and port are never rewritten: an `http` base
/// yields an `http` `vct`, and gating elsewhere decides whether `dc+sd-jwt`
/// may be advertised or issued.
pub fn oid4vci_dc_sd_jwt_vct(public_base_url: &str) -> String {
    let base = public_base_url.trim_end_matches('/');
    format!("{base}/vc/v1/types/qid_identity/v1")
}

/// Whether `public_base_url` can host `dc+sd-jwt` Type Metadata: a valid
/// HTTPS URL with a host and no credentials, query, or fragment.
pub fn oid4vci_dc_sd_jwt_base_is_https(public_base_url: &str) -> bool {
    super::is_secure_https_url(public_base_url)
}

/// Required client-id prefix binding the verifier to its DNS name.
pub const VC_VERIFIER_CLIENT_ID_PREFIX: &str = "x509_san_dns:";

impl VcVerifierConfig {
    /// Validate one realm's verifier block. Disabled blocks always pass so
    /// existing configs without verifier settings keep loading unchanged.
    pub(crate) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let config_error = |message: String| QidError::Config { message };
        let required = |name: &str, value: &Option<String>| -> QidResult<String> {
            value
                .as_deref()
                .filter(|v| !v.trim().is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    config_error(format!(
                        "realm {realm_id} protocols.vc.verifier.{name} is required when the verifier is enabled"
                    ))
                })
        };
        let client_id = required("client_id", &self.client_id)?;
        let domain = vc_verifier_client_domain(&client_id).ok_or_else(|| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_id is malformed"
            ))
        })?;
        required("verifier_key_ref", &self.verifier_key_ref)?;
        if self.x5c.is_empty() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.x5c must list at least one certificate when the verifier is enabled"
            )));
        }
        if let Err(err) = validate_vc_verifier_x5c(&self.x5c, domain) {
            let leaf_mismatch =
                matches!(&err, QidError::Config { message } if message.contains("does not match"));
            if leaf_mismatch {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.x5c leaf certificate does not match client_id domain"
                )));
            }
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.x5c entry is malformed"
            )));
        }
        required("issuer_realm_id", &self.issuer_realm_id)?;
        let vct = required("vct", &self.vct)?;
        if vct.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.vct is malformed"
            )));
        }
        if self.requested_claims.is_empty()
            || self.requested_claims.len() > SUPPORTED_VC_VERIFIER_CLAIM_NAMES.len()
        {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.requested_claims must list one to three supported claims"
            )));
        }
        let mut seen = HashSet::new();
        for name in &self.requested_claims {
            if !SUPPORTED_VC_VERIFIER_CLAIM_NAMES.contains(&name.as_str())
                || !seen.insert(name.as_str())
            {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.requested_claims is malformed"
                )));
            }
        }
        let metadata = self.client_metadata.as_ref().ok_or_else(|| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_metadata is required when the verifier is enabled"
            ))
        })?;
        validate_vc_verifier_client_metadata(metadata).map_err(|_| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.client_metadata is malformed"
            ))
        })?;
        let request_uri_base = required("request_uri_base", &self.request_uri_base)?;
        if !super::is_secure_https_url(&request_uri_base) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.request_uri_base must be an HTTPS URL without credentials, query, or fragment"
            )));
        }
        let response_uri = required("response_uri", &self.response_uri)?;
        validate_vc_verifier_response_uri(&response_uri, domain).map_err(|_| {
            config_error(format!(
                "realm {realm_id} protocols.vc.verifier.response_uri is malformed"
            ))
        })?;
        match self.session_ttl_seconds {
            Some(ttl) if ttl > 0 => {}
            _ => {
                return Err(config_error(format!(
                    "realm {realm_id} protocols.vc.verifier.session_ttl_seconds must be positive"
                )));
            }
        }
        let audience = required("request_audience", &self.request_audience)?;
        if audience.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.request_audience is malformed"
            )));
        }
        if self.max_presentation_bytes.is_none_or(|max| max == 0) {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.max_presentation_bytes must be positive"
            )));
        }
        if self.key_binding_max_age_seconds.is_none() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.key_binding_max_age_seconds is required when the verifier is enabled"
            )));
        }
        if self.clock_skew_seconds.is_none() {
            return Err(config_error(format!(
                "realm {realm_id} protocols.vc.verifier.clock_skew_seconds is required when the verifier is enabled"
            )));
        }
        Ok(())
    }
}

fn vc_verifier_client_domain(client_id: &str) -> Option<&str> {
    let domain = client_id.strip_prefix(VC_VERIFIER_CLIENT_ID_PREFIX)?;
    if domain.is_empty()
        || domain.len() > 253
        || !domain.is_ascii()
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b':'))
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return None;
        }
    }
    Some(domain)
}

fn validate_vc_verifier_response_uri(response_uri: &str, client_domain: &str) -> QidResult<()> {
    let url = url::Url::parse(response_uri).map_err(|_| QidError::Config {
        message: "response_uri is malformed".to_string(),
    })?;
    if url.scheme() != "https"
        || url
            .host_str()
            .is_none_or(|host| !host.eq_ignore_ascii_case(client_domain))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(QidError::Config {
            message: "response_uri is malformed".to_string(),
        });
    }
    Ok(())
}

fn validate_vc_verifier_client_metadata(metadata: &serde_json::Value) -> QidResult<()> {
    let formats = metadata
        .as_object()
        .and_then(|obj| obj.get("vp_formats_supported"))
        .and_then(|v| v.as_object())
        .ok_or_else(|| QidError::Config {
            message: "client_metadata is malformed".to_string(),
        })?;
    let dc = formats
        .get("dc+sd-jwt")
        .and_then(|v| v.as_object())
        .ok_or_else(|| QidError::Config {
            message: "client_metadata is malformed".to_string(),
        })?;
    for key in ["sd-jwt_alg_values", "kb-jwt_alg_values"] {
        let algs = dc
            .get(key)
            .and_then(|v| v.as_array())
            .ok_or_else(|| QidError::Config {
                message: "client_metadata is malformed".to_string(),
            })?;
        if algs.is_empty() {
            return Err(QidError::Config {
                message: "client_metadata is malformed".to_string(),
            });
        }
        for alg in algs {
            let valid = alg
                .as_str()
                .is_some_and(|alg| SUPPORTED_VC_JWT_ALGORITHMS.contains(&alg));
            if !valid {
                return Err(QidError::Config {
                    message: "client_metadata is malformed".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn is_canonical_standard_base64(value: &str) -> bool {
    use base64::{Engine, engine::general_purpose::STANDARD};
    if value.is_empty()
        || !value.len().is_multiple_of(4)
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    let Ok(decoded) = STANDARD.decode(value) else {
        return false;
    };
    if decoded.is_empty() {
        return false;
    }
    STANDARD.encode(&decoded) == value
}

/// Decode one `x5c` entry: canonical standard base64 containing exactly one
/// complete DER X.509 certificate with no trailing bytes.
fn decode_verifier_certificate(entry: &str) -> Option<Vec<u8>> {
    if !is_canonical_standard_base64(entry) {
        return None;
    }
    use base64::{Engine, engine::general_purpose::STANDARD};
    let der = STANDARD.decode(entry).ok()?;
    let (rem, _) = x509_parser::parse_x509_certificate(&der).ok()?;
    if !rem.is_empty() {
        return None;
    }
    Some(der)
}

/// Check that the leaf certificate carries a SAN DNS name equal to the
/// `x509_san_dns` client-id domain (case-insensitive). No trust-chain or
/// CA policy is applied here.
fn leaf_san_matches_domain(leaf_der: &[u8], domain: &str) -> bool {
    let Ok((rem, cert)) = x509_parser::parse_x509_certificate(leaf_der) else {
        return false;
    };
    if !rem.is_empty() {
        return false;
    }
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    san.value.general_names.iter().any(|name| match name {
        x509_parser::extensions::GeneralName::DNSName(dns) => dns.eq_ignore_ascii_case(domain),
        _ => false,
    })
}

/// Validate the configured `x5c` chain: each entry is canonical base64 with
/// exactly one parseable DER certificate, and the leaf SAN binds to the
/// client-id domain.
fn validate_vc_verifier_x5c(x5c: &[String], client_domain: &str) -> QidResult<()> {
    let mut leaf_der: Option<Vec<u8>> = None;
    for (index, entry) in x5c.iter().enumerate() {
        let Some(der) = decode_verifier_certificate(entry) else {
            return Err(QidError::Config {
                message: "x5c entry is malformed".to_string(),
            });
        };
        if index == 0 {
            leaf_der = Some(der);
        }
    }
    let Some(leaf) = leaf_der else {
        return Err(QidError::Config {
            message: "x5c entry is malformed".to_string(),
        });
    };
    if !leaf_san_matches_domain(&leaf, client_domain) {
        return Err(QidError::Config {
            message: "x5c leaf certificate does not match client_id domain".to_string(),
        });
    }
    Ok(())
}

/// Default cap on unauthenticated Nonce Endpoint issuances per realm and window.
pub const DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS: u32 = 5_000;

/// Default window for Nonce Endpoint issuance attempts.
pub const DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS: u64 = 300;

impl Default for VcProtocolConfig {
    fn default() -> Self {
        Self {
            issuer_key_ref: None,
            credential_audience: None,
            status_audience: None,
            max_credential_lifetime_seconds: default_vc_max_credential_lifetime(),
            nonce_rate_limit_max_attempts: None,
            nonce_rate_limit_window_seconds: None,
            verifier: VcVerifierConfig::default(),
        }
    }
}

fn default_vc_max_credential_lifetime() -> u64 {
    86400
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkloadProtocolConfig {
    /// Opt-in qid workload-JWT EST subset; requires JWT-SVID, X.509-SVID and a CA.
    pub est: bool,
    pub max_csr_bytes: usize,
    pub jwt_svid_default_ttl_seconds: u64,
    pub jwt_svid_min_ttl_seconds: u64,
    pub jwt_svid_max_ttl_seconds: u64,
    pub x509_default_ttl_seconds: u64,
    pub x509_min_ttl_seconds: u64,
    pub x509_max_ttl_seconds: u64,
    pub spiffe_workload_api: bool,
    pub x509_svid: bool,
    pub jwt_svid: bool,
    pub short_lived_credentials: bool,
    pub rats_eat: bool,
    pub token_exchange: bool,
    pub workload_ca_key_ref: Option<String>,
}

impl Default for WorkloadProtocolConfig {
    fn default() -> Self {
        Self {
            est: false,
            max_csr_bytes: 16_384,
            jwt_svid_default_ttl_seconds: 3600,
            jwt_svid_min_ttl_seconds: 0,
            jwt_svid_max_ttl_seconds: 86_400,
            x509_default_ttl_seconds: 3600,
            x509_min_ttl_seconds: 60,
            x509_max_ttl_seconds: 3600,
            spiffe_workload_api: false,
            x509_svid: false,
            jwt_svid: false,
            short_lived_credentials: false,
            rats_eat: false,
            token_exchange: false,
            workload_ca_key_ref: None,
        }
    }
}

impl WorkloadProtocolConfig {
    pub(crate) fn validate(&self, realm: &str) -> QidResult<()> {
        if self.est
            && (!self.jwt_svid
                || !self.x509_svid
                || self
                    .workload_ca_key_ref
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} EST requires jwt_svid, x509_svid and workload_ca_key_ref"
                ),
            });
        }
        for (kind, default, min, max) in [
            (
                "jwt_svid",
                self.jwt_svid_default_ttl_seconds,
                self.jwt_svid_min_ttl_seconds,
                self.jwt_svid_max_ttl_seconds,
            ),
            (
                "x509",
                self.x509_default_ttl_seconds,
                self.x509_min_ttl_seconds,
                self.x509_max_ttl_seconds,
            ),
        ] {
            let x509_min_invalid = kind == "x509" && min == 0;
            if default == 0 || min > default || default > max || x509_min_invalid {
                let x509_bounds = if kind == "x509" {
                    "; X.509 minimum must be positive".to_string()
                } else {
                    String::new()
                };
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm} protocols.workload.{kind} TTL policy requires a positive default and min <= default <= max{x509_bounds}"
                    ),
                });
            }
        }
        Ok(())
    }
}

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
    pub(super) fn validate_coa_tls(&self, realm: &str) -> QidResult<()> {
        if self.coa_tls && !self.radius_tls {
            return Err(QidError::Config {
                message: format!("realm {realm} protocols.network_aaa.coa_tls requires radius_tls"),
            });
        }
        Ok(())
    }

    pub(super) fn validate_tacacs_plus_max_priv_lvl(&self, realm: &str) -> QidResult<()> {
        if self.tacacs_plus_max_priv_lvl > 15 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm} protocols.network_aaa.tacacs_plus_max_priv_lvl must not exceed 15"
                ),
            });
        }
        Ok(())
    }

    pub(super) fn validate_tacacs_plus_single_connect_idle_timeout(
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

    pub(super) fn validate_accounting_sink_queue_capacity(&self, realm: &str) -> QidResult<()> {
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

    pub(super) fn validate_accounting_sink_record_timeout_seconds(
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

    pub(super) fn validate_eap_tls_session_limits(&self, realm: &str) -> QidResult<()> {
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

/// Default lifetime of an inbound federation callback transaction proof.
pub const DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS: u64 = 300;

/// Default timeout, in seconds, for fetching a remote provider JWKS.
pub const DEFAULT_FEDERATION_JWKS_FETCH_TIMEOUT_SECONDS: u64 = 30;
/// Default bound, in bytes, for a fetched remote provider JWKS response.
pub const DEFAULT_FEDERATION_JWKS_FETCH_MAX_RESPONSE_BYTES: u64 = 1_048_576;
/// Default TTL, in seconds, for a fetched remote provider JWKS in the shared cache.
/// Zero disables caching.
pub const DEFAULT_FEDERATION_JWKS_FETCH_CACHE_TTL_SECONDS: u64 = 300;
/// Default minimum interval, in seconds, between remote JWKS refreshes on a cached kid miss.
pub const DEFAULT_FEDERATION_JWKS_FETCH_REFRESH_COOLDOWN_SECONDS: u64 = 30;
/// Default bound, in bytes, for an inbound federation provider token/UserInfo response.
pub const DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES: u64 = 1_048_576;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FederationJwksFetchConfig {
    /// Timeout, in seconds, for the remote JWKS HTTP fetch. Any positive
    /// `u64` is accepted and enforced as configured.
    #[serde(default = "default_federation_jwks_fetch_timeout_seconds")]
    pub timeout_seconds: u64,
    /// Bound, in bytes, for the remote JWKS HTTP response body. Any positive
    /// `u64` is accepted; enforcement saturates to `usize`.
    #[serde(default = "default_federation_jwks_fetch_max_response_bytes")]
    pub max_response_bytes: u64,
    /// TTL, in seconds, for the fetched JWKS in the shared cache. Zero
    /// disables caching; any positive `u64` is accepted (cache writes are
    /// best-effort, so an unrepresentable deadline only forces a refetch).
    #[serde(default = "default_federation_jwks_fetch_cache_ttl_seconds")]
    pub cache_ttl_seconds: u64,
    /// Minimum interval, in seconds, between forced refreshes when a cached
    /// JWKS does not contain the token kid. Any positive `u64` is accepted;
    /// backends that cannot represent the deadline fail refreshes closed.
    #[serde(default = "default_federation_jwks_fetch_refresh_cooldown_seconds")]
    pub refresh_cooldown_seconds: u64,
}

fn default_federation_jwks_fetch_timeout_seconds() -> u64 {
    DEFAULT_FEDERATION_JWKS_FETCH_TIMEOUT_SECONDS
}

fn default_federation_jwks_fetch_max_response_bytes() -> u64 {
    DEFAULT_FEDERATION_JWKS_FETCH_MAX_RESPONSE_BYTES
}

fn default_federation_jwks_fetch_cache_ttl_seconds() -> u64 {
    DEFAULT_FEDERATION_JWKS_FETCH_CACHE_TTL_SECONDS
}

fn default_federation_jwks_fetch_refresh_cooldown_seconds() -> u64 {
    DEFAULT_FEDERATION_JWKS_FETCH_REFRESH_COOLDOWN_SECONDS
}

impl Default for FederationJwksFetchConfig {
    fn default() -> Self {
        Self {
            timeout_seconds: DEFAULT_FEDERATION_JWKS_FETCH_TIMEOUT_SECONDS,
            max_response_bytes: DEFAULT_FEDERATION_JWKS_FETCH_MAX_RESPONSE_BYTES,
            cache_ttl_seconds: DEFAULT_FEDERATION_JWKS_FETCH_CACHE_TTL_SECONDS,
            refresh_cooldown_seconds: DEFAULT_FEDERATION_JWKS_FETCH_REFRESH_COOLDOWN_SECONDS,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FederationProtocolConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub inbound_providers: Vec<InboundProviderConfig>,
    /// Lifetime, in seconds, of the browser-bound single-use proof issued for
    /// inbound OIDC/social callbacks. The same value bounds the signed proof,
    /// its browser cookie, and its single-use cache entry.
    #[serde(default = "default_federation_transaction_ttl_seconds")]
    pub transaction_ttl_seconds: u64,
    /// Remote JWKS fetch policy for inbound OIDC/social providers without
    /// inline `jwks`. Inline `jwks`, when present, is used without fetching.
    #[serde(default)]
    pub jwks_fetch: FederationJwksFetchConfig,
    /// Bound, in bytes, for an inbound federation provider token/UserInfo
    /// response body. Any positive `u64` is operator policy; the streaming
    /// reader enforces exactly the configured bound.
    #[serde(default = "default_federation_provider_response_max_bytes")]
    pub provider_response_max_bytes: u64,
}

fn default_federation_transaction_ttl_seconds() -> u64 {
    DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS
}

fn default_federation_provider_response_max_bytes() -> u64 {
    DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES
}

impl Default for FederationProtocolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            inbound_providers: Vec::new(),
            transaction_ttl_seconds: DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS,
            jwks_fetch: FederationJwksFetchConfig::default(),
            provider_response_max_bytes: DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES,
        }
    }
}

pub const DEFAULT_KERBEROS_KEYTAB_MAX_BYTES: u64 = 1_048_576;
pub const DEFAULT_KERBEROS_NEGOTIATE_TOKEN_MAX_BYTES: u64 = 1_048_576;

fn default_kerberos_keytab_max_bytes() -> u64 {
    DEFAULT_KERBEROS_KEYTAB_MAX_BYTES
}

fn default_kerberos_negotiate_token_max_bytes() -> u64 {
    DEFAULT_KERBEROS_NEGOTIATE_TOKEN_MAX_BYTES
}

/// Kerberos/SPNEGO inbound provider settings. Key material is referenced by a
/// keytab file path only; inline keys are deliberately not accepted.
#[derive(Debug, Clone, serde::Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KerberosSpnegoConfig {
    pub realm: String,
    pub service_principal: String,
    pub keytab_path: String,
    /// Maximum keytab file size in bytes.
    #[serde(default = "default_kerberos_keytab_max_bytes")]
    pub keytab_max_bytes: u64,
    /// Maximum decoded HTTP Negotiate token size in bytes.
    #[serde(default = "default_kerberos_negotiate_token_max_bytes")]
    pub negotiate_token_max_bytes: u64,
}

/// Configures an inbound identity provider (OIDC, SAML, Social, etc).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InboundProviderConfig {
    pub id: String,
    pub kind: String,
    pub issuer: String,
    /// RFC 9207: when true, qid requires and validates `iss` in every
    /// front-channel authorization response for this provider. The default
    /// false means the provider is not known to advertise RFC 9207 support.
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub social_provider: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub userinfo_url: Option<String>,
    #[serde(default)]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub account_linking: bool,
    #[serde(default)]
    pub claim_mappings: Vec<ClaimMappingConfig>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    /// PEM-encoded SAML signing certificates trusted for inbound assertions, including OAuth SAML bearer inputs.
    /// No certificate supplied inside an assertion is trusted as a substitute.
    #[serde(default)]
    pub saml_signing_certificates: Vec<String>,
    /// Additional inbound OIDC ID-token audiences trusted for this provider.
    /// The configured `client_id` (the `expected_audience` at the OIDC/social
    /// callbacks) is always trusted; an omitted or empty list trusts only it.
    /// Every `aud` member of a verified token must equal `client_id` or one of
    /// these entries.
    #[serde(default)]
    pub trusted_audiences: Vec<String>,
    #[serde(default)]
    pub kerberos_spnego: Option<KerberosSpnegoConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClaimMappingConfig {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub required: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    /// Whether directory lifecycle (pulls and inbound HR) runs in this realm.
    /// A disabled realm skips pulls and refuses inbound HR batches.
    /// INTEROP §3 requires that directory sync be on by default for
    /// enterprise deployments.
    #[serde(default = "default_directory_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub providers: Vec<DirectoryProviderConfig>,
}

fn default_directory_enabled() -> bool {
    true
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            providers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryProviderConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub provider_type: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub connection: DirectoryConnectionConfig,
    #[serde(default)]
    pub sync: DirectorySyncConfig,
    #[serde(default)]
    pub attribute_mapping: DirectoryAttributeMapping,
    #[serde(default)]
    pub webhook: Option<DirectoryWebhookConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConnectionConfig {
    pub url: String,
    #[serde(default)]
    pub bind_dn: Option<String>,
    #[serde(default)]
    pub bind_password: Option<String>,
    #[serde(default)]
    pub base_dn: Option<String>,
    #[serde(default)]
    pub connect_timeout_seconds: Option<u64>,
    /// The page size an RFC 2696 paged search requests. A directory that does
    /// not implement the paging control fails the sync.
    #[serde(default)]
    pub page_size: Option<u32>,
    /// The most entries one search may collect. The default is
    /// [`MAX_DIRECTORY_SEARCH_ENTRIES`]; a realm whose directory holds more
    /// objects than the default raises it.
    #[serde(default)]
    pub max_entries: Option<u32>,
    /// Maximum CSV source file size in bytes. LDAP and AD ignore this setting.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
}

/// The most entries one directory search may collect when the configuration
/// does not say. The bound keeps a search's memory finite and is above the
/// number of objects the supported directory servers are documented to hold,
/// so an ordinary large directory still syncs.
/// The largest page size an RFC 2696 paged search can carry: the control's
/// size is an LDAP INTEGER, so values above `i32::MAX` are not representable
/// on the wire. Protocol-representable limit, not deployment policy.
pub const MAX_DIRECTORY_PAGE_SIZE: u32 = i32::MAX as u32;

pub const MAX_DIRECTORY_SEARCH_ENTRIES: u32 = 1_000_000;

/// The bind credentials a directory search uses, if any.
pub fn bind_credentials<'a>(
    bind_dn: Option<&'a str>,
    bind_password: Option<&'a str>,
) -> QidResult<Option<(&'a str, &'a str)>> {
    let password = bind_password.unwrap_or_default();
    let Some(dn) = bind_dn.map(str::trim) else {
        // A password without a bind DN would leave the search anonymous.
        if !password.trim().is_empty() {
            return Err(QidError::Config {
                message: "bind DN and bind password must both be set and non-blank".to_string(),
            });
        }
        return Ok(None);
    };
    if dn.is_empty() || password.trim().is_empty() {
        return Err(QidError::Config {
            message: "bind DN and bind password must both be set and non-blank".to_string(),
        });
    }
    valid_bind_dn(dn)?;
    Ok(Some((dn, password)))
}

/// Supported directory bindings, including non-pollable webhooks. `csv` reads the
/// historical HR workforce export from the local file `connection.url` names.
pub const DIRECTORY_PROVIDER_TYPES: [&str; 4] = ["ldap", "active-directory", "csv", "webhook"];

/// Providers eligible for periodic pulls; inbound webhook bindings are never polled.
pub const DIRECTORY_SYNC_PROVIDER_TYPES: [&str; 3] = ["ldap", "active-directory", "csv"];
/// The default most bytes an inbound HR webhook body may hold.
pub const DEFAULT_HR_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DirectoryWebhookConfig {
    pub max_request_bytes: usize,
    pub max_records: u32,
}
impl Default for DirectoryWebhookConfig {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_HR_MAX_REQUEST_BYTES,
            max_records: MAX_DIRECTORY_SEARCH_ENTRIES,
        }
    }
}

/// Whether a bind DN carries a character a distinguished name cannot hold.
pub fn valid_bind_dn(dn: &str) -> QidResult<()> {
    for ch in dn.chars() {
        if (ch as u32) < 0x20 {
            return Err(QidError::Config {
                message: format!("bind DN contains control character U+{:04X}", ch as u32),
            });
        }
    }
    Ok(())
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_HR_MAX_REQUEST_BYTES as u64
}

impl Default for DirectoryConnectionConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            bind_dn: None,
            bind_password: None,
            base_dn: None,
            connect_timeout_seconds: Some(10),
            page_size: None,
            max_entries: None,
            max_file_bytes: default_max_file_bytes(),
            tls_insecure_skip_verify: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectorySyncConfig {
    #[serde(default)]
    pub user_search_filter: Option<String>,
    /// Unset keeps the LDAP/AD snapshot default enabled; CSV accepts only unset or false.
    #[serde(default)]
    pub deactivate_missing: Option<bool>,
}

impl Default for DirectorySyncConfig {
    fn default() -> Self {
        Self {
            user_search_filter: Some("(objectClass=user)".to_string()),
            deactivate_missing: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryAttributeMapping {
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub mail: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub department: Option<String>,
    #[serde(default)]
    pub manager_dn: Option<String>,
    /// LDAP enabled predicate. The connector currently supports only
    /// `!(userAccountControl:1.2.840.113556.1.4.803:=2)`; unsupported expressions
    /// and entries with missing or malformed `userAccountControl` fail closed.
    #[serde(default)]
    pub enabled: Option<String>,
}

impl Default for DirectoryAttributeMapping {
    fn default() -> Self {
        Self {
            uid: Some("sAMAccountName".to_string()),
            mail: Some("mail".to_string()),
            display_name: Some("displayName".to_string()),
            department: Some("department".to_string()),
            manager_dn: Some("manager".to_string()),
            enabled: Some("!(userAccountControl:1.2.840.113556.1.4.803:=2)".to_string()),
        }
    }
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

#[cfg(test)]
mod custom_storage_key_tests {
    use super::CustomScimSchemaConfig;
    use serde_json::json;

    #[test]
    fn custom_storage_key_defaults_to_legacy_lowercase_and_preserves_explicit_case() {
        let mut config = json!({"id": "urn:example:Custom", "name": "Test", "description": ""});
        let implicit: CustomScimSchemaConfig = serde_json::from_value(config.clone()).unwrap();
        assert_eq!(implicit.storage_key(), "urn:example:custom");

        config["storage_key"] = json!("Profile-v2");
        let explicit: CustomScimSchemaConfig = serde_json::from_value(config).unwrap();
        assert_eq!(explicit.storage_key(), "Profile-v2");
    }
}
