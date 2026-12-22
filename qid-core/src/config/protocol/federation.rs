use super::*;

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
