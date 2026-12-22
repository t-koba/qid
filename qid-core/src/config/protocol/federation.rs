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
