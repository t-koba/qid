use super::*;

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
    #[serde(default = "default_backchannel_authentication_ttl")]
    pub backchannel_authentication_ttl_seconds: u64,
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
            backchannel_authentication_ttl_seconds: default_backchannel_authentication_ttl(),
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
            || self.backchannel_authentication_ttl_seconds == 0
        {
            return Err(crate::error::QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.tokens requires positive access_token_ttl_seconds, refresh_token_ttl_seconds, id_token_ttl_seconds, auth_code_ttl_seconds, par_request_ttl_seconds, device_code_ttl_seconds and backchannel_authentication_ttl_seconds"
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
            (
                "backchannel_authentication_ttl_seconds",
                self.backchannel_authentication_ttl_seconds,
            ),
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
fn default_backchannel_authentication_ttl() -> u64 {
    600
}
fn default_access_token_format() -> TokenFormat {
    TokenFormat::Jwt
}
