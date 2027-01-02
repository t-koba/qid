use super::*;
use std::collections::BTreeMap;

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
    pub identity_chaining: IdentityChainingConfig,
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
            identity_chaining: IdentityChainingConfig::default(),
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
        self.identity_chaining.validate(realm_id)?;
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

mod cimd;
mod client_registration;
mod identity_chaining;
mod resource;
mod token;

pub use {cimd::*, client_registration::*, identity_chaining::*, resource::*, token::*};

fn default_oauth_scope() -> String {
    "api".to_string()
}
