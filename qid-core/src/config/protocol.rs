use super::*;
use std::collections::{HashMap, HashSet};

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

mod saml;
pub use saml::*;
mod scim;
pub use scim::*;
mod directory;
pub use directory::*;
mod fedcm;
pub use fedcm::*;
mod aauth;
pub use aauth::*;
mod ciam;
pub use ciam::*;
mod workload;
pub use workload::*;
mod federation;
pub use federation::*;
mod network_aaa;
pub use network_aaa::*;
mod oauth;
pub use oauth::*;
mod vc;
pub use vc::*;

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
    /// Require S256 PKCE for all authorization-code clients. Public clients
    /// always require PKCE; this setting controls confidential clients.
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
    /// Maximum queued callback records stored per realm.
    #[serde(default = "default_logout_queue_capacity")]
    pub max_pending_deliveries: usize,
}

fn default_logout_queue_capacity() -> usize {
    4096
}

impl Default for OidcLogoutConfig {
    fn default() -> Self {
        Self {
            backchannel: default_true(),
            frontchannel: default_true(),
            max_pending_deliveries: default_logout_queue_capacity(),
        }
    }
}

fn default_oidc_scope() -> String {
    "openid".to_string()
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
