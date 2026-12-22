//! Static client configuration and validation.

use serde::Deserialize;

use crate::oauth::is_supported_grant_type;

use super::{ClientType, QidError, QidResult};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StaticClientConfig {
    pub client_id: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_public_client_type")]
    pub client_type: ClientType,
    #[serde(default = "default_token_endpoint_auth_method_for_static_client")]
    pub token_endpoint_auth_method: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub client_secret_hash: Option<String>,
    #[serde(default)]
    pub mtls_certificate_thumbprints: Vec<String>,
    #[serde(default = "crate::models::default_client_jwks")]
    pub jwks: serde_json::Value,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default = "default_static_client_grant_types")]
    pub grant_types: Vec<String>,
}

impl StaticClientConfig {
    /// The record id seeding assigns this client: the explicit config id,
    /// or `{realm}:{client_id}` when none is declared. Tokens are fenced
    /// against this id, so it must be unique within the realm.
    pub fn registration_id(&self, realm_id: &str) -> String {
        self.id
            .clone()
            .unwrap_or_else(|| format!("{realm_id}:{}", self.client_id))
    }

    pub(super) fn validate(&self, realm_id: &str) -> QidResult<()> {
        if self.id.as_deref().is_some_and(|id| id.trim().is_empty()) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} must not declare an empty id",
                    self.client_id
                ),
            });
        }
        if self.client_id.trim().is_empty() {
            return Err(QidError::Config {
                message: format!("realm {realm_id} static client_id must not be empty"),
            });
        }
        if self.grant_types.is_empty() {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} must declare grant_types",
                    self.client_id
                ),
            });
        }
        if self
            .grant_types
            .iter()
            .any(|grant| grant == "implicit" || grant == "password")
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} enables forbidden weak grant",
                    self.client_id
                ),
            });
        }
        validate_static_client_auth_method(realm_id, self)?;
        if self.client_type == ClientType::Public
            && self
                .grant_types
                .iter()
                .any(|grant| grant == "client_credentials")
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} public static client {} cannot use client_credentials",
                    self.client_id
                ),
            });
        }
        if let Some(grant) = self
            .grant_types
            .iter()
            .find(|grant| !is_supported_grant_type(grant))
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} has unsupported grant_type: {grant}",
                    self.client_id
                ),
            });
        }
        if self
            .grant_types
            .iter()
            .any(|grant| grant == "authorization_code")
            && self.redirect_uris.is_empty()
        {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} static client {} requires redirect_uris for authorization_code",
                    self.client_id
                ),
            });
        }
        let mut seen_redirects = std::collections::HashSet::new();
        for redirect_uri in &self.redirect_uris {
            validate_static_redirect_uri(realm_id, &self.client_id, redirect_uri)?;
            if !seen_redirects.insert(redirect_uri) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} static client {} has duplicate redirect_uri: {}",
                        self.client_id, redirect_uri
                    ),
                });
            }
        }
        Ok(())
    }
}

fn default_public_client_type() -> ClientType {
    ClientType::Public
}

fn default_token_endpoint_auth_method_for_static_client() -> String {
    "none".to_string()
}

fn default_static_client_grant_types() -> Vec<String> {
    vec!["authorization_code".to_string()]
}

fn validate_static_client_auth_method(
    realm_id: &str,
    client: &StaticClientConfig,
) -> QidResult<()> {
    let method = client.token_endpoint_auth_method.as_str();
    if client.client_secret.is_some() && client.client_secret_hash.is_some() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {} must not declare both client_secret and client_secret_hash",
                client.client_id
            ),
        });
    }
    match client.client_type {
        ClientType::Public => {
            if method != "none" {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} public static client {} must use token_endpoint_auth_method=none",
                        client.client_id
                    ),
                });
            }
            if client.client_secret.is_some() || client.client_secret_hash.is_some() {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} public static client {} must not declare a client secret",
                        client.client_id
                    ),
                });
            }
        }
        ClientType::Confidential => match method {
            "client_secret_basic" | "client_secret_post" => {
                if client.client_secret.is_none() && client.client_secret_hash.is_none() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {realm_id} confidential static client {} must declare client_secret or client_secret_hash",
                            client.client_id
                        ),
                    });
                }
            }
            "private_key_jwt" => validate_static_client_jwks(realm_id, client)?,
            "tls_client_auth" | "self_signed_tls_client_auth" => {
                if client.mtls_certificate_thumbprints.is_empty() {
                    return Err(QidError::Config {
                        message: format!(
                            "realm {realm_id} mTLS static client {} must declare mtls_certificate_thumbprints",
                            client.client_id
                        ),
                    });
                }
            }
            "none" => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} confidential static client {} must not use token_endpoint_auth_method=none",
                        client.client_id
                    ),
                });
            }
            other => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} static client {} has unsupported token_endpoint_auth_method: {other}",
                        client.client_id
                    ),
                });
            }
        },
    }
    Ok(())
}

fn validate_static_client_jwks(realm_id: &str, client: &StaticClientConfig) -> QidResult<()> {
    let keys = client
        .jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} must declare jwks.keys",
                client.client_id
            ),
        })?;
    if keys.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} must declare at least one JWK",
                client.client_id
            ),
        });
    }
    for (idx, key) in keys.iter().enumerate() {
        let object = key.as_object().ok_or_else(|| QidError::Config {
            message: format!(
                "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}] must be an object",
                client.client_id
            ),
        })?;
        match object.get("kty").and_then(|value| value.as_str()) {
            Some("RSA" | "EC" | "OKP") => {}
            Some(other) => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}].kty is unsupported: {other}",
                        client.client_id
                    ),
                });
            }
            None => {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} private_key_jwt static client {} jwks.keys[{idx}] missing kty",
                        client.client_id
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_static_redirect_uri(
    realm_id: &str,
    client_id: &str,
    redirect_uri: &str,
) -> QidResult<()> {
    match crate::oauth::validate_redirect_uri(redirect_uri) {
        Ok(()) => Ok(()),
        Err(crate::oauth::RedirectUriError::Wildcard) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must not contain wildcards"
            ),
        }),
        Err(crate::oauth::RedirectUriError::InvalidUrl(detail)) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri is not valid: {detail}"
            ),
        }),
        Err(crate::oauth::RedirectUriError::Fragment) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must not contain a fragment"
            ),
        }),
        Err(crate::oauth::RedirectUriError::InsecureScheme) => Err(QidError::Config {
            message: format!(
                "realm {realm_id} static client {client_id} redirect_uri must use https except loopback http"
            ),
        }),
    }
}
