use super::*;

/// Explicit configuration for qid's scoped RFC 10092 profile.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityChainingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_grant_ttl_seconds")]
    pub grant_ttl_seconds: u64,
    #[serde(default)]
    pub destinations: Vec<IdentityChainingDestination>,
    #[serde(default)]
    pub trusted_issuers: Vec<TrustedJwtAuthorizationGrantIssuer>,
}

impl Default for IdentityChainingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            grant_ttl_seconds: default_grant_ttl_seconds(),
            destinations: Vec::new(),
            trusted_issuers: Vec::new(),
        }
    }
}

/// A destination authorization server to which this realm may issue a grant.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IdentityChainingDestination {
    /// Exact destination authorization-server issuer and JWT audience.
    pub issuer: String,
    /// OAuth scopes that this destination may receive in a grant.
    pub scopes: Vec<String>,
    /// Local OAuth clients allowed to request grants for this destination.
    pub requester_client_ids: Vec<String>,
}

/// Static trust for JWT authorization grants issued by another authorization server.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustedJwtAuthorizationGrantIssuer {
    /// Exact issuer claim expected in the JWT authorization grant.
    pub issuer: String,
    /// Public signing keys published by the trusted issuer.
    pub jwks: serde_json::Value,
    /// Local OAuth clients allowed to redeem grants from this issuer.
    pub requester_client_ids: Vec<String>,
}

impl IdentityChainingConfig {
    pub(crate) fn validate(&self, realm_id: &str) -> crate::error::QidResult<()> {
        use crate::error::QidError;

        if self.grant_ttl_seconds == 0 {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining.grant_ttl_seconds must be greater than zero"
                ),
            });
        }
        if !self.enabled && (!self.destinations.is_empty() || !self.trusted_issuers.is_empty()) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining entries require enabled: true"
                ),
            });
        }

        let mut destinations = std::collections::HashSet::new();
        for destination in &self.destinations {
            validate_issuer(realm_id, "destination", &destination.issuer)?;
            if !destinations.insert(&destination.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} protocols.oauth.identity_chaining has duplicate destination issuer {}",
                        destination.issuer
                    ),
                });
            }
            validate_scopes(realm_id, &destination.issuer, &destination.scopes)?;
            validate_requesters(
                realm_id,
                "destination",
                &destination.issuer,
                &destination.requester_client_ids,
            )?;
        }

        let mut issuers = std::collections::HashSet::new();
        for trusted in &self.trusted_issuers {
            validate_issuer(realm_id, "trusted issuer", &trusted.issuer)?;
            if !issuers.insert(&trusted.issuer) {
                return Err(QidError::Config {
                    message: format!(
                        "realm {realm_id} protocols.oauth.identity_chaining has duplicate trusted issuer {}",
                        trusted.issuer
                    ),
                });
            }
            validate_requesters(
                realm_id,
                "trusted issuer",
                &trusted.issuer,
                &trusted.requester_client_ids,
            )?;
            validate_public_jwks(realm_id, &trusted.issuer, &trusted.jwks)?;
        }
        Ok(())
    }
}

fn validate_issuer(realm_id: &str, kind: &str, issuer: &str) -> crate::error::QidResult<()> {
    let valid = url::Url::parse(issuer).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    });
    if valid {
        Ok(())
    } else {
        Err(crate::error::QidError::Config {
            message: format!(
                "realm {realm_id} protocols.oauth.identity_chaining {kind} issuer must be an HTTPS URL without credentials, query, or fragment"
            ),
        })
    }
}

fn validate_scopes(realm_id: &str, issuer: &str, scopes: &[String]) -> crate::error::QidResult<()> {
    use crate::error::QidError;

    if scopes.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} protocols.oauth.identity_chaining destination {issuer} must allow at least one scope"
            ),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for scope in scopes {
        let valid = !scope.is_empty()
            && scope
                .bytes()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e));
        if !valid || !seen.insert(scope) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining destination {issuer} has an empty, invalid, or duplicate scope"
                ),
            });
        }
    }
    Ok(())
}

fn validate_requesters(
    realm_id: &str,
    kind: &str,
    issuer: &str,
    client_ids: &[String],
) -> crate::error::QidResult<()> {
    use crate::error::QidError;

    if client_ids.is_empty() {
        return Err(QidError::Config {
            message: format!(
                "realm {realm_id} protocols.oauth.identity_chaining {kind} {issuer} must allow at least one requester client"
            ),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for client_id in client_ids {
        if client_id.trim().is_empty() || !seen.insert(client_id) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining {kind} {issuer} has an empty or duplicate requester client id"
                ),
            });
        }
    }
    Ok(())
}

fn validate_public_jwks(
    realm_id: &str,
    issuer: &str,
    jwks: &serde_json::Value,
) -> crate::error::QidResult<()> {
    use crate::error::QidError;

    let keys = jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .filter(|keys| !keys.is_empty())
        .ok_or_else(|| QidError::Config {
            message: format!(
                "realm {realm_id} protocols.oauth.identity_chaining trusted issuer {issuer} must declare non-empty jwks.keys"
            ),
        })?;
    for (index, key) in keys.iter().enumerate() {
        let Some(object) = key.as_object() else {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining trusted issuer {issuer} jwks.keys[{index}] must be an object"
                ),
            });
        };
        if !matches!(
            object.get("kty").and_then(serde_json::Value::as_str),
            Some("RSA" | "EC" | "OKP")
        ) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining trusted issuer {issuer} jwks.keys[{index}] has unsupported kty"
                ),
            });
        }
        if contains_private_jwk_material(key) {
            return Err(QidError::Config {
                message: format!(
                    "realm {realm_id} protocols.oauth.identity_chaining trusted issuer {issuer} jwks.keys[{index}] must contain only public key material"
                ),
            });
        }
    }
    Ok(())
}

fn contains_private_jwk_material(value: &serde_json::Value) -> bool {
    const PRIVATE: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k", "oth"];
    match value {
        serde_json::Value::Object(object) => object.iter().any(|(key, value)| {
            PRIVATE.contains(&key.as_str()) || contains_private_jwk_material(value)
        }),
        serde_json::Value::Array(values) => values.iter().any(contains_private_jwk_material),
        _ => false,
    }
}

fn default_grant_ttl_seconds() -> u64 {
    60
}
