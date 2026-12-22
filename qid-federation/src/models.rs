use super::*;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustAnchor {
    pub entity_id: String,
    /// Explicit trust basis verifying the anchor's self-issued statement.
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    #[serde(default)]
    pub required_trust_marks: Vec<String>,
    #[serde(default)]
    pub trusted_trust_mark_issuers: Vec<String>,
    /// JWKS for trust-mark issuers that are trusted by this anchor but do
    /// not appear as subjects in the submitted chain. Like `jwks` above,
    /// this is operator-configured trust basis: keys here are accepted
    /// only for entity ids also listed in `trusted_trust_mark_issuers`.
    #[serde(default)]
    pub trust_mark_issuer_keys: Vec<TrustMarkIssuerKey>,
    #[serde(default)]
    pub allowed_redirect_hosts: Vec<String>,
}

/// Operator-configured JWKS for one external trust-mark issuer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustMarkIssuerKey {
    pub entity_id: String,
    pub jwks: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustMark {
    /// OpenID Federation 1.0 Final §3.1.2 outer `trust_mark_type`: MUST
    /// equal the `trust_mark_type` claim inside the signed JWT.
    #[serde(rename = "trust_mark_type")]
    pub trust_mark_type: String,
    /// OpenID Federation 1.0 Final §3.1.2 outer `trust_mark`: the signed
    /// trust-mark JWT. The structural [`validate_trust_chain`] validator
    /// reads its `iss` claim unverified for issuer-membership policy but
    /// never verifies the signature;
    /// [`validate_signed_trust_chain`] verifies it against chain-bound
    /// issuer keys.
    pub trust_mark: String,
}

#[derive(Default, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openid_provider: Option<OpenIdProviderMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openid_relying_party: Option<OpenIdRelyingPartyMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdProviderMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdRelyingPartyMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntityStatement {
    pub iss: String,
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(default)]
    pub authority_hints: Vec<String>,
    #[serde(default)]
    pub metadata: Option<FederationMetadata>,
    #[serde(default)]
    pub trust_marks: Vec<TrustMark>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<serde_json::Value>,
    /// Subordinate metadata policy by entity type, parameter and operator.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_policy"
    )]
    pub metadata_policy: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metadata_policy_crit: Vec<String>,
}

fn deserialize_policy<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustChainValidation {
    pub subject: String,
    pub trust_anchor: String,
    pub issuers: Vec<String>,
    pub trust_marks: Vec<String>,
    pub automatic_client_trust: bool,
    #[serde(default)]
    pub effective_openid_relying_party: Option<OpenIdRelyingPartyMetadata>,
}
