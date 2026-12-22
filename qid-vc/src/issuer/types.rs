use super::*;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialRequest {
    #[serde(default)]
    pub credential_configuration_id: Option<String>,
    #[serde(default)]
    pub format: Option<CredentialFormat>,
    #[serde(default)]
    pub claims: Vec<String>,
    #[serde(default)]
    pub selectively_disclosed_claims: Vec<String>,
    #[serde(default)]
    pub lifetime_seconds: Option<u64>,
    #[serde(default)]
    pub status_list_uri: Option<String>,
    #[serde(default)]
    pub holder_jwk: Option<Jwk>,
    #[serde(default)]
    pub proof: Option<CredentialProof>,
    #[serde(default)]
    pub proofs: Option<CredentialProofs>,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialProof {
    pub jwt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialProofs {
    #[serde(default)]
    pub jwt: Vec<String>,
}

/// The deliberately small OID4VCI 1.0 request subset supported by qid.
/// `claims` is a qid-specific extension; unsupported standard parameters such
/// as credential response encryption are rejected rather than ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtVcJsonCredentialRequest {
    pub credential_configuration_id: String,
    #[serde(default)]
    pub claims: Vec<String>,
    pub proofs: CredentialProofs,
}

/// OID4VCI request subset for the opt-in `dc+sd-jwt` profile: the
/// configuration id selects the credential and exactly one `proofs.jwt`
/// carries holder binding. The credential always includes each available
/// supported `sub`, `email` and `name`; any `claims` member or other
/// unsupported field is rejected fail-closed via `deny_unknown_fields`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DcSdJwtCredentialRequest {
    pub credential_configuration_id: String,
    pub proofs: CredentialProofs,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdJwtCredential {
    pub issuer: String,
    pub subject: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub visible_claims: BTreeMap<String, Value>,
    pub disclosures: Vec<SdJwtDisclosure>,
    pub status: CredentialStatus,
    #[serde(default)]
    pub holder_binding: Option<CredentialHolderBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdJwtDisclosure {
    pub claim_name: String,
    pub claim_value_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialHolderBinding {
    pub method: String,
    pub jwk_thumbprint: String,
    pub alg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialResponse {
    pub format: CredentialFormat,
    /// Issuer-signed JWT containing the credential payload in the `vc` claim.
    pub credential: String,
    /// Hidden claims with their disclosure salts, delivered only to the
    /// holder. The credential itself carries commitments alone.
    #[serde(default)]
    pub disclosures: Vec<CredentialDisclosure>,
}

/// One hidden claim as delivered to the holder at issuance. The holder stores
/// these alongside the credential and reveals them per claim at presentation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CredentialDisclosure {
    pub claim_name: String,
    pub claim_value: Value,
    pub salt: String,
}
