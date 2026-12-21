//! OIDC RP Metadata Choices 1.0 (RP registration metadata).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RpMetadata {
    pub client_id: String,
    pub client_name: Option<String>,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub policy_uri: Option<String>,
    pub tos_uri: Option<String>,
    pub subject_type: Option<String>,
    pub id_token_signed_response_alg: Option<String>,
    pub userinfo_signed_response_alg: Option<String>,
    pub userinfo_encrypted_response_alg: Option<String>,
    pub userinfo_encrypted_response_enc: Option<String>,
    pub request_object_signing_alg: Option<String>,
    pub request_object_encryption_alg: Option<String>,
    pub request_object_encryption_enc: Option<String>,
    pub token_endpoint_auth_method: Option<String>,
    pub token_endpoint_auth_signing_alg: Option<String>,
    pub default_max_age: Option<u64>,
    pub require_auth_time: Option<bool>,
    pub default_acr_values: Vec<String>,
    pub initiate_login_uri: Option<String>,
    pub request_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    pub frontchannel_logout_uri: Option<String>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub backchannel_logout_uri: Option<String>,
    pub backchannel_logout_session_required: Option<bool>,
    pub sector_identifier_uri: Option<String>,
}

pub fn validate_rp_metadata(meta: &RpMetadata) -> Result<(), String> {
    if meta.client_id.is_empty() {
        return Err("client_id is required".to_string());
    }
    if let Some(ref subject_type) = meta.subject_type
        && subject_type != "public"
        && subject_type != "pairwise"
    {
        return Err("unsupported subject_type".to_string());
    }
    if let Some(ref uri) = meta.logo_uri
        && !uri.starts_with("https://")
    {
        return Err("logo_uri must use https".to_string());
    }
    if let Some(ref uri) = meta.client_uri
        && !uri.starts_with("https://")
    {
        return Err("client_uri must use https".to_string());
    }
    Ok(())
}

#[cfg(test)]
#[path = "rp_metadata/tests.rs"]
mod tests;
