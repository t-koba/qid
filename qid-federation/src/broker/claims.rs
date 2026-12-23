use qid_core::error::QidError;
use std::collections::BTreeMap;

use super::error::broker_error;
use super::types::{ExternalIdentityClaims, InboundIdentityProvider};

/// Require the non-empty string subject used to bind an inbound identity.
pub(crate) fn extract_oidc_subject(
    source: &serde_json::Value,
    context: &str,
) -> Result<String, QidError> {
    match source.get("sub").and_then(|value| value.as_str()) {
        Some(subject) if !subject.is_empty() => Ok(subject.to_string()),
        _ => Err(QidError::BadRequest {
            message: format!("OIDC {context} subject (sub) must be a non-empty string"),
        }),
    }
}
pub fn normalize_enterprise_claims(
    provider: &InboundIdentityProvider,
    external: &ExternalIdentityClaims,
) -> Result<BTreeMap<String, serde_json::Value>, QidError> {
    let mut normalized = BTreeMap::from([
        (
            "issuer".to_string(),
            serde_json::Value::String(external.issuer.clone()),
        ),
        (
            "external_subject".to_string(),
            serde_json::Value::String(external.subject.clone()),
        ),
        (
            "provider_id".to_string(),
            serde_json::Value::String(provider.id.clone()),
        ),
    ]);
    for mapping in &provider.claim_mappings {
        match external.claims.get(&mapping.source) {
            Some(value) => {
                normalized.insert(mapping.target.clone(), value.clone());
            }
            None if mapping.required => {
                return Err(broker_error(
                    "required_claim_missing",
                    "Required external claim is missing",
                ));
            }
            None => {}
        }
    }
    Ok(normalized)
}
