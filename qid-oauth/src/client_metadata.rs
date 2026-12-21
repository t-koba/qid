//! Public authorization-code profile of
//! [Client ID Metadata Document draft 03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03).
//! Use [`validate_public_code_client`] offline or [`MetadataSource::fetch`] for
//! explicitly configured HTTPS retrieval. Neither establishes trust, registers
//! a client or enables an endpoint.

mod resolver;
#[cfg(any(test, feature = "test-utils"))]
pub use resolver::with_document;
pub use resolver::{CODE_PREFIX, ResolutionError, resolve, supported};
mod transport;
pub use transport::MetadataSource;

use std::collections::BTreeSet;

use qid_core::{
    oauth::{cimd, validate_redirect_uri},
    web::parse_strict_json_value,
};
use serde_json::Value;

/// Exact identifiers for a public client. The only selected grant, response
/// and token authentication method are `authorization_code`, `code` and `none`.
pub struct PublicCodeClient {
    pub client_id: String,
    pub redirect_uris: BTreeSet<String>,
}

/// Redacted discovery failures (CIMD draft 03 §6.1). Only `Transient`
/// permits a later retry; this module neither retries nor invalidates grants.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MetadataError {
    /// Network failure or timeout (including interrupted body reads),
    /// HTTP 408, 429 or 5xx. No conclusion about the document's identity.
    #[error("temporary client metadata retrieval failure")]
    Transient,
    /// Terminal: local policy, caller or fetch URL mismatch, redirects,
    /// other non-200 responses, malformed documents or profile violations.
    #[error("invalid public client metadata")]
    Invalid,
    /// Terminal: the document asserts a different client ID. Kept separate
    /// so a refresh handler can invalidate grants on identity change.
    #[error("client metadata identifier mismatch")]
    ClientIdMismatch,
}

use MetadataError::Invalid;

/// Match the requested identifier, actual fetch URL and document `client_id`
/// byte for byte. Supply the original strings, not reserialized URLs.
/// Omitted grant and response lists use RFC 7591 defaults; omitted token
/// authentication defaults to `none`. An optional `jwks_uri` must be HTTPS;
/// it is never fetched or imported. Inline keys are rejected.
/// The caller owns retrieval safety, response limits and freshness.
pub fn validate_public_code_client(
    client_id: &str,
    fetch_url: &str,
    body: &[u8],
) -> Result<PublicCodeClient, MetadataError> {
    if client_id != fetch_url || cimd::identifier(client_id).is_none() {
        return Err(Invalid);
    }
    let doc = parse_strict_json_value(body).map_err(|_| Invalid)?;
    let fields = doc.as_object().ok_or(Invalid)?;
    if nonempty(&doc["client_id"])? != client_id {
        return Err(MetadataError::ClientIdMismatch);
    }
    if fields
        .get("jwks_uri")
        .is_some_and(|v| v.as_str().and_then(cimd::parse_https).is_none())
        || fields
            .keys()
            .any(|key| key.starts_with("client_secret") || matches!(key.as_str(), "jwks" | "jwk"))
    {
        return Err(Invalid);
    }
    for (field, required) in [
        ("grant_types", "authorization_code"),
        ("response_types", "code"),
    ] {
        if let Some(value) = fields.get(field)
            && !strings(value)?.contains(&required)
        {
            return Err(Invalid);
        }
    }
    let method = fields
        .get("token_endpoint_auth_method")
        .map(nonempty)
        .transpose()?;
    if let Some(value) = fields.get("token_endpoint_auth_methods_supported") {
        let methods = strings(value)?;
        if !methods.contains(&"none")
            || method.is_some_and(|m| !methods.contains(&m))
            || methods.iter().any(|m| m.starts_with("client_secret"))
        {
            return Err(Invalid);
        }
    } else if method.unwrap_or("none") != "none" {
        return Err(Invalid);
    }
    let mut redirect_uris = BTreeSet::new();
    for uri in strings(&doc["redirect_uris"])? {
        validate_redirect_uri(uri).map_err(|_| Invalid)?;
        redirect_uris.insert(uri.to_owned());
    }
    if redirect_uris.is_empty() {
        return Err(Invalid);
    }
    Ok(PublicCodeClient {
        client_id: client_id.to_owned(),
        redirect_uris,
    })
}

fn nonempty(value: &Value) -> Result<&str, MetadataError> {
    value
        .as_str()
        .filter(|s| !s.is_empty() && s.trim() == *s && !s.contains(char::is_control))
        .ok_or(Invalid)
}

fn strings(value: &Value) -> Result<Vec<&str>, MetadataError> {
    value
        .as_array()
        .ok_or(Invalid)?
        .iter()
        .map(nonempty)
        .collect()
}

#[cfg(test)]
#[path = "client_metadata/tests.rs"]
mod tests;
