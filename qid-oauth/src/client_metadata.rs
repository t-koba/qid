//! Public authorization-code profile of
//! [Client ID Metadata Document draft 03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03).
//! Use [`validate_public_code_client`] offline or [`MetadataSource::fetch`] for
//! explicitly configured HTTPS retrieval. Neither establishes trust, registers
//! a client or enables an endpoint.

mod transport;
pub use transport::MetadataSource;

use std::collections::BTreeSet;

use qid_core::{
    oauth::validate_redirect_uri, util::has_valid_percent_escapes, web::parse_strict_json_value,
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
    if client_id != fetch_url || !valid_identifier(client_id) {
        return Err(Invalid);
    }
    let doc = parse_strict_json_value(body).map_err(|_| Invalid)?;
    let fields = doc.as_object().ok_or(Invalid)?;
    if nonempty(&doc["client_id"])? != client_id {
        return Err(MetadataError::ClientIdMismatch);
    }
    if fields
        .get("jwks_uri")
        .is_some_and(|v| v.as_str().and_then(https_path).is_none())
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

fn valid_identifier(id: &str) -> bool {
    let Some(path) = https_path(id) else {
        return false;
    };
    !path.is_empty()
        && !path.split('/').any(|s| {
            matches!(
                s.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        })
}

// Return the original path before WHATWG parsing can erase dot segments.
fn https_path(uri: &str) -> Option<&str> {
    let base = uri.split_once('?').map_or(uri, |(base, _)| base);
    let (scheme, rest) = base.split_once("://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    (scheme.eq_ignore_ascii_case("https")
        && !authority.is_empty()
        && !authority.contains('@')
        && !authority.ends_with(':')
        // RFC 3986 reserves raw brackets for IP literals in the authority.
        && !uri[scheme.len() + 3 + authority.len()..].contains(['[', ']'])
        && uri.is_ascii()
        && has_valid_percent_escapes(uri)
        && !uri
            .bytes()
            .any(|b| !b.is_ascii_graphic() || b"#<>\"{}|\\^`".contains(&b))
        && url::Url::parse(uri).is_ok())
    .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "https://RP.example:443/client?path=/../";
    const CALLBACK: &str = "https://RP.example:443/%63b";

    fn document(id: &str) -> Value {
        json!({"client_id":id,"redirect_uris":[CALLBACK]})
    }

    #[test]
    fn exact_binding_and_defaults() -> Result<(), MetadataError> {
        let body = document(ID).to_string();
        let client = validate_public_code_client(ID, ID, body.as_bytes())?;
        assert_eq!(client.client_id, ID);
        assert_eq!(client.redirect_uris, BTreeSet::from([CALLBACK.to_owned()]));
        let other = "https://rp.example/client?path=/../";
        assert_eq!(
            validate_public_code_client(ID, other, body.as_bytes()).err(),
            Some(Invalid)
        );
        assert_eq!(
            validate_public_code_client(other, other, body.as_bytes()).err(),
            Some(MetadataError::ClientIdMismatch)
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_identifiers_even_when_equal() {
        for id in [
            "http://rp.example/id",
            "https://rp.example",
            "https://rp.example/?id",
            "https:///rp.example/id",
            "https://@rp.example/id",
            "https://user@rp.example/id",
            "https://rp.example/id#",
            "https://rp.example/./id",
            "https://rp.example/a/.%2E/id",
            "https://rp.example/%2e/id",
            "https://rp.example/%zz",
            "https://rp.example/id[0]",
            "https://rp.example/i d",
            "https://rp.example:99999/id",
        ] {
            assert!(
                validate_public_code_client(id, id, document(id).to_string().as_bytes()).is_err()
            );
        }
    }

    #[test]
    fn selects_only_public_code() {
        let mut doc = document(ID);
        doc["grant_types"] = json!(["refresh_token", "authorization_code"]);
        doc["response_types"] = json!(["code", "token"]);
        doc["token_endpoint_auth_methods_supported"] = json!(["none", "private_key_jwt"]);
        let accepts =
            |doc: &Value| validate_public_code_client(ID, ID, doc.to_string().as_bytes()).is_ok();
        assert!(accepts(&doc));
        doc["jwks_uri"] = json!("https://client.example.com");
        assert!(accepts(&doc));
        doc["jwks_uri"] = json!("https://client.example.com/jwks.json");
        assert!(accepts(&doc));
        doc["token_endpoint_auth_method"] = json!("none");
        assert!(accepts(&doc));
        for (field, value) in [
            ("grant_types", json!(["refresh_token"])),
            ("response_types", json!(["code token"])),
            ("response_types", json!(["code", null])),
            ("redirect_uris", json!([])),
            (
                "redirect_uris",
                json!([CALLBACK, "https://rp.example/cb?code=x"]),
            ),
            ("token_endpoint_auth_method", json!("tls_client_auth")),
            (
                "token_endpoint_auth_methods_supported",
                json!(["none", "client_secret_basic"]),
            ),
            ("client_secret", json!(null)),
            (
                "token_endpoint_auth_methods_supported",
                json!(["private_key_jwt"]),
            ),
            ("jwks_uri", json!("http://client.example.com/keys")),
            ("jwks_uri", json!("https://user@client.example.com/keys")),
            ("jwks_uri", json!("https://client.example.com/%zz")),
            ("jwk", json!({})),
            ("jwks", json!({})),
        ] {
            let mut bad = doc.clone();
            bad[field] = value;
            assert_eq!(
                validate_public_code_client(ID, ID, bad.to_string().as_bytes()).err(),
                Some(Invalid),
                "{field}"
            );
        }
        for field in doc.as_object().into_iter().flat_map(|o| o.keys()) {
            let mut bad = doc.clone();
            bad[field] = Value::Null;
            assert_eq!(
                validate_public_code_client(ID, ID, bad.to_string().as_bytes()).err(),
                Some(Invalid),
                "{field}"
            );
        }
    }

    #[test]
    fn rejects_nested_duplicates_without_exposing_input() {
        let body = format!(
            r#"{{"client_id":"{ID}","redirect_uris":["{CALLBACK}"],"extra":{{"x":1,"x":2}}}}"#
        );
        let Err(error) = validate_public_code_client(ID, ID, body.as_bytes()) else {
            panic!()
        };
        assert_eq!(error.to_string(), "invalid public client metadata");
    }
}
