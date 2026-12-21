//! OpenID4VP 1.0 DCQL request-object builder for qid-issued `dc+sd-jwt`.
//!
//! Pure builder: takes caller trust (VCT, `x509_san_dns` client id,
//! response URI, state, nonce, client metadata, `iat`/`exp`, `x5c` chain)
//! plus a [`Signer`] and emits a signed `oauth-authz-req+jwt` request
//! object. No HTTP, config, storage, replay or state handling.

use qid_core::{
    error::{QidError, QidResult},
    jwt::{Audience, JwtClaims, Signer},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use url::Url;

use crate::SUPPORTED_VC_ISSUER_SIGNING_ALGS;

/// Request-object `typ` for OpenID4VP 1.0 JAR.
pub const OID4VP_REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
/// Fixed audience for OpenID4VP wallet invocation.
pub const OID4VP_SELF_ISSUED_AUDIENCE: &str = "https://self-issued.me/v2";
/// Required client-id prefix for the `x5c` DNS-bound verifier.
pub const OID4VP_CLIENT_ID_PREFIX: &str = "x509_san_dns:";
/// `dc+sd-jwt` credential format requested from the wallet.
pub const OID4VP_DC_SD_JWT_FORMAT: &str = "dc+sd-jwt";
/// DCQL credential id for qid's single-credential request/response
/// round-trip. The request query advertises this id and a final-profile
/// `direct_post` response must return exactly one `vp_token` entry under
/// it; anything else fails closed.
pub const OID4VP_DCQL_CREDENTIAL_ID: &str = "qid_identity";
/// Claim names this qid-issued VCT supports.
pub const SUPPORTED_OID4VP_CLAIM_NAMES: [&str; 3] = ["sub", "email", "name"];

/// DCQL query for one `dc+sd-jwt` credential.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcqlQuery {
    pub credentials: Vec<DcqlCredential>,
}

/// One requested credential inside a DCQL query.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcqlCredential {
    pub id: String,
    pub format: String,
    pub meta: DcqlMeta,
    pub require_cryptographic_holder_binding: bool,
    pub claims: Vec<DcqlClaim>,
}

/// Credential metadata binding the query to the caller's VCT.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcqlMeta {
    pub vct_values: Vec<String>,
}

/// One requested claim path (id mirrors the claim name).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DcqlClaim {
    pub id: String,
    pub path: Vec<String>,
}

/// Inputs for [`build_oid4vp_request_object`]. Lifetimes and `iat`/`exp`
/// stay caller-supplied: no deployment TTLs are hard-coded here.
pub struct Oid4VpRequestParams<'a> {
    pub vct: &'a str,
    pub client_id: &'a str,
    pub response_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    pub client_metadata: serde_json::Value,
    pub requested_claims: &'a [String],
    pub iat: u64,
    pub exp: u64,
    pub x5c: &'a [String],
}

fn bad_request(message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

fn require_non_empty(name: &str, value: &str) -> QidResult<()> {
    if value.trim().is_empty() {
        return Err(bad_request(format!("OID4VP {name} is malformed")));
    }
    if value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request(format!("OID4VP {name} is malformed")));
    }
    Ok(())
}

fn is_supported_claim(name: &str) -> bool {
    SUPPORTED_OID4VP_CLAIM_NAMES.contains(&name)
}

/// Build the DCQL query: one `dc+sd-jwt` credential for `vct`, holder
/// binding required, with exactly the requested `sub`/`email`/`name` paths
/// in caller order. No claim is added implicitly.
pub fn build_dcql_query(vct: &str, requested_claims: &[String]) -> QidResult<DcqlQuery> {
    require_non_empty("vct", vct)?;
    if requested_claims.is_empty() || requested_claims.len() > SUPPORTED_OID4VP_CLAIM_NAMES.len() {
        return Err(bad_request("OID4VP requested claims are malformed"));
    }
    let mut seen = HashSet::new();
    for name in requested_claims {
        if !is_supported_claim(name) {
            return Err(bad_request("OID4VP requested claims are malformed"));
        }
        if !seen.insert(name.as_str()) {
            return Err(bad_request("OID4VP requested claims are malformed"));
        }
    }
    Ok(DcqlQuery {
        credentials: vec![DcqlCredential {
            id: OID4VP_DCQL_CREDENTIAL_ID.to_string(),
            format: OID4VP_DC_SD_JWT_FORMAT.to_string(),
            meta: DcqlMeta {
                vct_values: vec![vct.to_string()],
            },
            require_cryptographic_holder_binding: true,
            claims: requested_claims
                .iter()
                .map(|name| DcqlClaim {
                    id: name.clone(),
                    path: vec![name.clone()],
                })
                .collect(),
        }],
    })
}

fn validate_dns_name(domain: &str) -> QidResult<()> {
    if domain.is_empty() || domain.len() > 253 || !domain.is_ascii() {
        return Err(bad_request("OID4VP client_id is malformed"));
    }
    if domain
        .bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'?' | b'#' | b'@' | b':'))
    {
        return Err(bad_request("OID4VP client_id is malformed"));
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err(bad_request("OID4VP client_id is malformed"));
    }
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(bad_request("OID4VP client_id is malformed"));
    }
    let url = Url::parse(&format!("https://{domain}"))
        .map_err(|_| bad_request("OID4VP client_id is malformed"))?;
    if url
        .host_str()
        .is_none_or(|h| !h.eq_ignore_ascii_case(domain))
    {
        return Err(bad_request("OID4VP client_id is malformed"));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(bad_request("OID4VP client_id is malformed"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(bad_request("OID4VP client_id is malformed"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(bad_request("OID4VP client_id is malformed"));
        }
    }
    Ok(())
}

fn validate_client_id(client_id: &str) -> QidResult<&str> {
    let Some(domain) = client_id.strip_prefix(OID4VP_CLIENT_ID_PREFIX) else {
        return Err(bad_request("OID4VP client_id is malformed"));
    };
    validate_dns_name(domain)?;
    Ok(domain)
}

fn validate_response_uri(response_uri: &str, client_domain: &str) -> QidResult<()> {
    let url =
        Url::parse(response_uri).map_err(|_| bad_request("OID4VP response_uri is malformed"))?;
    if url.scheme() != "https"
        || url
            .host_str()
            .is_none_or(|host| !host.eq_ignore_ascii_case(client_domain))
    {
        return Err(bad_request("OID4VP response_uri is malformed"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(bad_request("OID4VP response_uri is malformed"));
    }
    if url.fragment().is_some() {
        return Err(bad_request("OID4VP response_uri is malformed"));
    }
    Ok(())
}

fn validate_x5c(x5c: &[String]) -> QidResult<()> {
    qid_crypto::jwt::validate_x5c_header(x5c)
        .map_err(|_| bad_request("OID4VP x5c chain is malformed"))
}

fn validate_alg_values(value: &serde_json::Value) -> QidResult<()> {
    let arr = value
        .as_array()
        .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?;
    if arr.is_empty() {
        return Err(bad_request("OID4VP client_metadata is malformed"));
    }
    for entry in arr {
        let alg = entry
            .as_str()
            .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?;
        if !SUPPORTED_VC_ISSUER_SIGNING_ALGS.contains(&alg) {
            return Err(bad_request("OID4VP client_metadata is malformed"));
        }
    }
    Ok(())
}

/// Validate `client_metadata` and return the value to advertise: only
/// `dc+sd-jwt` is emitted, other top-level extension fields are kept.
fn validate_client_metadata(metadata: &serde_json::Value) -> QidResult<serde_json::Value> {
    let obj = metadata
        .as_object()
        .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?;
    let formats = obj
        .get("vp_formats_supported")
        .and_then(|v| v.as_object())
        .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?;
    let dc = formats
        .get(OID4VP_DC_SD_JWT_FORMAT)
        .and_then(|v| v.as_object())
        .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?;
    validate_alg_values(
        dc.get("sd-jwt_alg_values")
            .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?,
    )?;
    validate_alg_values(
        dc.get("kb-jwt_alg_values")
            .ok_or_else(|| bad_request("OID4VP client_metadata is malformed"))?,
    )?;
    let mut filtered = obj.clone();
    let mut kept = serde_json::Map::new();
    if let Some(dc_value) = formats.get(OID4VP_DC_SD_JWT_FORMAT) {
        kept.insert(OID4VP_DC_SD_JWT_FORMAT.to_string(), dc_value.clone());
    }
    filtered.insert(
        "vp_formats_supported".to_string(),
        serde_json::Value::Object(kept),
    );
    Ok(serde_json::Value::Object(filtered))
}

/// Build and sign an OpenID4VP 1.0 request object.
///
/// Claims: `iss` = `client_id`, `aud` fixed, `response_type` = `vp_token`,
/// `response_mode` = `direct_post`, plus caller `response_uri`, `state`,
/// `nonce`, `dcql_query`, `client_metadata`, `iat`/`exp` and a fresh `jti`.
/// The JOSE header carries `typ=oauth-authz-req+jwt`, the signer's
/// `alg`/`kid`, and the caller `x5c` chain.
pub fn build_oid4vp_request_object(
    signer: &dyn Signer,
    params: &Oid4VpRequestParams<'_>,
) -> QidResult<String> {
    require_non_empty("vct", params.vct)?;
    let client_domain = validate_client_id(params.client_id)?;
    validate_response_uri(params.response_uri, client_domain)?;
    require_non_empty("state", params.state)?;
    require_non_empty("nonce", params.nonce)?;
    let client_metadata = validate_client_metadata(&params.client_metadata)?;
    if params.exp <= params.iat {
        return Err(bad_request("OID4VP exp is malformed"));
    }
    validate_x5c(params.x5c)?;
    let dcql = build_dcql_query(params.vct, params.requested_claims)?;
    let mut extra = HashMap::new();
    extra.insert(
        "client_id".to_string(),
        serde_json::Value::String(params.client_id.to_string()),
    );
    extra.insert(
        "response_type".to_string(),
        serde_json::Value::String("vp_token".to_string()),
    );
    extra.insert(
        "response_mode".to_string(),
        serde_json::Value::String("direct_post".to_string()),
    );
    extra.insert(
        "response_uri".to_string(),
        serde_json::Value::String(params.response_uri.to_string()),
    );
    extra.insert(
        "nonce".to_string(),
        serde_json::Value::String(params.nonce.to_string()),
    );
    extra.insert(
        "state".to_string(),
        serde_json::Value::String(params.state.to_string()),
    );
    extra.insert(
        "dcql_query".to_string(),
        serde_json::to_value(&dcql)
            .map_err(|e| bad_request(format!("OID4VP dcql is malformed: {e}")))?,
    );
    extra.insert("client_metadata".to_string(), client_metadata);
    let exp = usize::try_from(params.exp).map_err(|_| bad_request("OID4VP exp is malformed"))?;
    let iat = usize::try_from(params.iat).map_err(|_| bad_request("OID4VP iat is malformed"))?;
    let claims = JwtClaims {
        iss: Some(params.client_id.to_string()),
        sub: None,
        aud: Some(Audience::single(OID4VP_SELF_ISSUED_AUDIENCE)),
        exp: Some(exp),
        nbf: None,
        iat: Some(iat),
        jti: Some(ulid::Ulid::new().to_string()),
        extra,
    };
    signer
        .sign_with_typ_and_x5c(&claims, OID4VP_REQUEST_OBJECT_TYP, params.x5c)
        .map_err(|_| QidError::Internal {
            message: "OID4VP request signing failed".to_string(),
        })
}

#[cfg(test)]
#[path = "oid4vp/tests.rs"]
mod tests;
