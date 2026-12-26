//! OIDC Provider core logic.

use base64::Engine;

use axum::{
    Extension, Form,
    extract::{Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    jwt::{Audience, JwtClaims},
    models::{AuthorizationCode, Client},
    pkce::valid_code_challenge,
    plan::RuntimeRealm,
    state::SharedState,
    tenant::RealmId,
};
use qid_http::{combined_cookie_header, parse_cookie};

use qid_session::{
    PasswordAttemptLimiter,
    auth::{Authenticator, PasswordPolicy},
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};

#[path = "../push.rs"]
pub(crate) mod push;

#[path = "request_object.rs"]
mod request_object;
#[cfg(test)]
use request_object::parse_request_object_payload;
use request_object::{
    realm_requires_pushed_authorization_request, realm_requires_signed_request_object,
    verify_request_object,
};
use std::collections::HashMap;
use std::sync::Arc;

use crate::{bad_request, not_found, unauthorized};

pub use qid_core::oauth::AuthorizeRequest;
use qid_core::util::html_escape;
use qid_oauth::client_metadata;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizeParameters {
    #[serde(default)]
    cimd: bool,
    client_id: String,
    response_type: String,
    redirect_uri: String,
    scope: Option<String>,
    state: Option<String>,
    response_mode: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    authorization_details: Option<serde_json::Value>,
    nonce: Option<String>,
    prompt: Option<String>,
    /// DPoP proof JWT (RFC 9449) extracted from the `DPoP` HTTP header on
    /// the original authorization request. It is used only as a best-effort
    /// source for the JARM `apv` hint; the proof is not validated here and
    /// no key binding to the later token request is asserted.
    #[serde(skip)]
    pub dpop_proof: Option<String>,
    #[serde(default)]
    dpop_apv: Option<String>,
    request_uri: Option<String>,
    max_age: Option<u64>,
    acr_values: Option<String>,
    claims: Option<String>,
    /// RFC 9449 section 10 key thumbprint bound to the code issued for this
    /// request. Direct authorize carries it as `dpop_jkt`; PAR may also
    /// derive it from a validated DPoP proof header.
    #[serde(default)]
    dpop_jkt: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
}

/// Unmet essential `/id_token/acr` requirement, if any (`value`/`values`).
fn unmet_essential_acr(claims_json: Option<&str>, session_acr: &str) -> Option<String> {
    let claims_value = serde_json::from_str::<serde_json::Value>(claims_json?).ok()?;
    let acr_claim = claims_value.pointer("/id_token/acr")?;
    let essential = acr_claim
        .get("essential")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    if !essential {
        return None;
    }
    let mut requested: Vec<&str> = Vec::new();
    if let Some(value) = acr_claim.get("value").and_then(|v| v.as_str()) {
        requested.push(value);
    }
    if let Some(values) = acr_claim.get("values").and_then(|v| v.as_array()) {
        requested.extend(values.iter().filter_map(|v| v.as_str()));
    }
    if !requested.is_empty() && !requested.contains(&session_acr) {
        return Some(format!(
            "essential acr claim requires {requested:?}, session ACR is {session_acr}"
        ));
    }
    None
}

/// Whether two `claims` parameter documents conflict. Compared semantically so
/// key order and whitespace do not cause false conflicts; unparseable inputs
/// fall back to a string comparison.
fn claims_documents_conflict(first: &str, second: &str) -> bool {
    match (
        qid_core::web::parse_strict_json_value(first.as_bytes()),
        qid_core::web::parse_strict_json_value(second.as_bytes()),
    ) {
        (Ok(a), Ok(b)) => a != b,
        _ => first != second,
    }
}

/// Outer parameters may repeat protected values, never supply missing ones.
/// `request` and `request_uri` are transport, not authorization parameters.
fn check_repetitions(outer: &AuthorizeRequest, protected: &AuthorizeRequest) -> QidResult<()> {
    macro_rules! check {
        ($($field:ident),+ $(,)?) => {$(
            if outer.$field.is_some() && outer.$field != protected.$field {
                return Err(bad_request(concat!(stringify!($field), " conflicts with protected request")));
            }
        )+};
    }
    check!(
        client_id,
        response_type,
        redirect_uri,
        scope,
        state,
        response_mode,
        code_challenge,
        code_challenge_method,
        resource,
        authorization_details,
        nonce,
        prompt,
        acr_values,
        max_age,
        dpop_jkt
    );
    if let Some(claims) = &outer.claims
        && protected
            .claims
            .as_deref()
            .is_none_or(|value| claims_documents_conflict(claims, value))
    {
        return Err(bad_request("claims conflicts with protected request"));
    }
    Ok(())
}

fn require_authorize_fields(req: &AuthorizeParameters) -> QidResult<()> {
    if req.client_id.is_empty() {
        return Err(bad_request("client_id required"));
    }
    if req.response_type.is_empty() {
        return Err(bad_request("response_type required"));
    }
    if req.redirect_uri.is_empty() {
        return Err(bad_request("redirect_uri required"));
    }
    Ok(())
}

impl AuthorizeParameters {
    fn explicit_scopes(&self) -> Option<Vec<String>> {
        self.scope
            .as_deref()
            .map(|s| s.split(' ').map(String::from).collect())
    }
}

#[cfg(test)]
mod tests;

mod authorize;
mod client;
mod code;
mod par;
pub use par::par_routes;
mod request;
mod response;
pub use authorize::{authorize_get, authorize_post};
use client::*;
use code::*;
use request::*;
use response::*;
