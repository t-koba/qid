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
    session_is_active,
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
    merge_request_object, realm_requires_pushed_authorization_request,
    realm_requires_signed_request_object,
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

/// Merge a `claims` document: absent takes it, equal keeps it, else fail.
fn merge_claims_param(target: &mut Option<String>, source: Option<String>) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    match target.as_deref() {
        None => *target = Some(source),
        Some(current) if !claims_documents_conflict(current, &source) => {}
        Some(_) => {
            return Err(bad_request("claims conflicts with request_uri payload"));
        }
    }
    Ok(())
}

/// Merge a `max_age` value: absent takes it, equal keeps it, else fail.
fn merge_max_age_param(target: &mut Option<u64>, source: Option<u64>) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    if target.is_none_or(|existing| existing == source) {
        *target = Some(source);
        Ok(())
    } else {
        Err(bad_request("max_age conflicts with request_uri payload"))
    }
}

fn merge_par_parameters(
    merged: &mut AuthorizeParameters,
    par_params: AuthorizeRequest,
    par_client_id: &str,
) -> QidResult<()> {
    merge_authorize_param(&mut merged.client_id, par_params.client_id, "client_id")?;
    merge_authorize_param(
        &mut merged.response_type,
        par_params.response_type,
        "response_type",
    )?;
    merge_authorize_param(
        &mut merged.redirect_uri,
        par_params.redirect_uri,
        "redirect_uri",
    )?;
    merge_optional_authorize_param(&mut merged.scope, par_params.scope, "scope")?;
    merge_optional_authorize_param(&mut merged.state, par_params.state, "state")?;
    merge_optional_authorize_param(
        &mut merged.response_mode,
        par_params.response_mode,
        "response_mode",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge,
        par_params.code_challenge,
        "code_challenge",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge_method,
        par_params.code_challenge_method,
        "code_challenge_method",
    )?;
    merge_optional_authorize_param(&mut merged.resource, par_params.resource, "resource")?;
    merge_optional_authorize_param(
        &mut merged.authorization_details,
        par_params.authorization_details,
        "authorization_details",
    )?;
    merge_optional_authorize_param(&mut merged.nonce, par_params.nonce, "nonce")?;
    merge_optional_authorize_param(&mut merged.prompt, par_params.prompt, "prompt")?;
    merge_optional_authorize_param(&mut merged.acr_values, par_params.acr_values, "acr_values")?;
    merge_claims_param(&mut merged.claims, par_params.claims)?;
    merge_max_age_param(&mut merged.max_age, par_params.max_age)?;
    merge_optional_authorize_param(&mut merged.dpop_jkt, par_params.dpop_jkt, "dpop_jkt")?;

    if merged.client_id != par_client_id {
        return Err(unauthorized("request_uri client mismatch"));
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

fn merge_authorize_param(target: &mut String, source: Option<String>, name: &str) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    if target.is_empty() {
        *target = source;
        return Ok(());
    }
    if target != &source {
        return Err(bad_request(format!(
            "{name} conflicts with request_uri payload"
        )));
    }
    Ok(())
}

fn merge_optional_authorize_param<T: PartialEq>(
    target: &mut Option<T>,
    source: Option<T>,
    name: &str,
) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    match target {
        Some(current) if current != &source => Err(bad_request(format!(
            "{name} conflicts with request_uri payload"
        ))),
        Some(_) => Ok(()),
        None => {
            *target = Some(source);
            Ok(())
        }
    }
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
mod request;
mod response;
pub use authorize::{authorize_get, authorize_post};
use client::*;
use code::*;
use request::*;
use response::*;
