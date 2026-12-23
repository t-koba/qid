//! Browser-bound, single-use transaction proofs for inbound federation callbacks.
//!
//! An orchestrator starts a transaction from the browser, forwards the issued
//! `state` proof to the external provider, and the provider returns it to a qid
//! callback together with its authorization code. qid spends the proof before
//! any token exchange, login planning, user creation, link storage or audit write.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use qid_core::{
    jwt::{Audience, JwtClaims},
    state::SharedState,
    util,
};
use qid_storage::prelude::*;
use rand::RngCore;
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc};

/// Browser cookie carrying the secret that binds a callback proof to one agent.
pub(crate) const COOKIE_NAME: &str = "__Host-qid-federation-tx";

const AUDIENCE: &str = "qid-federation-callback";
const JWT_TYP: &str = "qid-federation-tx+jwt";
const PURPOSE: &str = "qid-federation-callback-transaction";
const CACHE_NAMESPACE: &str = "federation-tx:";

const REALM_CLAIM: &str = "realm";
const PROVIDER_CLAIM: &str = "provider";
const VERIFIER_CLAIM: &str = "verifier";
const PURPOSE_CLAIM: &str = "purpose";
const SOCIAL_PROVIDER_CLAIM: &str = "social_provider";

#[derive(Debug, Deserialize)]
pub(crate) struct TransactionStartQuery {
    pub(crate) provider: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FederationTransaction {
    pub(crate) realm: String,
    pub(crate) provider: String,
}

#[derive(Debug)]
pub(crate) struct TransactionError(&'static str);

impl IntoResponse for TransactionError {
    fn into_response(self) -> Response {
        invalid_transaction(self.0)
    }
}

fn invalid_transaction(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"error": "invalid_transaction", "message": message})),
    )
        .into_response()
}

fn internal_error(message: &str) -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({"error": "transaction_error", "message": message})),
    )
        .into_response()
}

fn cache_key(realm: &str, jti: &str) -> String {
    format!("{CACHE_NAMESPACE}{realm}:{jti}")
}

/// Issue a browser-bound proof for an enabled inbound provider.
pub(crate) async fn start<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Query(query): Query<TransactionStartQuery>,
) -> Response {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "realm_not_found"})),
        )
            .into_response();
    };
    if !realm_config.protocols.federation.enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "federation_disabled"})),
        )
            .into_response();
    }
    if !realm_config
        .protocols
        .federation
        .inbound_providers
        .iter()
        .any(|provider| provider.id == query.provider && provider.enabled)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "provider_not_found"})),
        )
            .into_response();
    }

    let ttl = realm_config.protocols.federation.transaction_ttl_seconds;
    let mut secret_bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = util::base64_url_encode(&secret_bytes);
    let verifier = util::sha256_base64url(secret.as_bytes());
    let jti = ulid::Ulid::new().to_string();
    let now = util::now_seconds();
    let Some(expires_at) = now.checked_add(ttl) else {
        return internal_error("transaction proof expiry is not representable");
    };

    let mut extra = HashMap::new();
    extra.insert(REALM_CLAIM.to_string(), serde_json::json!(realm));
    extra.insert(
        PROVIDER_CLAIM.to_string(),
        serde_json::json!(query.provider),
    );
    extra.insert(VERIFIER_CLAIM.to_string(), serde_json::json!(verifier));
    extra.insert(PURPOSE_CLAIM.to_string(), serde_json::json!(PURPOSE));
    if let Some(social_provider) = realm_config
        .protocols
        .federation
        .inbound_providers
        .iter()
        .find(|provider| provider.id == query.provider)
        .and_then(|provider| provider.social_provider.as_deref())
    {
        extra.insert(
            SOCIAL_PROVIDER_CLAIM.to_string(),
            serde_json::json!(social_provider),
        );
    }
    let claims = JwtClaims {
        iss: Some(realm_config.issuer.clone()),
        sub: None,
        aud: Some(Audience::single(AUDIENCE)),
        exp: Some(expires_at as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(jti.clone()),
        extra,
    };
    let Ok(state_token) = state.signer.sign_with_typ(&claims, JWT_TYP) else {
        return internal_error("transaction proof signing failed");
    };

    if state
        .shared_cache
        .set(&cache_key(&realm, &jti), verifier.into_bytes(), ttl)
        .is_err()
    {
        return internal_error("transaction store unavailable");
    }

    let Ok(cookie) = HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={secret}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={ttl}"
    )) else {
        return internal_error("transaction cookie construction failed");
    };
    let mut response = (
        StatusCode::OK,
        Json(serde_json::json!({"state": state_token, "expires_in": ttl})),
    )
        .into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    response
}

fn string_claim<'a>(claims: &'a JwtClaims, name: &str) -> Result<&'a str, TransactionError> {
    claims
        .extra
        .get(name)
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .ok_or(TransactionError("incomplete transaction proof"))
}

/// Verify and spend a transaction proof before any callback identity effect.
///
/// `expected_provider` binds the proof to a path provider for social callbacks;
/// OIDC callbacks pass `None` and select the provider from the verified claim.
pub(crate) fn verify<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm: &str,
    state_token: Option<&str>,
    expected_provider: Option<&str>,
) -> Result<FederationTransaction, TransactionError> {
    let token = state_token
        .filter(|value| !value.trim().is_empty())
        .ok_or(TransactionError("missing transaction proof"))?;
    let decoded = state
        .signer
        .decode_with_aud(token, AUDIENCE)
        .map_err(|_| TransactionError("invalid transaction proof"))?;
    if decoded.header.typ.as_deref() != Some(JWT_TYP) {
        return Err(TransactionError("invalid transaction purpose"));
    }
    let claims = decoded.claims;
    if string_claim(&claims, PURPOSE_CLAIM)? != PURPOSE {
        return Err(TransactionError("invalid transaction purpose"));
    }

    let proof_realm = string_claim(&claims, REALM_CLAIM)?;
    if proof_realm != realm {
        return Err(TransactionError("transaction realm mismatch"));
    }
    let provider = string_claim(&claims, PROVIDER_CLAIM)?;
    // Social routes name the social provider in the path; the proof may carry
    // that name alongside the canonical provider id from the issuer query.
    let social_provider = claims
        .extra
        .get(SOCIAL_PROVIDER_CLAIM)
        .and_then(|value| value.as_str());
    // Canonical provider ids stay exact; aliases follow the case-insensitive
    // matching used by discovery and social callback routing.
    if expected_provider.is_some_and(|expected| {
        expected != provider
            && !social_provider.is_some_and(|alias| alias.eq_ignore_ascii_case(expected))
    }) {
        return Err(TransactionError("transaction provider mismatch"));
    }
    let verifier = string_claim(&claims, VERIFIER_CLAIM)?;
    let now = util::now_seconds();
    if claims.exp.is_none_or(|exp| exp as u64 <= now)
        || claims.iat.is_some_and(|iat| iat as u64 > now)
    {
        return Err(TransactionError("transaction proof expired"));
    }

    let cookie = qid_http::extract_cookie(headers, COOKIE_NAME)
        .ok_or(TransactionError("missing transaction cookie"))?;
    if !util::constant_time_eq(util::sha256_base64url(cookie.as_bytes()), verifier) {
        return Err(TransactionError("transaction cookie mismatch"));
    }

    let jti = claims
        .jti
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or(TransactionError("incomplete transaction proof"))?;
    match state.shared_cache.take(&cache_key(proof_realm, jti)) {
        Some(cached) if util::constant_time_eq(&cached, verifier.as_bytes()) => {
            Ok(FederationTransaction {
                realm: proof_realm.to_string(),
                provider: provider.to_string(),
            })
        }
        _ => Err(TransactionError("transaction proof replayed or expired")),
    }
}

pub(crate) fn routes<R: Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new().route("/federation/:realm/transaction/start", get(start::<R>))
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
