//! OID4VP verifier result bound to the initiating access-token identity.
//!
//! Initiation parks a `pending` record under the same `state` as the request
//! session with the session TTL; wallet `direct_post` atomically replaces that
//! exact record with verified requested claims or a sanitized `failed` marker
//! while consuming the session. The result TTL never exceeds the original
//! request `exp`. Reads are non-consuming (`get`), so authenticated polls may
//! retry safely until expiry, while concurrent wallet responses cannot
//! overwrite the first committed outcome. Raw presentations are never
//! stored here: only requested claim names and JSON values, or nothing on
//! failure. Cache writes are sanitized and fail closed without echoing the
//! state, claims or stored bytes.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    state::SharedState,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::oid4vp::SUPPORTED_OID4VP_CLAIM_NAMES;
use crate::oid4vp_session::require_valid_token;
use crate::{bearer_token, error_response, require_target_audience};

/// Stored verifier result bound to the initiating requester.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Oid4VpResult {
    pub realm_id: String,
    pub requester_client_id: String,
    pub requester_user_id: String,
    pub requested_claims: Vec<String>,
    pub exp: u64,
    pub status: Oid4VpResultStatus,
}

/// Result status: pending until the wallet responds, verified with only the
/// requested claims, or failed without any claim data.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "lowercase")]
#[serde(deny_unknown_fields)]
enum Oid4VpResultStatus {
    Pending,
    Verified {
        verified_claims: BTreeMap<String, Value>,
    },
    Failed,
}

impl std::fmt::Debug for Oid4VpResultStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => formatter.write_str("Pending"),
            Self::Verified { .. } => formatter.write_str("Verified([REDACTED])"),
            Self::Failed => formatter.write_str("Failed"),
        }
    }
}

/// Inputs for [`create_pending_oid4vp_result`]. Lifetimes and TTL stay
/// caller-supplied: no deployment TTL is hard-coded here.
pub(crate) struct NewOid4VpResult<'a> {
    pub realm_id: &'a str,
    pub requester_client_id: &'a str,
    pub requester_user_id: &'a str,
    pub requested_claims: &'a [String],
    pub exp: u64,
}

impl std::fmt::Debug for Oid4VpResult {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Oid4VpResult")
            .field("realm_id", &self.realm_id)
            .field("requester_client_id", &self.requester_client_id)
            .field("requester_user_id", &"[REDACTED]")
            .field("requested_claims", &self.requested_claims)
            .field("exp", &self.exp)
            .field("status", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn bad_request(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.to_string(),
    }
}

fn invalid_entry() -> QidError {
    QidError::Internal {
        message: "OID4VP result cache entry is invalid".to_string(),
    }
}

fn unavailable() -> QidError {
    QidError::NotFound {
        resource: "OID4VP verifier result".to_string(),
    }
}

fn require_stored_field(value: &str) -> QidResult<()> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request("OID4VP result request is malformed"));
    }
    Ok(())
}

fn require_requested_claims(requested: &[String]) -> QidResult<()> {
    if requested.is_empty() || requested.len() > SUPPORTED_OID4VP_CLAIM_NAMES.len() {
        return Err(bad_request("OID4VP result request is malformed"));
    }
    let mut seen = std::collections::HashSet::new();
    for name in requested {
        if !SUPPORTED_OID4VP_CLAIM_NAMES.contains(&name.as_str()) {
            return Err(bad_request("OID4VP result request is malformed"));
        }
        if !seen.insert(name.as_str()) {
            return Err(bad_request("OID4VP result request is malformed"));
        }
    }
    Ok(())
}

fn validate_verified_claims(
    verified: &BTreeMap<String, Value>,
    requested: &[String],
) -> QidResult<()> {
    if verified.is_empty() || verified.len() > requested.len() {
        return Err(bad_request("OID4VP result claims are malformed"));
    }
    for name in verified.keys() {
        if !SUPPORTED_OID4VP_CLAIM_NAMES.contains(&name.as_str()) {
            return Err(bad_request("OID4VP result claims are malformed"));
        }
        if !requested.iter().any(|wanted| wanted == name) {
            return Err(bad_request("OID4VP result claims are malformed"));
        }
    }
    Ok(())
}

fn validate_new_result(params: &NewOid4VpResult<'_>) -> QidResult<()> {
    require_stored_field(params.realm_id)?;
    if params.requester_client_id.is_empty() || params.requester_user_id.is_empty() {
        return Err(bad_request("OID4VP result request is malformed"));
    }
    if params.exp == 0 {
        return Err(bad_request("OID4VP result request is malformed"));
    }
    require_requested_claims(params.requested_claims)?;
    Ok(())
}

fn validate_stored_result(result: &Oid4VpResult) -> QidResult<()> {
    require_stored_field(&result.realm_id).map_err(|_| invalid_entry())?;
    if result.requester_client_id.is_empty() || result.requester_user_id.is_empty() {
        return Err(invalid_entry());
    }
    if result.exp == 0 {
        return Err(invalid_entry());
    }
    require_requested_claims(&result.requested_claims).map_err(|_| invalid_entry())?;
    if let Oid4VpResultStatus::Verified { verified_claims } = &result.status {
        validate_verified_claims(verified_claims, &result.requested_claims)
            .map_err(|_| invalid_entry())?;
    }
    Ok(())
}

/// Cache key for one verifier result.
///
/// Kept distinct from the session key so atomic finalization can replace the
/// result while consuming the session.
pub(crate) fn oid4vp_result_key(state: &str) -> String {
    format!("oid4vp:result:{}:{state}", state.len())
}

fn decode_result(bytes: &[u8]) -> QidResult<Oid4VpResult> {
    let result: Oid4VpResult = serde_json::from_slice(bytes).map_err(|_| invalid_entry())?;
    validate_stored_result(&result)?;
    Ok(result)
}

/// Park a `pending` result under `state` with `ttl_seconds`.
///
/// Uses `set_if_absent`: a collision fails closed rather than overwriting a
/// live result. Zero TTL is rejected before storing anything.
pub(crate) fn create_pending_oid4vp_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
    params: &NewOid4VpResult<'_>,
    ttl_seconds: u64,
) -> QidResult<()> {
    if ttl_seconds == 0 {
        return Err(bad_request("OID4VP result TTL is malformed"));
    }
    require_valid_token(state).map_err(|_| invalid_entry())?;
    validate_new_result(params)?;
    let bytes = pending_result_bytes(params)?;
    let inserted = cache
        .set_if_absent(&oid4vp_result_key(state), bytes, ttl_seconds)
        .map_err(|_| QidError::Internal {
            message: "OID4VP result storage is unavailable".to_string(),
        })?;
    if !inserted {
        return Err(QidError::Internal {
            message: "OID4VP result could not be created".to_string(),
        });
    }
    Ok(())
}

/// Non-consuming lookup of the result parked under `state`.
fn peek_oid4vp_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
) -> QidResult<Oid4VpResult> {
    require_valid_token(state)?;
    let Some(bytes) = cache.get(&oid4vp_result_key(state)) else {
        return Err(unavailable());
    };
    decode_result(&bytes).map_err(|_| unavailable())
}

/// Whether the result cache contains the exact pending record for a live
/// session. Request-object retrieval and wallet processing fail closed when
/// the result is missing, malformed, or already finalized.
pub(crate) fn has_pending_oid4vp_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
    session: &crate::oid4vp_session::Oid4VpSession,
) -> bool {
    if require_valid_token(state).is_err() {
        return false;
    }
    let params = NewOid4VpResult {
        realm_id: &session.realm_id,
        requester_client_id: &session.requester_client_id,
        requester_user_id: &session.requester_user_id,
        requested_claims: &session.requested_claims,
        exp: session.exp,
    };
    let Ok(expected) = pending_result_bytes(&params) else {
        return false;
    };
    cache
        .get(&oid4vp_result_key(state))
        .is_some_and(|stored| stored == expected)
}

fn pending_result_bytes(params: &NewOid4VpResult<'_>) -> QidResult<Vec<u8>> {
    let result = Oid4VpResult {
        realm_id: params.realm_id.to_string(),
        requester_client_id: params.requester_client_id.to_string(),
        requester_user_id: params.requester_user_id.to_string(),
        requested_claims: params.requested_claims.to_vec(),
        exp: params.exp,
        status: Oid4VpResultStatus::Pending,
    };
    serde_json::to_vec(&result).map_err(|_| invalid_entry())
}

fn verified_result_bytes(
    params: &NewOid4VpResult<'_>,
    verified_claims: BTreeMap<String, Value>,
) -> QidResult<Vec<u8>> {
    let result = Oid4VpResult {
        realm_id: params.realm_id.to_string(),
        requester_client_id: params.requester_client_id.to_string(),
        requester_user_id: params.requester_user_id.to_string(),
        requested_claims: params.requested_claims.to_vec(),
        exp: params.exp,
        status: Oid4VpResultStatus::Verified { verified_claims },
    };
    serde_json::to_vec(&result).map_err(|_| invalid_entry())
}

fn failed_result_bytes(params: &NewOid4VpResult<'_>) -> QidResult<Vec<u8>> {
    let result = Oid4VpResult {
        realm_id: params.realm_id.to_string(),
        requester_client_id: params.requester_client_id.to_string(),
        requester_user_id: params.requester_user_id.to_string(),
        requested_claims: params.requested_claims.to_vec(),
        exp: params.exp,
        status: Oid4VpResultStatus::Failed,
    };
    serde_json::to_vec(&result).map_err(|_| invalid_entry())
}

fn commit_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
    params: &NewOid4VpResult<'_>,
    replacement: Vec<u8>,
    ttl_seconds: u64,
) -> QidResult<bool> {
    if ttl_seconds == 0 {
        return Err(bad_request("OID4VP result TTL is malformed"));
    }
    require_valid_token(state).map_err(|_| invalid_entry())?;
    validate_new_result(params)?;
    let expected = pending_result_bytes(params)?;
    cache
        .take_and_replace_if_matches(
            &crate::oid4vp_session::oid4vp_session_key(state),
            &oid4vp_result_key(state),
            &expected,
            replacement,
            ttl_seconds,
        )
        .map_err(|_| QidError::Internal {
            message: "OID4VP result storage is unavailable".to_string(),
        })
}

/// Atomically finalize a pending result as verified while consuming the
/// session.
///
/// Succeeds only when the session is still live and the result still equals
/// the exact pending record. Returns `Ok(true)` on commit, `Ok(false)` when
/// there is no matching session or pending record (replay or expiry), and
/// `Err` on cache failure. A failure before replacement leaves both keys
/// retryable; a lost backend reply may instead mean the final result was
/// committed, in which case polling still retrieves it and replay cannot
/// overwrite it.
pub(crate) fn commit_verified_oid4vp_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
    params: &NewOid4VpResult<'_>,
    verified_claims: BTreeMap<String, Value>,
    ttl_seconds: u64,
) -> QidResult<bool> {
    validate_verified_claims(&verified_claims, params.requested_claims)?;
    let replacement = verified_result_bytes(params, verified_claims)?;
    commit_result(cache, state, params, replacement, ttl_seconds)
}

/// Atomically finalize a pending result as failed while consuming the
/// session. Same commit semantics as
/// [`commit_verified_oid4vp_result`], without any claim data.
pub(crate) fn commit_failed_oid4vp_result(
    cache: &dyn qid_core::cache::SharedCache,
    state: &str,
    params: &NewOid4VpResult<'_>,
    ttl_seconds: u64,
) -> QidResult<bool> {
    let replacement = failed_result_bytes(params)?;
    commit_result(cache, state, params, replacement, ttl_seconds)
}

/// Authenticated result poll: the initiating requester reads the pending or
/// final outcome for `state`. See the module documentation for the status
/// mapping.
pub(crate) async fn verifier_result_endpoint<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(state_param): Path<String>,
    headers: HeaderMap,
) -> Response {
    match serve_result(&state, &state_param, &headers).await {
        Ok(response) => no_store(response),
        Err(error) => no_store(error_response(error)),
    }
}

pub(crate) fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::PRAGMA,
        axum::http::HeaderValue::from_static("no-cache"),
    );
    response
}

async fn serve_result<R: Repository>(
    state: &Arc<SharedState<R>>,
    state_param: &str,
    headers: &HeaderMap,
) -> QidResult<Response> {
    let token = bearer_token(headers)?;
    let decoded = qid_oauth::endpoints::decode_access_token(state.as_ref(), token)
        .await
        .map_err(|_| QidError::Unauthorized {
            message: "invalid verifier result access token".to_string(),
        })?;
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid verifier result access token".to_string(),
        })?;
    let verifier = &realm_config.protocols.vc.verifier;
    if !verifier.enabled {
        return Err(unavailable());
    }
    let request_audience = verifier.request_audience.clone().unwrap_or_default();
    require_target_audience(Some(request_audience.as_str()), &decoded.aud).map_err(|_| {
        QidError::Unauthorized {
            message: "verifier result requires the configured request audience".to_string(),
        }
    })?;
    let htu = format!(
        "{}/vc/v1/verifier/result/{state_param}",
        state.plan.public_base_url.trim_end_matches('/')
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state.as_ref(),
        headers,
        &Method::GET,
        &htu,
        token,
        &decoded,
    )?;
    // Malformed tokens fail as malformed; everything else is a generic
    // unavailable so existence and requester binding stay hidden.
    let result =
        peek_oid4vp_result(state.shared_cache.as_ref(), state_param).map_err(
            |error| match &error {
                QidError::BadRequest { .. } => error,
                _ => unavailable(),
            },
        )?;
    if result.realm_id != decoded.realm_id
        || result.requester_client_id != decoded.client_id
        || result.requester_user_id != decoded.user_id
    {
        return Err(unavailable());
    }
    if result.requested_claims != verifier.requested_claims {
        return Err(unavailable());
    }
    if result.exp <= qid_core::util::now_seconds() {
        return Err(unavailable());
    }
    match result.status {
        Oid4VpResultStatus::Pending => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "status": "pending" })),
        )
            .into_response()),
        Oid4VpResultStatus::Verified { verified_claims } => Ok((
            StatusCode::OK,
            Json(serde_json::json!({ "verified_claims": verified_claims })),
        )
            .into_response()),
        Oid4VpResultStatus::Failed => Err(unavailable()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::cache::MemoryCache;

    fn params<'a>(requested: &'a [String]) -> NewOid4VpResult<'a> {
        NewOid4VpResult {
            realm_id: "verifier",
            requester_client_id: "verifier-client",
            requester_user_id: "verifier-user",
            requested_claims: requested,
            exp: qid_core::util::now_seconds() + 600,
        }
    }

    fn fresh_state(cache: &MemoryCache, requested: &[String]) -> String {
        let state = crate::oid4vp_session::create_oid4vp_session(
            cache,
            &crate::oid4vp_session::NewOid4VpSession {
                realm_id: "verifier",
                issuer: "https://id.example.com/realms/issuer",
                vct: "https://example.com/vct",
                client_id: "x509_san_dns:verifier.example.com",
                requester_client_id: "verifier-client",
                requester_user_id: "verifier-user",
                exp: qid_core::util::now_seconds() + 600,
                requested_claims: requested,
            },
            300,
            |state, nonce| Ok(format!("request.{state}.{nonce}")),
        )
        .unwrap()
        .state;
        create_pending_oid4vp_result(cache, &state, &params(requested), 300).unwrap();
        state
    }

    #[test]
    fn pending_is_retrievable_and_binding_is_checked() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        let state = fresh_state(&cache, &requested);
        let result = peek_oid4vp_result(&cache, &state).unwrap();
        assert_eq!(result.status, Oid4VpResultStatus::Pending);
        assert_eq!(result.requester_client_id, "verifier-client");
        let session = crate::oid4vp_session::peek_oid4vp_session(&cache, &state).unwrap();
        assert!(has_pending_oid4vp_result(&cache, &state, &session));
    }

    #[test]
    fn verified_commit_consumes_session_and_blocks_replay() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        let state = fresh_state(&cache, &requested);
        let session = crate::oid4vp_session::peek_oid4vp_session(&cache, &state).unwrap();
        assert!(has_pending_oid4vp_result(&cache, &state, &session));
        let mut claims = BTreeMap::new();
        claims.insert(
            "email".to_string(),
            Value::String("holder@example.com".to_string()),
        );
        assert!(
            commit_verified_oid4vp_result(&cache, &state, &params(&requested), claims.clone(), 60)
                .unwrap()
        );
        let stored = peek_oid4vp_result(&cache, &state).unwrap();
        assert_eq!(
            stored.status,
            Oid4VpResultStatus::Verified {
                verified_claims: claims
            }
        );
        assert!(
            crate::oid4vp_session::peek_oid4vp_session(&cache, &state).is_err(),
            "commit must consume the session"
        );
        assert!(!has_pending_oid4vp_result(&cache, &state, &session));
        // A replay with the same pending shape cannot overwrite the final.
        let mut replay = BTreeMap::new();
        replay.insert(
            "email".to_string(),
            Value::String("attacker@example.com".to_string()),
        );
        assert!(
            !commit_verified_oid4vp_result(&cache, &state, &params(&requested), replay, 60)
                .unwrap(),
            "replay must not overwrite a finalized result"
        );
        let kept = peek_oid4vp_result(&cache, &state).unwrap();
        assert_eq!(kept.status, stored.status);
    }

    #[test]
    fn unrequested_claims_fail_closed() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        let state = fresh_state(&cache, &requested);
        let mut claims = BTreeMap::new();
        claims.insert("name".to_string(), Value::String("Holder".to_string()));
        let error = commit_verified_oid4vp_result(&cache, &state, &params(&requested), claims, 60)
            .unwrap_err();
        assert_eq!(error.status_code(), 400);
        // The pending record is untouched by the rejected commit.
        assert_eq!(
            peek_oid4vp_result(&cache, &state).unwrap().status,
            Oid4VpResultStatus::Pending
        );
    }

    #[test]
    fn failed_commit_consumes_session_and_blocks_replay() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        let state = fresh_state(&cache, &requested);
        let session = crate::oid4vp_session::peek_oid4vp_session(&cache, &state).unwrap();
        assert!(commit_failed_oid4vp_result(&cache, &state, &params(&requested), 60).unwrap());
        assert!(!has_pending_oid4vp_result(&cache, &state, &session));
        assert!(
            crate::oid4vp_session::peek_oid4vp_session(&cache, &state).is_err(),
            "failed commit must consume the session"
        );
        assert!(
            !commit_failed_oid4vp_result(&cache, &state, &params(&requested), 60).unwrap(),
            "replay must not overwrite a failed result"
        );
    }

    struct FailingCommitCache {
        inner: MemoryCache,
    }

    impl qid_core::cache::SharedCache for FailingCommitCache {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.inner.get(key)
        }

        fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
            self.inner.set(key, value, ttl_seconds)
        }

        fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
            self.inner.set_if_absent(key, value, ttl_seconds)
        }

        fn delete(&self, _key: &str) {}

        fn take(&self, _key: &str) -> Option<Vec<u8>> {
            None
        }

        fn take_and_replace_if_matches(
            &self,
            _take_key: &str,
            _match_key: &str,
            _expected: &[u8],
            _replacement: Vec<u8>,
            _ttl_seconds: u64,
        ) -> QidResult<bool> {
            Err(QidError::Internal {
                message: "private commit diagnostic".to_string(),
            })
        }
    }

    #[test]
    fn commit_failure_leaves_session_and_pending_retryable() {
        let cache = FailingCommitCache {
            inner: MemoryCache::new(),
        };
        let requested = vec!["email".to_string()];
        let state = fresh_state(&cache.inner, &requested);
        let mut claims = BTreeMap::new();
        claims.insert(
            "email".to_string(),
            Value::String("holder@example.com".to_string()),
        );
        let error = commit_verified_oid4vp_result(&cache, &state, &params(&requested), claims, 60)
            .unwrap_err();
        assert_eq!(error.status_code(), 500);
        assert!(
            error
                .message()
                .contains("OID4VP result storage is unavailable"),
            "unexpected: {}",
            error.message()
        );
        assert!(!error.message().contains("private commit diagnostic"));
        // Neither key moved: the session and pending result stay retryable.
        assert!(
            crate::oid4vp_session::peek_oid4vp_session(&cache.inner, &state).is_ok(),
            "session must stay on commit error"
        );
        assert_eq!(
            peek_oid4vp_result(&cache.inner, &state).unwrap().status,
            Oid4VpResultStatus::Pending
        );
        let failed = commit_failed_oid4vp_result(&cache, &state, &params(&requested), 60);
        assert!(failed.is_err(), "failed commit must also stay retryable");
        assert!(
            crate::oid4vp_session::peek_oid4vp_session(&cache.inner, &state).is_ok(),
            "session must stay after failed-commit error"
        );
        assert_eq!(
            peek_oid4vp_result(&cache.inner, &state).unwrap().status,
            Oid4VpResultStatus::Pending
        );
    }

    #[test]
    fn malformed_state_and_zero_ttl_fail_closed() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        assert!(create_pending_oid4vp_result(&cache, "short", &params(&requested), 60).is_err());
        let state = crate::oid4vp_session::create_oid4vp_session(
            &cache,
            &crate::oid4vp_session::NewOid4VpSession {
                realm_id: "verifier",
                issuer: "https://id.example.com/realms/issuer",
                vct: "https://example.com/vct",
                client_id: "x509_san_dns:verifier.example.com",
                requester_client_id: "verifier-client",
                requester_user_id: "verifier-user",
                exp: qid_core::util::now_seconds() + 600,
                requested_claims: &requested,
            },
            300,
            |state, nonce| Ok(format!("request.{state}.{nonce}")),
        )
        .unwrap()
        .state;
        assert!(create_pending_oid4vp_result(&cache, &state, &params(&requested), 0).is_err());
    }
}
