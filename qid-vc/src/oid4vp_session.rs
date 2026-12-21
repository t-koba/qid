//! OID4VP request session bound to `SharedCache`.
//!
//! Pure session helper for the verifier's `direct_post` round-trip: the
//! caller builds a signed request object (see `oid4vp`), then parks it here
//! under a fresh random `state` so the later wallet response can reclaim the
//! exact request context exactly once. No HTTP, config, response parsing or
//! trust selection happens here; the caller supplies the realm, issuer, VCT,
//! client id, requester binding (`requester_client_id`/`requester_user_id`),
//! request expiry, requested claims and request object plus the cache TTL.
//! The requester binding and expiry let the later result poll prove the same
//! authenticated initiator without trusting wallet-supplied values.
//!
//! Tokens are canonical 256-bit values: 32 `OsRng` bytes encoded as 43
//! unpadded base64url characters. `state` keys the cache entry while
//! `nonce` travels inside the request object and the stored session; both
//! are generated independently per session. Storage uses `set_if_absent`; a
//! state collision fails closed rather than overwriting a live session. Lookup is non-consuming (`get`);
//! consumption is the atomic `take`, so concurrent responses allow at most
//! one winner. A zero TTL is rejected before allocating anything.
//!
//! Errors are sanitized: they never echo the state, nonce, request object,
//! claim values or stored bytes.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::{
    cache::SharedCache,
    error::{QidError, QidResult},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::oid4vp::SUPPORTED_OID4VP_CLAIM_NAMES;

/// Random bytes per session token (256 bits).
const SESSION_TOKEN_BYTES: usize = 32;
/// Canonical length of a 32-byte value as unpadded base64url.
const SESSION_TOKEN_LENGTH: usize = 43;
/// Session inputs for [`create_oid4vp_session`]. Lifetimes and TTL stay
/// caller-supplied: no deployment TTL is hard-coded here.
pub struct NewOid4VpSession<'a> {
    pub realm_id: &'a str,
    pub issuer: &'a str,
    pub vct: &'a str,
    pub client_id: &'a str,
    pub requester_client_id: &'a str,
    pub requester_user_id: &'a str,
    pub exp: u64,
    pub requested_claims: &'a [String],
}

/// Stored OID4VP session reclaimed on the wallet response.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Oid4VpSession {
    pub realm_id: String,
    pub issuer: String,
    pub vct: String,
    pub client_id: String,
    pub requester_client_id: String,
    pub requester_user_id: String,
    pub exp: u64,
    pub nonce: String,
    pub requested_claims: Vec<String>,
    pub request_object: String,
}

/// Fresh tokens minted by [`create_oid4vp_session`].
#[derive(Clone, PartialEq, Eq)]
pub struct Oid4VpSessionTokens {
    /// Cache key token; also the `state` advertised to the wallet.
    pub state: String,
    /// Request-object nonce stored with the session.
    pub nonce: String,
}

impl std::fmt::Debug for Oid4VpSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Oid4VpSession")
            .field("realm_id", &self.realm_id)
            .field("issuer", &self.issuer)
            .field("vct", &self.vct)
            .field("client_id", &self.client_id)
            .field("requester_client_id", &self.requester_client_id)
            .field("requester_user_id", &"[REDACTED]")
            .field("exp", &self.exp)
            .field("nonce", &"[REDACTED]")
            .field("requested_claims", &self.requested_claims)
            .field("request_object", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for Oid4VpSessionTokens {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Oid4VpSessionTokens")
            .field("state", &"[REDACTED]")
            .field("nonce", &"[REDACTED]")
            .finish()
    }
}

fn bad_request(message: &str) -> QidError {
    QidError::BadRequest {
        message: message.to_string(),
    }
}

fn invalid_entry() -> QidError {
    QidError::Internal {
        message: "OID4VP session cache entry is invalid".to_string(),
    }
}

fn is_url_safe(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Generate one canonical 256-bit URL-safe token.
fn new_oid4vp_session_token() -> QidResult<String> {
    let mut bytes = [0u8; SESSION_TOKEN_BYTES];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| QidError::Internal {
            message: "OID4VP session token generation failed".to_string(),
        })?;
    Ok(qid_core::util::base64_url_encode(&bytes))
}

/// Whether a session token is a canonical encoding of exactly 256 bits.
fn is_canonical_token(value: &str) -> bool {
    if value.len() != SESSION_TOKEN_LENGTH || !value.bytes().all(is_url_safe) {
        return false;
    }
    URL_SAFE_NO_PAD.decode(value).is_ok_and(|bytes| {
        bytes.len() == SESSION_TOKEN_BYTES && qid_core::util::base64_url_encode(&bytes) == value
    })
}

/// Validate a presented session token without echoing it.
pub(crate) fn require_valid_token(value: &str) -> QidResult<()> {
    if !is_canonical_token(value) {
        return Err(bad_request("OID4VP session state is malformed"));
    }
    Ok(())
}

/// Cache key for one OID4VP session.
///
/// Length-prefixing keeps the encoding unambiguous when the token contains
/// separator characters (it cannot, but the key shape stays explicit).
pub(crate) fn oid4vp_session_key(state: &str) -> String {
    format!("oid4vp:session:{}:{state}", state.len())
}

fn require_stored_field(value: &str) -> QidResult<()> {
    if value.is_empty() || value.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(bad_request("OID4VP session request is malformed"));
    }
    Ok(())
}

fn require_requested_claims(requested: &[String]) -> QidResult<()> {
    if requested.is_empty() || requested.len() > SUPPORTED_OID4VP_CLAIM_NAMES.len() {
        return Err(bad_request("OID4VP session request is malformed"));
    }
    let mut seen = std::collections::HashSet::new();
    for name in requested {
        if !SUPPORTED_OID4VP_CLAIM_NAMES.contains(&name.as_str()) {
            return Err(bad_request("OID4VP session request is malformed"));
        }
        if !seen.insert(name.as_str()) {
            return Err(bad_request("OID4VP session request is malformed"));
        }
    }
    Ok(())
}

fn validate_new_session(params: &NewOid4VpSession<'_>) -> QidResult<()> {
    require_stored_field(params.realm_id)?;
    require_stored_field(params.issuer)?;
    require_stored_field(params.vct)?;
    require_stored_field(params.client_id)?;
    if params.requester_client_id.is_empty() || params.requester_user_id.is_empty() {
        return Err(bad_request("OID4VP session request is malformed"));
    }
    if params.exp == 0 {
        return Err(bad_request("OID4VP session request is malformed"));
    }
    require_requested_claims(params.requested_claims)?;
    Ok(())
}

fn validate_stored_session(session: &Oid4VpSession) -> QidResult<()> {
    require_stored_field(&session.realm_id).map_err(|_| invalid_entry())?;
    require_stored_field(&session.issuer).map_err(|_| invalid_entry())?;
    require_stored_field(&session.vct).map_err(|_| invalid_entry())?;
    require_stored_field(&session.client_id).map_err(|_| invalid_entry())?;
    if session.requester_client_id.is_empty() || session.requester_user_id.is_empty() {
        return Err(invalid_entry());
    }
    if session.exp == 0 {
        return Err(invalid_entry());
    }
    if !is_canonical_token(&session.nonce) || session.request_object.is_empty() {
        return Err(invalid_entry());
    }
    require_requested_claims(&session.requested_claims).map_err(|_| invalid_entry())?;
    Ok(())
}

fn decode_session(bytes: &[u8]) -> QidResult<Oid4VpSession> {
    let session: Oid4VpSession = serde_json::from_slice(bytes).map_err(|_| invalid_entry())?;
    validate_stored_session(&session)?;
    Ok(session)
}

fn missing_or_used() -> QidError {
    bad_request("OID4VP session is missing, expired, or already used")
}

/// Build and park a request object under fresh independent `state`/`nonce`
/// tokens. The builder receives the exact tokens placed in the request and
/// persisted session.
///
/// Validates the inputs and `ttl_seconds`, then stores the session with
/// `set_if_absent`. A state collision fails closed rather than overwriting an
/// existing session. Zero TTL is rejected before generating or storing anything;
/// cache backend failures fail closed without issuing tokens the server
/// could not later reclaim.
pub fn create_oid4vp_session(
    cache: &dyn SharedCache,
    params: &NewOid4VpSession<'_>,
    ttl_seconds: u64,
    mut build_request_object: impl FnMut(&str, &str) -> QidResult<String>,
) -> QidResult<Oid4VpSessionTokens> {
    if ttl_seconds == 0 {
        return Err(bad_request("OID4VP session TTL is malformed"));
    }
    validate_new_session(params)?;
    let state = new_oid4vp_session_token()?;
    let nonce = new_oid4vp_session_token()?;
    let request_object = build_request_object(&state, &nonce)?;
    if request_object.is_empty() {
        return Err(bad_request("OID4VP session request is malformed"));
    }
    let session = Oid4VpSession {
        realm_id: params.realm_id.to_string(),
        issuer: params.issuer.to_string(),
        vct: params.vct.to_string(),
        client_id: params.client_id.to_string(),
        requester_client_id: params.requester_client_id.to_string(),
        requester_user_id: params.requester_user_id.to_string(),
        exp: params.exp,
        nonce: nonce.clone(),
        requested_claims: params.requested_claims.to_vec(),
        request_object,
    };
    let bytes = serde_json::to_vec(&session).map_err(|_| invalid_entry())?;
    let inserted = cache
        .set_if_absent(&oid4vp_session_key(&state), bytes, ttl_seconds)
        .map_err(|_| QidError::Internal {
            message: "OID4VP session storage is unavailable".to_string(),
        })?;
    if !inserted {
        return Err(QidError::Internal {
            message: "OID4VP session could not be created".to_string(),
        });
    }
    Ok(Oid4VpSessionTokens { state, nonce })
}

/// Non-consuming lookup of the session parked under `state`.
///
/// Expired, missing or already-consumed sessions fail closed with the same
/// sanitized message; malformed tokens fail as malformed; stored bytes that
/// do not decode or validate fail as an internal error without echoing them.
pub fn peek_oid4vp_session(cache: &dyn SharedCache, state: &str) -> QidResult<Oid4VpSession> {
    require_valid_token(state)?;
    let Some(bytes) = cache.get(&oid4vp_session_key(state)) else {
        return Err(missing_or_used());
    };
    decode_session(&bytes)
}

/// Atomically consume the session parked under `state`.
///
/// The read and removal are the single `take` step, so concurrent responses
/// allow at most one caller to observe the session. Failed validations never
/// burn a session they did not atomically remove, except that a corrupt
/// entry is removed by the `take` itself and reported without echoing it.
pub fn take_oid4vp_session(cache: &dyn SharedCache, state: &str) -> QidResult<Oid4VpSession> {
    require_valid_token(state)?;
    let Some(bytes) = cache.take(&oid4vp_session_key(state)) else {
        return Err(missing_or_used());
    };
    decode_session(&bytes)
}

/// Best-effort removal of the session parked under `state`.
///
/// Used to clean up an initiation whose pending result could not be parked,
/// so no orphan `request_uri` outlives its retrievable result. Malformed
/// tokens are ignored; cache deletion itself cannot fail.
pub(crate) fn delete_oid4vp_session(cache: &dyn SharedCache, state: &str) {
    if is_canonical_token(state) {
        cache.delete(&oid4vp_session_key(state));
    }
}

#[cfg(test)]
#[path = "oid4vp_session/tests.rs"]
mod tests;
