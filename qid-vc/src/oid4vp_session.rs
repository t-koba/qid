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
mod tests {
    use super::*;
    use qid_core::cache::{MemoryCache, SharedCache};
    use std::sync::{Arc, Barrier};

    fn test_params<'a>(requested: &'a [String]) -> NewOid4VpSession<'a> {
        NewOid4VpSession {
            realm_id: "verifier",
            issuer: "https://id.example.com/realms/verifier",
            vct: "https://id.example.com/vc/v1/types/qid_identity/v1",
            client_id: "x509_san_dns:verifier.example.com",
            requester_client_id: "verifier-client",
            requester_user_id: "verifier-user",
            exp: qid_core::util::now_seconds() + 600,
            requested_claims: requested,
        }
    }

    fn create_for_test(
        cache: &dyn SharedCache,
        requested: &[String],
        ttl_seconds: u64,
    ) -> QidResult<Oid4VpSessionTokens> {
        create_oid4vp_session(
            cache,
            &test_params(requested),
            ttl_seconds,
            |state, nonce| Ok(format!("request.{state}.{nonce}")),
        )
    }

    fn is_canonical(token: &str) -> bool {
        token.len() == SESSION_TOKEN_LENGTH && token.bytes().all(is_url_safe)
    }

    #[test]
    fn generated_tokens_are_canonical_and_url_safe() {
        for _ in 0..16 {
            let token = new_oid4vp_session_token().unwrap();
            assert!(is_canonical(&token), "unexpected token shape: {token}");
            assert!(!token.contains('='), "token must be unpadded");
            assert!(
                !token.bytes().any(|b| b == b'+' || b == b'/'),
                "token must be URL-safe"
            );
        }
    }

    #[test]
    fn created_session_persists_for_non_consuming_lookup() {
        let cache = MemoryCache::new();
        let requested = vec!["email".to_string()];
        let tokens = create_for_test(&cache, &requested, 300).unwrap();
        assert!(is_canonical(&tokens.state));
        assert!(is_canonical(&tokens.nonce));

        let first = peek_oid4vp_session(&cache, &tokens.state).unwrap();
        let second = peek_oid4vp_session(&cache, &tokens.state).unwrap();
        assert_eq!(first, second, "lookup must not consume the session");
        assert_eq!(first.realm_id, "verifier");
        assert_eq!(first.issuer, "https://id.example.com/realms/verifier");
        assert_eq!(
            first.vct,
            "https://id.example.com/vc/v1/types/qid_identity/v1"
        );
        assert_eq!(first.client_id, "x509_san_dns:verifier.example.com");
        assert_eq!(first.nonce, tokens.nonce);
        assert_eq!(first.requested_claims, requested);
        assert_eq!(
            first.request_object,
            format!("request.{}.{}", tokens.state, tokens.nonce)
        );
        let session_debug = format!("{first:?}");
        let tokens_debug = format!("{tokens:?}");
        for secret in [&tokens.state, &tokens.nonce, &first.request_object] {
            assert!(!session_debug.contains(secret));
            assert!(!tokens_debug.contains(secret));
        }
    }

    #[test]
    fn state_and_nonce_are_independent() {
        let cache = MemoryCache::new();
        let requested = vec!["sub".to_string()];
        let first = create_for_test(&cache, &requested, 300).unwrap();
        let second = create_for_test(&cache, &requested, 300).unwrap();
        assert_ne!(first.state, second.state);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.state, first.nonce);
        assert_ne!(second.state, second.nonce);
    }

    #[test]
    fn take_consumes_the_session_exactly_once() {
        let cache = MemoryCache::new();
        let requested = vec!["name".to_string()];
        let tokens = create_for_test(&cache, &requested, 300).unwrap();

        let taken = take_oid4vp_session(&cache, &tokens.state).unwrap();
        assert_eq!(taken.nonce, tokens.nonce);

        let peek = peek_oid4vp_session(&cache, &tokens.state).unwrap_err();
        assert_eq!(peek.status_code(), 400);
        let again = take_oid4vp_session(&cache, &tokens.state).unwrap_err();
        assert_eq!(again.status_code(), 400);
    }

    #[test]
    fn concurrent_consumption_allows_at_most_one_winner() {
        let cache = Arc::new(MemoryCache::new());
        let requested = vec!["email".to_string()];
        let tokens = create_for_test(cache.as_ref(), &requested, 300).unwrap();

        let threads = 8;
        let barrier = Arc::new(Barrier::new(threads));
        let wins = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            let wins = Arc::clone(&wins);
            let state = tokens.state.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                if take_oid4vp_session(cache.as_ref(), &state).is_ok() {
                    wins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(
            wins.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "atomic take must admit exactly one concurrent consumer"
        );
    }

    #[test]
    fn expired_sessions_behave_as_absent() {
        let cache = MemoryCache::new();
        let requested = vec!["sub".to_string()];
        let tokens = create_for_test(&cache, &requested, 60).unwrap();
        assert!(peek_oid4vp_session(&cache, &tokens.state).is_ok());

        // Inject an already-expired cache value instead of sleeping through a
        // one-second TTL; the assertion is deterministic even on a delayed CI
        // runner. SharedCache defines a zero TTL as immediately expired.
        cache
            .set(&oid4vp_session_key(&tokens.state), b"expired".to_vec(), 0)
            .unwrap();
        let peek = peek_oid4vp_session(&cache, &tokens.state).unwrap_err();
        assert_eq!(peek.status_code(), 400);
        assert!(peek.message().contains("missing, expired, or already used"));
        let take = take_oid4vp_session(&cache, &tokens.state).unwrap_err();
        assert_eq!(take.status_code(), 400);
    }

    #[test]
    fn zero_ttl_is_rejected_before_storing() {
        let cache = MemoryCache::new();
        let requested = vec!["sub".to_string()];
        let error = create_oid4vp_session(&cache, &test_params(&requested), 0, |_, _| {
            panic!("zero TTL must be rejected before building a request object")
        })
        .unwrap_err();
        assert_eq!(error.status_code(), 400);
        assert!(error.message().contains("TTL"));
    }

    #[test]
    fn malformed_state_is_rejected_without_echo() {
        let cache = MemoryCache::new();
        let mut noncanonical = new_oid4vp_session_token().unwrap().into_bytes();
        *noncanonical.last_mut().unwrap() = b'B';
        let noncanonical = String::from_utf8(noncanonical).unwrap();
        let cases = vec![
            String::new(),
            "short".to_string(),
            "has whitespace in it which is much longer than ok!".to_string(),
            format!("{}=", new_oid4vp_session_token().unwrap()),
            format!("{}+", "a".repeat(SESSION_TOKEN_LENGTH - 1)),
            noncanonical,
            "a".repeat(SESSION_TOKEN_LENGTH - 1),
            "a".repeat(SESSION_TOKEN_LENGTH + 1),
        ];
        for state in cases {
            for error in [
                peek_oid4vp_session(&cache, &state).unwrap_err(),
                take_oid4vp_session(&cache, &state).unwrap_err(),
            ] {
                assert_eq!(error.status_code(), 400, "state {state:?}");
                assert!(
                    error.message().contains("state is malformed"),
                    "unexpected message: {}",
                    error.message()
                );
                assert!(
                    !error.message().contains(&state) || state.is_empty(),
                    "error must not echo the presented state"
                );
            }
        }
        // Well-shaped but unknown tokens report missing rather than malformed.
        let unknown = new_oid4vp_session_token().unwrap();
        let error = peek_oid4vp_session(&cache, &unknown).unwrap_err();
        assert_eq!(error.status_code(), 400);
        assert!(
            error
                .message()
                .contains("missing, expired, or already used")
        );
        assert!(!error.message().contains(&unknown));
    }

    struct FailingCache;

    impl SharedCache for FailingCache {
        fn get(&self, _key: &str) -> Option<Vec<u8>> {
            None
        }

        fn set(&self, _key: &str, _value: Vec<u8>, _ttl_seconds: u64) -> QidResult<()> {
            Err(QidError::Internal {
                message: "private-cache-diagnostic".to_string(),
            })
        }

        fn set_if_absent(&self, _key: &str, _value: Vec<u8>, _ttl_seconds: u64) -> QidResult<bool> {
            Err(QidError::Internal {
                message: "private-cache-diagnostic".to_string(),
            })
        }

        fn delete(&self, _key: &str) {}

        fn take(&self, _key: &str) -> Option<Vec<u8>> {
            None
        }
    }

    #[test]
    fn cache_write_failure_is_sanitized_and_fails_closed() {
        let requested = vec!["sub".to_string()];
        let error = create_oid4vp_session(
            &FailingCache,
            &test_params(&requested),
            300,
            |state, nonce| Ok(format!("request.{state}.{nonce}")),
        )
        .unwrap_err();
        assert_eq!(error.status_code(), 500);
        assert!(
            error
                .message()
                .contains("OID4VP session storage is unavailable")
        );
        assert!(!error.message().contains("private-cache-diagnostic"));
    }

    #[test]
    fn malformed_stored_data_fails_closed_without_echo() {
        let cache = MemoryCache::new();
        let secret = "wallet-secret-bytes";
        let state = new_oid4vp_session_token().unwrap();
        cache
            .set(&oid4vp_session_key(&state), secret.as_bytes().to_vec(), 300)
            .unwrap();
        for error in [
            peek_oid4vp_session(&cache, &state).unwrap_err(),
            take_oid4vp_session(&cache, &state).unwrap_err(),
        ] {
            assert_eq!(error.status_code(), 500, "unexpected: {}", error.message());
            assert!(!error.message().contains(secret));
        }

        // Valid JSON with an invalid shape is equally unusable.
        let state = new_oid4vp_session_token().unwrap();
        cache
            .set(
                &oid4vp_session_key(&state),
                br#"{"realm_id":"verifier"}"#.to_vec(),
                300,
            )
            .unwrap();
        let error = peek_oid4vp_session(&cache, &state).unwrap_err();
        assert_eq!(error.status_code(), 500);
        assert!(!error.message().contains("verifier"));
    }
}
