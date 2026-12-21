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
