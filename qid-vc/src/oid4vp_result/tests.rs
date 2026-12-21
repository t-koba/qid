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
        !commit_verified_oid4vp_result(&cache, &state, &params(&requested), replay, 60).unwrap(),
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
    let error =
        commit_verified_oid4vp_result(&cache, &state, &params(&requested), claims, 60).unwrap_err();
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
    let error =
        commit_verified_oid4vp_result(&cache, &state, &params(&requested), claims, 60).unwrap_err();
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
