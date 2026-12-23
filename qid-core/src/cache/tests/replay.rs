use super::super::{
    ASSERTION_SCOPE_OAUTH_JWT_BEARER, ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT,
    ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, DpopState, MemoryCache, SharedCache, assertion_replay_key,
};
use std::sync::{Arc, Barrier};
#[test]
fn replay_key_is_single_use_until_expiry() {
    let state = DpopState::new();
    state
        .record_replay_key("saml:resp:assert", 1_100, 1_000, "replay")
        .unwrap();
    let replay = state
        .record_replay_key("saml:resp:assert", 1_100, 1_001, "replay")
        .unwrap_err();
    assert!(replay.message().contains("replay"));
}

#[test]
fn replay_key_recording_does_not_evict_live_jti_entries() {
    let state = DpopState::new();
    state.record_jti("jwt-jti", 1_000, 1_000).unwrap();
    state
        .record_replay_key("saml:resp:assert", 1_300, 1_001, "saml replay")
        .unwrap();
    let replay = state.record_jti("jwt-jti", 1_000, 1_002).unwrap_err();
    assert!(replay.message().contains("already used"));
}

#[test]
fn concurrent_nonce_consumers_have_exactly_one_winner() {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    const RACERS: usize = 8;
    let state = DpopState::new();
    let nonce = state.issue_nonce(1_000).unwrap();
    let barrier = Barrier::new(RACERS);
    let wins = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..RACERS {
            scope.spawn(|| {
                barrier.wait();
                if state.consume_nonce(&nonce, 1_001).is_ok() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1);
    assert!(state.consume_nonce(&nonce, 1_002).is_err());
}

#[test]
fn shared_cache_take_is_atomically_single_use() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const RACERS: usize = 16;
    let cache = Arc::new(MemoryCache::new());
    cache.set("single-use", b"once".to_vec(), 60).unwrap();
    let barrier = Arc::new(Barrier::new(RACERS));
    let wins = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..RACERS {
            scope.spawn(|| {
                barrier.wait();
                if cache.take("single-use") == Some(b"once".to_vec()) {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(
        wins.load(Ordering::SeqCst),
        1,
        "concurrent take must have exactly one winner"
    );
    assert_eq!(cache.take("single-use"), None);
    assert_eq!(cache.get("single-use"), None);
}

#[test]
fn replay_cache_is_shared_across_state_instances() {
    let cache = Arc::new(MemoryCache::new());
    let first = DpopState::with_cache(cache.clone());
    let second = DpopState::with_cache(cache);

    first.record_jti("shared-jti", 1_000, 1_000).unwrap();
    let replay = second.record_jti("shared-jti", 1_000, 1_001).unwrap_err();

    assert!(replay.message().contains("already used"));
}

#[test]
fn assertion_replay_keys_are_scoped_and_unambiguous() {
    // Same JTI/client under different protocols must not collide.
    let oauth_pkj =
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-a", "jti-1");
    let oauth_bearer = assertion_replay_key(ASSERTION_SCOPE_OAUTH_JWT_BEARER, "client-a", "jti-1");
    let par_pkj = assertion_replay_key(ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, "client-a", "jti-1");
    assert_ne!(oauth_pkj, oauth_bearer);
    assert_ne!(oauth_pkj, par_pkj);
    assert_ne!(oauth_bearer, par_pkj);

    // Same JTI under different clients must not collide.
    assert_ne!(
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-a", "jti-1"),
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-b", "jti-1"),
    );

    // Length-prefixing keeps separators unambiguous.
    assert_ne!(
        assertion_replay_key("a:b", "c", "d"),
        assertion_replay_key("a", "b:c", "d"),
    );
    assert_ne!(
        assertion_replay_key("proto", "client:x", "jti-1"),
        assertion_replay_key("proto", "client", "x:jti-1"),
    );

    // Assertion keys must not collide with a bare DPoP JTI entry.
    let cache = Arc::new(MemoryCache::new());
    let dpop = DpopState::with_cache(cache.clone());
    let assertions = DpopState::assertion_replay(cache);
    dpop.record_jti("jti-1", 1_000, 1_000).unwrap();
    assertions
        .record_assertion_jti(
            ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT,
            "client-a",
            "jti-1",
            1_000 + 3600,
            1_000,
            "client_assertion jti already used (replay detected)",
        )
        .unwrap();
}
