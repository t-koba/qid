use super::*;

#[test]
fn a_stale_shared_success_refunds_neither_newer_window() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy(2, 1);
    let stale = limiter
        .admit("corp", "alice@example.com", &policy)
        .expect("stale admission");
    // TTL expiry rolls the window even though wall-clock timestamps may
    // repeat: the new admission carries a different generation.
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let fresh = limiter
        .admit("corp", "alice@example.com", &policy)
        .expect("new window admits");
    assert_ne!(
        fresh.account_generation, stale.account_generation,
        "a new TTL window must have a different generation"
    );
    assert_ne!(
        fresh.realm_generation, stale.realm_generation,
        "a new TTL window must have a different generation"
    );
    // Refunding the stale admission must not touch the new window.
    limiter.succeeded(stale);
    // The new window still holds its one count, so exactly one more
    // login fits before the account budget is spent again.
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_some()
    );
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
    std::mem::forget(fresh);
}

#[test]
fn a_stale_local_success_refunds_neither_newer_window() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(2, 100);
    let now = 1_700_000_000;
    let stale = limiter
        .admit_at("corp", "alice@example.com", &policy, now)
        .expect("stale admission");
    let fresh = limiter
        .admit_at("corp", "alice@example.com", &policy, now + 101)
        .expect("new window admits");
    limiter.succeeded_at(stale, now + 102);
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now + 103)
            .is_some()
    );
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now + 104)
            .is_none()
    );
    std::mem::forget(fresh);
}

#[test]
fn a_shared_failure_denies_the_login() {
    let cache: Arc<dyn SharedCache> = Arc::new(FailingPairCache {
        inner: MemoryCache::new(),
    });
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy(5, 300);
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
}
