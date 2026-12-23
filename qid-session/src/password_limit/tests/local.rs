use super::*;

#[test]
fn the_account_limit_follows_the_realm_policy() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(2, 300);
    let _first = admit(&limiter, "corp", "alice@example.com", &policy);
    let _second = admit(&limiter, "corp", "alice@example.com", &policy);
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
    // Another address of the same realm keeps its own count.
    assert!(limiter.admit("corp", "bob@example.com", &policy).is_some());
}

#[test]
fn the_window_follows_the_realm_policy() {
    let limiter = PasswordAttemptLimiter::new();
    // A window that has passed at once starts the count over.
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy(1, 0))
            .is_some()
    );
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy(1, 0))
            .is_some()
    );
    // A window that has not passed counts the requests.
    assert!(
        limiter
            .admit("corp", "bob@example.com", &policy(1, 300))
            .is_some()
    );
    assert!(
        limiter
            .admit("corp", "bob@example.com", &policy(1, 300))
            .is_none()
    );
}

#[test]
fn the_realms_keep_their_own_counts() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(1, 300);
    let _first = admit(&limiter, "corp", "alice@example.com", &policy);
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
    // The same address in another realm is another account.
    assert!(
        limiter
            .admit("other", "alice@example.com", &policy)
            .is_some()
    );
    assert!(
        limiter
            .admit("other", "alice@example.com", &policy)
            .is_none()
    );
}

#[test]
fn a_successful_login_gives_the_account_its_admission_back() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(2, 300);
    let _first = admit(&limiter, "corp", "alice@example.com", &policy);
    let second = admit(&limiter, "corp", "alice@example.com", &policy);
    limiter.succeeded(second);
    // The account spent one admission on the successful login, so one
    // attempt is left in the window.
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
}

#[test]
fn a_successful_login_does_not_clear_the_failures_of_the_account() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(2, 300);
    // One failure, then one success.
    let _first = admit(&limiter, "corp", "alice@example.com", &policy);
    let second = admit(&limiter, "corp", "alice@example.com", &policy);
    limiter.succeeded(second);
    // The failure before the success is still counted, so the account
    // has one attempt left in the window.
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
}

#[test]
fn a_successful_login_gives_the_realm_its_room_back() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy_with_realm(10, 2, 300);
    let first = admit(&limiter, "corp", "alice@example.com", &policy);
    let _second = admit(&limiter, "corp", "bob@example.com", &policy);
    limiter.succeeded(first);
    // The realm's count is one lower, so one login more reaches the
    // credential work.
    assert!(
        limiter
            .admit("corp", "carol@example.com", &policy)
            .is_some()
    );
    assert!(limiter.admit("corp", "dave@example.com", &policy).is_none());
}

#[test]
fn the_realm_count_follows_the_logins_that_failed() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy_with_realm(10, 2, 300);
    let _first = admit(&limiter, "corp", "alice@example.com", &policy);
    let _second = admit(&limiter, "corp", "bob@example.com", &policy);
    // The realm's count is spent, so another login is refused.
    assert!(
        limiter
            .admit("corp", "carol@example.com", &policy)
            .is_none()
    );
}

#[test]
fn the_realm_bound_follows_the_realm_policy() {
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy_with_realm(10, 3, 300);
    for index in 0..3 {
        assert!(
            limiter
                .admit("corp", &format!("user-{index}@example.com"), &policy)
                .is_some()
        );
    }
    assert!(
        limiter
            .admit("corp", "another@example.com", &policy)
            .is_none()
    );
}

#[test]
fn the_realm_bounds_the_admissions_it_accepts() {
    use qid_http::ratelimit::RateLimitConfig;
    let limiter = PasswordAttemptLimiter::new();
    let policy = policy(1000, 300);
    for _ in 0..RateLimitConfig::default().max_per_tenant {
        let _admission = admit(&limiter, "corp", "alice@example.com", &policy);
        std::mem::forget(_admission);
    }
    // The realm's own count is spent, so another address is refused
    // as well.
    assert!(limiter.admit("corp", "bob@example.com", &policy).is_none());
    // Another realm has its own count.
    assert!(limiter.admit("other", "bob@example.com", &policy).is_some());
}

#[test]
fn concurrent_admissions_are_counted_once_each() {
    let limiter = Arc::new(PasswordAttemptLimiter::new());
    let policy = policy(5, 300);
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..20 {
            let limiter = Arc::clone(&limiter);
            let admitted = &admitted;
            scope.spawn(move || {
                if limiter
                    .admit("corp", "alice@example.com", &policy)
                    .is_some()
                {
                    admitted.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(admitted.load(Ordering::SeqCst), 5);
}
