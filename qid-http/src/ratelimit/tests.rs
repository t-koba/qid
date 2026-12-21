use super::*;

fn make_config() -> RateLimitConfig {
    RateLimitConfig {
        max_per_user: 3,
        max_per_ip: 10,
        max_per_asn: 50,
        max_per_device: 5,
        max_per_tenant: 100,
        window_seconds: 60,
    }
}

#[test]
fn test_rate_limiter_allows_within_limit() {
    let limiter = RateLimiter::new(make_config());
    assert!(limiter.check(Some("usr-1"), Some("10.0.0.1"), None, None, None));
    assert!(limiter.check(Some("usr-1"), Some("10.0.0.1"), None, None, None));
    assert!(limiter.check(Some("usr-1"), Some("10.0.0.1"), None, None, None));
}

#[test]
fn test_rate_limiter_blocks_excess_user_attempts() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_user: 2,
        ..make_config()
    });
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
    assert!(!limiter.check(Some("usr-1"), None, None, None, None));
    // Different user should still be allowed
    assert!(limiter.check(Some("usr-2"), None, None, None, None));
}

#[test]
fn test_rate_limiter_blocks_excess_ip_attempts() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_ip: 2,
        ..make_config()
    });
    assert!(limiter.check(Some("usr-1"), Some("10.0.0.1"), None, None, None));
    assert!(limiter.check(Some("usr-2"), Some("10.0.0.1"), None, None, None));
    assert!(!limiter.check(Some("usr-3"), Some("10.0.0.1"), None, None, None));
}

#[test]
fn test_rate_limiter_blocks_excess_device_attempts() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_device: 2,
        ..make_config()
    });
    assert!(limiter.check(None, None, Some("dev-1"), None, None));
    assert!(limiter.check(None, None, Some("dev-1"), None, None));
    assert!(!limiter.check(None, None, Some("dev-1"), None, None));
    // Different device should still be allowed
    assert!(limiter.check(None, None, Some("dev-2"), None, None));
}

#[test]
fn test_rate_limiter_blocks_excess_asn_attempts() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_asn: 3,
        ..make_config()
    });
    assert!(limiter.check(None, None, None, Some("AS1234"), None));
    assert!(limiter.check(None, Some("10.0.0.1"), None, Some("AS1234"), None));
    assert!(limiter.check(None, Some("10.0.0.2"), None, Some("AS1234"), None));
    assert!(!limiter.check(None, Some("10.0.0.3"), None, Some("AS1234"), None));
}

#[test]
fn test_rate_limiter_blocks_excess_tenant_attempts() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_tenant: 2,
        ..make_config()
    });
    assert!(limiter.check(None, None, None, None, Some("tenant-a")));
    assert!(limiter.check(Some("usr-1"), None, None, None, Some("tenant-a")));
    assert!(!limiter.check(Some("usr-2"), None, None, None, Some("tenant-a")));
    // Different tenant should still be allowed
    assert!(limiter.check(None, None, None, None, Some("tenant-b")));
}

#[test]
fn test_rate_limiter_reset_user() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_user: 1,
        ..make_config()
    });
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
    assert!(!limiter.check(Some("usr-1"), None, None, None, None));
    limiter.reset_user("usr-1");
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
}

#[test]
fn test_rate_limiter_clear_matching() {
    let limiter = RateLimiter::new(RateLimitConfig {
        max_per_user: 1,
        ..make_config()
    });
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
    assert!(!limiter.check(Some("usr-1"), None, None, None, None));
    limiter.clear_matching(|k| matches!(k, RateLimitKey::User(u) if u == "usr-1"));
    assert!(limiter.check(Some("usr-1"), None, None, None, None));
}

#[test]
fn the_axes_keep_their_own_windows() {
    let limiter = RateLimiter::new(make_config());
    let account = AxisLimit::new(2, 60);
    let tenant = AxisLimit::new(10, 300);
    assert!(limiter.check_user_tenant(Some("usr-1"), account, Some("t"), tenant));
    assert!(limiter.check_user_tenant(Some("usr-1"), account, Some("t"), tenant));
    assert!(!limiter.check_user_tenant(Some("usr-1"), account, Some("t"), tenant));
    // A window that has passed starts the count of that axis over.
    assert!(limiter.check_user_tenant(Some("usr-1"), AxisLimit::new(2, 0), Some("t"), tenant));
}

#[test]
fn a_refused_tenant_does_not_spend_the_account_count() {
    let limiter = RateLimiter::new(make_config());
    let account = AxisLimit::new(2, 60);
    let tenant = AxisLimit::new(1, 60);
    assert!(limiter.check_user_tenant(Some("usr-1"), account, Some("t"), tenant));
    // The tenant axis has no room, so the request is refused and the
    // account's own count is not spent by it.
    assert!(!limiter.check_user_tenant(Some("usr-1"), account, Some("t"), tenant));
    // The account's count is still the one the admitted request left.
    assert!(limiter.check_user_tenant(Some("usr-1"), account, None, tenant));
    assert!(!limiter.check_user_tenant(Some("usr-1"), account, None, tenant));
}

#[test]
fn a_new_key_is_refused_at_capacity_and_the_live_counters_survive() {
    let limiter = RateLimiter::with_capacity(make_config(), 6);
    let account = AxisLimit::new(10, 60);
    let spent = AxisLimit::new(2, 60);
    let roomy = AxisLimit::new(100, 60);
    assert!(limiter.check_user_tenant(Some("u1"), account, Some("t"), spent));
    assert!(limiter.check_user_tenant(Some("u2"), account, Some("t"), spent));
    // The tenant's own counter is spent.
    assert!(!limiter.check_user_tenant(Some("u3"), account, Some("t"), spent));
    // Another tenant's names fill the bound without evicting a counter
    // that is still counting.
    assert!(limiter.check_user_tenant(Some("u4"), account, Some("t2"), roomy));
    assert!(limiter.check_user_tenant(Some("u5"), account, Some("t2"), roomy));
    // The bound is reached, so a name that is not tracked yet is
    // refused rather than admitted by evicting a live counter.
    assert!(!limiter.check_user_tenant(Some("u6"), account, Some("t2"), roomy));
    // The counters that are still live survived the churn.
    assert!(!limiter.check_user_tenant(Some("u1"), account, Some("t"), spent));
    assert!(limiter.check_user_tenant(Some("u1"), account, Some("t2"), roomy));
}

#[test]
fn a_multi_axis_admission_never_exceeds_capacity() {
    let limiter = RateLimiter::with_capacity(make_config(), 1);
    let account = AxisLimit::new(10, 60);
    let tenant = AxisLimit::new(10, 60);
    assert!(!limiter.check_user_tenant(Some("u"), account, Some("t"), tenant));
    assert_eq!(
        limiter
            .inner
            .lock()
            .expect("rate limiter lock")
            .entries
            .len(),
        0
    );
}

#[test]
fn a_counter_whose_window_passed_frees_its_room() {
    let limiter = RateLimiter::with_capacity(make_config(), 2);
    let expired = AxisLimit::new(10, 0);
    assert!(limiter.check_user_tenant(Some("u1"), expired, None, expired));
    assert!(limiter.check_user_tenant(Some("u2"), expired, None, expired));
    assert!(limiter.check_user_tenant(Some("u3"), expired, None, expired));
}
