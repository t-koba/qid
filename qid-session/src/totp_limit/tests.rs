use super::*;
use std::sync::Arc;

/// A policy with the numbers a test states.
fn policy(max_failed_attempts: u32, failed_attempt_window_seconds: u64) -> TotpConfig {
    TotpConfig {
        enabled: true,
        max_failed_attempts,
        failed_attempt_window_seconds,
    }
}

#[test]
fn the_account_limit_follows_the_realm_policy() {
    let limiter = TotpAttemptLimiter::new();
    let policy = policy(2, 300);
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(!limiter.admit("corp", "alice", &policy));
    // Another account of the same realm keeps its own count.
    assert!(limiter.admit("corp", "bob", &policy));
}

#[test]
fn an_expired_window_starts_the_count_over() {
    let limiter = TotpAttemptLimiter::new();
    // A window of zero seconds has passed at once, so every admission
    // finds an expired count and the budget never runs out. The
    // configuration validation forbids a zero window; the limiter
    // accepts it here only to show the reset without sleeping.
    let policy = policy(1, 0);
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(limiter.admit("corp", "alice", &policy));
}

#[test]
fn the_realms_keep_their_own_counts() {
    let limiter = TotpAttemptLimiter::new();
    let policy = policy(1, 300);
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(!limiter.admit("corp", "alice", &policy));
    // The same user identifier in another realm is another account.
    assert!(limiter.admit("other", "alice", &policy));
    assert!(!limiter.admit("other", "alice", &policy));
}

#[test]
fn the_key_prefix_keeps_colon_realms_apart() {
    let limiter = TotpAttemptLimiter::new();
    let policy = policy(1, 300);
    // Without the length prefix, realm "a:b" with user "c" and realm
    // "a" with user "b:c" would share the key "a:b:c".
    assert!(limiter.admit("a:b", "c", &policy));
    assert!(!limiter.admit("a:b", "c", &policy));
    assert!(limiter.admit("a", "b:c", &policy));
    assert!(!limiter.admit("a", "b:c", &policy));
}

#[test]
fn a_successful_proof_gives_the_account_its_admission_back() {
    let limiter = TotpAttemptLimiter::new();
    let policy = policy(2, 300);
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(limiter.admit("corp", "alice", &policy));
    limiter.succeeded("corp", "alice");
    // The account spent one admission on the successful proof, so one
    // attempt is left in the window.
    assert!(limiter.admit("corp", "alice", &policy));
    assert!(!limiter.admit("corp", "alice", &policy));
}

#[test]
fn parallel_admissions_never_exceed_the_limit() {
    let limiter = Arc::new(TotpAttemptLimiter::new());
    let policy = policy(5, 300);
    let admitted = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..20)
            .map(|_| scope.spawn(|| usize::from(limiter.admit("corp", "alice", &policy))))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("admission thread joins"))
            .sum::<usize>()
    });
    assert_eq!(admitted, 5, "exactly the budget admits, no more");
    assert!(!limiter.admit("corp", "alice", &policy));
}
