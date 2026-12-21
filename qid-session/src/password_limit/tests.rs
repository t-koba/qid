use super::*;
use qid_core::config::PasswordConfig;
use qid_core::{MemoryCache, QidError, QidResult};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A policy with the numbers a test states.
fn policy(max_failed_attempts: u32, lockout_duration_seconds: u64) -> PasswordPolicy {
    let mut policy = PasswordPolicy::from_config(&PasswordConfig::default());
    policy.max_failed_attempts = max_failed_attempts;
    policy.lockout_duration_seconds = lockout_duration_seconds;
    policy
}

/// A policy whose realm bound a test states.
fn policy_with_realm(
    max_failed_attempts: u32,
    max_failed_attempts_per_realm: u32,
    lockout_duration_seconds: u64,
) -> PasswordPolicy {
    let mut policy = policy(max_failed_attempts, lockout_duration_seconds);
    policy.max_failed_attempts_per_realm = max_failed_attempts_per_realm;
    policy
}

/// Admit one login or panic; the tests below count admissions.
fn admit(
    limiter: &PasswordAttemptLimiter,
    realm: &str,
    email: &str,
    policy: &PasswordPolicy,
) -> PasswordAdmission {
    limiter
        .admit(realm, email, policy)
        .expect("admission within budget")
}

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

/// A shared cache every limiter below uses.
fn shared_cache() -> Arc<dyn SharedCache> {
    Arc::new(MemoryCache::new())
}

/// A limiter pair sharing one cache, as two replicas would.
fn replica_pair(cache: &Arc<dyn SharedCache>) -> (PasswordAttemptLimiter, PasswordAttemptLimiter) {
    (
        PasswordAttemptLimiter::with_shared_cache(Arc::clone(cache)),
        PasswordAttemptLimiter::with_shared_cache(Arc::clone(cache)),
    )
}

#[test]
fn two_limiters_sharing_one_cache_enforce_one_account_budget() {
    let cache = shared_cache();
    let (first, second) = replica_pair(&cache);
    let policy = policy(2, 300);
    assert!(first.admit("corp", "alice@example.com", &policy).is_some());
    assert!(second.admit("corp", "alice@example.com", &policy).is_some());
    // The budget is spent across both replicas, so neither admits more.
    assert!(first.admit("corp", "alice@example.com", &policy).is_none());
    assert!(second.admit("corp", "alice@example.com", &policy).is_none());
    // Another address keeps its own count.
    assert!(second.admit("corp", "bob@example.com", &policy).is_some());
}

#[test]
fn two_limiters_sharing_one_cache_enforce_one_realm_budget() {
    let cache = shared_cache();
    let (first, second) = replica_pair(&cache);
    let policy = policy_with_realm(10, 2, 300);
    assert!(first.admit("corp", "alice@example.com", &policy).is_some());
    assert!(second.admit("corp", "bob@example.com", &policy).is_some());
    // The realm's count is spent across replicas, and the denied login
    // spends neither axis: the account below still has its room.
    assert!(second.admit("corp", "carol@example.com", &policy).is_none());
    assert!(first.admit("corp", "carol@example.com", &policy).is_none());
    assert!(
        second
            .admit("other", "carol@example.com", &policy)
            .is_some()
    );
}

#[test]
fn a_denial_on_either_axis_spends_neither_counter() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(Arc::clone(&cache));
    let policy = policy_with_realm(1, 2, 100);
    let now = 1_700_000_000;

    // Fill the realm budget with distinct accounts, then deny Carol while
    // her account counter is still empty. Clearing only the spent realm
    // counter models its expiry; Carol's first account admission must fit.
    let alice = limiter
        .admit_at("corp", "alice@example.com", &policy, now)
        .expect("first account admission");
    std::mem::forget(alice);
    let bob = limiter
        .admit_at("corp", "bob@example.com", &policy, now + 50)
        .expect("second realm admission");
    std::mem::forget(bob);
    assert!(
        limiter
            .admit_at("corp", "carol@example.com", &policy, now + 60)
            .is_none()
    );
    cache.delete(&PasswordAttemptLimiter::realm_cache_key("corp"));
    assert!(
        limiter
            .admit_at("corp", "carol@example.com", &policy, now + 101)
            .is_some()
    );

    // In a fresh realm, deny a repeated Alice on her account axis. The
    // refusal must not spend the realm's second slot, which Bob can use.
    let alice = limiter
        .admit_at("other", "alice@example.com", &policy, now)
        .expect("first account admission in another realm");
    std::mem::forget(alice);
    assert!(
        limiter
            .admit_at("other", "alice@example.com", &policy, now + 20)
            .is_none()
    );
    assert!(
        limiter
            .admit_at("other", "bob@example.com", &policy, now + 21)
            .is_some()
    );
}

#[test]
fn concurrent_shared_admissions_are_counted_once_each() {
    let cache = shared_cache();
    let first = Arc::new(PasswordAttemptLimiter::with_shared_cache(Arc::clone(
        &cache,
    )));
    let second = Arc::new(PasswordAttemptLimiter::with_shared_cache(cache));
    let policy = policy(5, 300);
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for index in 0..20 {
            let limiter = if index % 2 == 0 {
                Arc::clone(&first)
            } else {
                Arc::clone(&second)
            };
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

#[test]
fn shared_accounts_and_realms_keep_their_own_counts() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy(1, 300);
    let _first = limiter
        .admit("corp", "alice@example.com", &policy)
        .expect("first admission");
    std::mem::forget(_first);
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
    // The same address in another realm is another account with another
    // realm counter.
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
fn a_shared_window_expiry_starts_the_count_over() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy(1, 1);
    let admission = limiter
        .admit("corp", "alice@example.com", &policy)
        .expect("first window admits");
    let first_generation = admission.account_generation;
    std::mem::forget(admission);
    assert!(
        limiter
            .admit("corp", "alice@example.com", &policy)
            .is_none()
    );
    // TTL expiry opens a new window with a different generation token.
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let second = limiter
        .admit("corp", "alice@example.com", &policy)
        .expect("TTL expiry starts a new window");
    assert_ne!(
        second.account_generation, first_generation,
        "TTL expiry must create a different generation"
    );
    std::mem::forget(second);
}

#[test]
fn different_caller_clocks_cannot_reset_a_live_shared_window() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy(1, 300);
    let now = 1_700_000_000;
    let first = limiter
        .admit_at("corp", "alice@example.com", &policy, now)
        .expect("first admission");
    std::mem::forget(first);
    // A fast replica clock far in the future must not reset the live
    // TTL window, and replaying an old timestamp must not either.
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now + 10_000)
            .is_none(),
        "a fast caller clock must not reset a live window"
    );
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now)
            .is_none(),
        "repeating a timestamp must not reset a live window"
    );
}

#[test]
fn a_shared_success_refunds_one_admission_on_both_axes() {
    let cache = shared_cache();
    let limiter = PasswordAttemptLimiter::with_shared_cache(cache);
    let policy = policy_with_realm(2, 3, 300);
    let now = 1_700_000_000;
    let first = limiter
        .admit_at("corp", "alice@example.com", &policy, now)
        .expect("first admission");
    let second = limiter
        .admit_at("corp", "alice@example.com", &policy, now)
        .expect("second account admission");
    std::mem::forget(second);
    limiter.succeeded_at(first, now + 1);

    // One account slot and one realm slot return: Alice gets exactly one
    // more admission, then her account is full; another account uses the
    // final realm slot.
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now + 1)
            .is_some()
    );
    assert!(
        limiter
            .admit_at("corp", "alice@example.com", &policy, now + 1)
            .is_none()
    );
    assert!(
        limiter
            .admit_at("corp", "bob@example.com", &policy, now + 1)
            .is_some()
    );
    assert!(
        limiter
            .admit_at("corp", "carol@example.com", &policy, now + 1)
            .is_none()
    );
}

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

/// A cache whose pair operations always fail.
struct FailingPairCache {
    inner: MemoryCache,
}

impl SharedCache for FailingPairCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        _first_key: &str,
        _first_max: u32,
        _second_key: &str,
        _second_max: u32,
        _window_seconds: u64,
        _first_candidate: ulid::Ulid,
        _second_candidate: ulid::Ulid,
    ) -> QidResult<Option<qid_core::CounterPairWindows>> {
        Err(QidError::Internal {
            message: "injected pair reservation failure".to_string(),
        })
    }

    fn release_counter_pair(
        &self,
        _first_key: &str,
        _first_generation: ulid::Ulid,
        _second_key: &str,
        _second_generation: ulid::Ulid,
        _window_seconds: u64,
    ) -> QidResult<()> {
        Err(QidError::Internal {
            message: "injected pair release failure".to_string(),
        })
    }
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

#[test]
fn shared_keys_hold_hashes_never_raw_material() {
    assert_eq!(
        PasswordAttemptLimiter::account_cache_key("corp", "alice@example.com"),
        format!(
            "pwd-admit:v1:acct:{:x}",
            Sha256::digest(
                PasswordAttemptLimiter::user_key("corp", "alice@example.com").as_bytes()
            )
        )
    );
    let realm_key = PasswordAttemptLimiter::realm_cache_key("corp");
    assert!(realm_key.starts_with("pwd-admit:v1:realm:"));
    assert!(!realm_key.contains("corp"));
    let account_key = PasswordAttemptLimiter::account_cache_key("corp", "alice@example.com");
    assert!(!account_key.contains("alice"));
    assert!(!account_key.contains("corp"));
    // Length-prefixing keeps colon realms apart before hashing.
    assert_ne!(
        PasswordAttemptLimiter::account_cache_key("a:b", "c"),
        PasswordAttemptLimiter::account_cache_key("a", "b:c")
    );
}
