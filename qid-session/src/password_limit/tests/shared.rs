use super::*;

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
