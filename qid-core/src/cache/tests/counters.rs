use super::super::{MemoryCache, SharedCache, parse_counter_value};
#[test]
fn counter_pair_candidates_do_not_reset_a_live_window() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    let first = cache
        .reserve_counter_pair("acct", 2, "realm", 10, 60, Ulid::new(), Ulid::new())
        .expect("first reservation")
        .expect("room below caps");
    // Different candidates (as different replica clocks would supply)
    // must not reset the live window: the stored generations return and
    // both axes keep counting.
    let second = cache
        .reserve_counter_pair("acct", 2, "realm", 10, 60, Ulid::new(), Ulid::new())
        .expect("second reservation")
        .expect("room below caps");
    assert_eq!(second.first_generation, first.first_generation);
    assert_eq!(second.second_generation, first.second_generation);
    // The budget is spent after two admissions; a third is denied and
    // spends neither axis.
    assert!(
        cache
            .reserve_counter_pair("acct", 2, "realm", 10, 60, Ulid::new(), Ulid::new())
            .expect("third reservation")
            .is_none()
    );
}

#[test]
fn unrepresentable_pair_ttl_does_not_partially_reserve() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    let initial = cache
        .reserve_counter_pair("acct", 5, "realm", 5, 60, Ulid::new(), Ulid::new())
        .expect("initial reservation")
        .expect("room below caps");

    assert!(
        cache
            .reserve_counter_pair(
                "acct",
                5,
                "new-realm",
                5,
                u64::MAX,
                Ulid::new(),
                Ulid::new(),
            )
            .is_err()
    );

    let (account_count, account_generation) =
        parse_counter_value(&cache.get("acct").expect("account counter remains"))
            .expect("valid account counter");
    assert_eq!(
        account_count, 1,
        "failed reservation must not increment account"
    );
    assert_eq!(account_generation, initial.first_generation);
    assert!(cache.get("new-realm").is_none());
}

#[test]
fn counter_pair_same_key_zero_limit_denies_without_creating_a_counter() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    assert!(
        cache
            .reserve_counter_pair("zero", 0, "zero", 5, 60, Ulid::new(), Ulid::new())
            .expect("zero-limit reservation")
            .is_none()
    );
    assert!(cache.get("zero").is_none());

    assert!(
        cache
            .reserve_counter_pair("zero", 5, "zero", 0, 60, Ulid::new(), Ulid::new())
            .expect("zero-limit reservation")
            .is_none()
    );
    assert!(cache.get("zero").is_none());
}

#[test]
fn counter_pair_ttl_expiry_creates_a_different_generation() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    let first = cache
        .reserve_counter_pair("acct", 5, "realm", 5, 1, Ulid::new(), Ulid::new())
        .expect("first reservation")
        .expect("room below caps");
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let second = cache
        .reserve_counter_pair("acct", 5, "realm", 5, 1, Ulid::new(), Ulid::new())
        .expect("second reservation")
        .expect("TTL expiry must admit again");
    assert_ne!(
        second.first_generation, first.first_generation,
        "TTL expiry must create a different generation"
    );
    assert_ne!(
        second.second_generation, first.second_generation,
        "TTL expiry must create a different generation"
    );
}

#[test]
fn counter_pair_stale_release_keeps_the_newer_window() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    let stale = cache
        .reserve_counter_pair("acct", 2, "realm", 2, 1, Ulid::new(), Ulid::new())
        .expect("stale reservation")
        .expect("room below caps");
    std::thread::sleep(std::time::Duration::from_millis(1_200));
    let fresh = cache
        .reserve_counter_pair("acct", 2, "realm", 2, 1, Ulid::new(), Ulid::new())
        .expect("fresh reservation")
        .expect("new window admits");
    assert_ne!(fresh.first_generation, stale.first_generation);
    // Refunding the stale generations must leave the newer window alone,
    // even though wall-clock timestamps could repeat.
    cache
        .release_counter_pair(
            "acct",
            stale.first_generation,
            "realm",
            stale.second_generation,
            1,
        )
        .expect("stale release");
    // The fresh window still holds one count, so one more fits and the
    // next is denied.
    assert!(
        cache
            .reserve_counter_pair("acct", 2, "realm", 2, 1, Ulid::new(), Ulid::new())
            .expect("reservation")
            .is_some()
    );
    assert!(
        cache
            .reserve_counter_pair("acct", 2, "realm", 2, 1, Ulid::new(), Ulid::new())
            .expect("reservation")
            .is_none()
    );
    let _ = fresh;
}

#[test]
fn counter_pair_single_key_counts_once_and_refunds_once() {
    use ulid::Ulid;
    let cache = MemoryCache::new();
    let first = cache
        .reserve_counter_pair("same", 2, "same", 5, 60, Ulid::new(), Ulid::new())
        .expect("reservation")
        .expect("room below caps");
    assert_eq!(first.first_generation, first.second_generation);
    let second = cache
        .reserve_counter_pair("same", 2, "same", 5, 60, Ulid::new(), Ulid::new())
        .expect("reservation")
        .expect("room below caps");
    assert_eq!(second.first_generation, first.first_generation);
    // Tighter bound (2) is spent; a third is denied.
    assert!(
        cache
            .reserve_counter_pair("same", 2, "same", 5, 60, Ulid::new(), Ulid::new())
            .expect("reservation")
            .is_none()
    );
    // Refunding one admission frees exactly one slot.
    cache
        .release_counter_pair(
            "same",
            first.first_generation,
            "same",
            first.second_generation,
            60,
        )
        .expect("release");
    assert!(
        cache
            .reserve_counter_pair("same", 2, "same", 5, 60, Ulid::new(), Ulid::new())
            .expect("reservation")
            .is_some()
    );
}
