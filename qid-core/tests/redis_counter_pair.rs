#![cfg(feature = "redis-cache")]

//! Real-Redis coverage for the [`SharedCache`] counter-pair Lua paths.
//!
//! The unit suite pins the [`qid_core::MemoryCache`] semantics; this target proves the
//! Redis Lua scripts (`reserve_counter_pair` / `release_counter_pair`) behave
//! the same way against a real server: atomic two-key admission, refusal that
//! spends neither axis, refunds of exactly the reserved generations, and stale
//! refunds that never touch a newer window.
//!
//! Cache TTL (Redis key expiration) is authoritative: no caller wall clock is
//! consulted. A missing key opens a new window with the caller-supplied
//! candidate generation; a live key keeps its stored generation and TTL.
//!
//! The test is `ignored` so ordinary runs (including
//! `cargo test --workspace --all-targets --all-features`) never need Redis.
//! The CI all-features job provides a disposable Redis service and runs this
//! target explicitly with `--ignored` and `QID_TEST_REDIS_URL` set. Failing to
//! connect (unset URL or unreachable server) is a test failure, never a skip.
//! Never point `QID_TEST_REDIS_URL` at production data.

use qid_core::cache::{SharedCache, redis_cache::RedisCache};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicU64, Ordering},
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use ulid::Ulid;

/// Case counter so every section reserves under its own key namespace.
static CASES: AtomicU64 = AtomicU64::new(0);

/// Two fresh keys sharing one unique namespace for one scenario.
fn fresh_keys(scenario: &str) -> (String, String) {
    let case = CASES.fetch_add(1, Ordering::SeqCst);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let namespace = format!(
        "qid-test-counter-pair:{}:{}:{scenario}:{case}",
        std::process::id(),
        stamp
    );
    (format!("{namespace}:first"), format!("{namespace}:second"))
}

fn connect(url: &str) -> RedisCache {
    RedisCache::new(url).unwrap_or_else(|_| panic!("fixture Redis connection failed"))
}

/// The raw `count:generation` counter behind `key`, if any.
fn counter(cache: &RedisCache, key: &str) -> Option<(u32, Ulid)> {
    let raw = cache.get(key)?;
    let text = String::from_utf8(raw).ok()?;
    let (count, generation) = text.split_once(':')?;
    Some((count.parse().ok()?, Ulid::from_string(generation).ok()?))
}

fn cleanup(cache: &RedisCache, keys: &[String]) {
    for key in keys {
        cache.delete(key);
    }
}

#[test]
#[ignore = "requires a disposable Redis at QID_TEST_REDIS_URL (CI all-features job)"]
#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn redis_counter_pair_lua_paths() {
    let url = std::env::var("QID_TEST_REDIS_URL")
        .expect("QID_TEST_REDIS_URL must point at a disposable Redis server");
    // Fail fast when no server answers: an explicit run without Redis is an
    // error, never a silent pass.
    connect(&url);

    denied_by_either_axis_leaves_other_untouched(&url);
    concurrent_pair_reservations_never_exceed_cap(&url);
    successful_refund_decrements_both_windows(&url);
    same_key_counter_uses_tighter_cap_and_rejects_zero(&url);
    ttl_expiry_creates_new_generation_and_stale_refund_keeps_newer(&url);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn denied_by_either_axis_leaves_other_untouched(url: &str) {
    let window = 60u64;
    let cache = connect(url);

    // The first axis fills first: the next admission is denied and the
    // second axis must still hold exactly its two earlier admissions.
    // Each reservation supplies fresh candidates; a live window keeps its
    // stored generation instead of resetting.
    let (first, second) = fresh_keys("denied-by-first");
    let initial = cache
        .reserve_counter_pair(&first, 2, &second, 10, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    let again = cache
        .reserve_counter_pair(&first, 2, &second, 10, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    assert_eq!(again.first_generation, initial.first_generation);
    assert_eq!(again.second_generation, initial.second_generation);
    assert!(
        cache
            .reserve_counter_pair(&first, 2, &second, 10, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_none(),
        "admission past the first cap must be denied"
    );
    assert_eq!(
        counter(&cache, &first).map(|(count, _)| count),
        Some(2),
        "denied admission must not change the count"
    );
    assert_eq!(
        counter(&cache, &first).map(|(_, generation)| generation),
        Some(initial.first_generation)
    );
    assert_eq!(
        counter(&cache, &second).map(|(count, _)| count),
        Some(2),
        "a denial must not spend the other axis"
    );
    assert_eq!(
        counter(&cache, &second).map(|(_, generation)| generation),
        Some(initial.second_generation)
    );

    // Mirror image: the second axis fills first and the first axis is
    // left exactly where it was.
    let (third, fourth) = fresh_keys("denied-by-second");
    let initial = cache
        .reserve_counter_pair(&third, 10, &fourth, 3, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    for _ in 1..3 {
        let windows = cache
            .reserve_counter_pair(&third, 10, &fourth, 3, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .expect("admission below both caps must succeed");
        assert_eq!(windows.first_generation, initial.first_generation);
        assert_eq!(windows.second_generation, initial.second_generation);
    }
    assert!(
        cache
            .reserve_counter_pair(&third, 10, &fourth, 3, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_none(),
        "admission past the second cap must be denied"
    );
    assert_eq!(
        counter(&cache, &third).map(|(count, _)| count),
        Some(3),
        "a denial must not spend the other axis"
    );
    assert_eq!(counter(&cache, &fourth).map(|(count, _)| count), Some(3));

    cleanup(&cache, &[first, second, third, fourth]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn concurrent_pair_reservations_never_exceed_cap(url: &str) {
    let window = 60u64;
    let (first, second) = fresh_keys("concurrent");
    let cap = 5u32;
    let threads = 16usize;
    let barrier = Arc::new(Barrier::new(threads));
    // Open all connections before creating the barrier, so a connection
    // failure cannot strand other workers waiting for a missing participant.
    let caches: Vec<_> = (0..threads).map(|_| Arc::new(connect(url))).collect();
    let handles: Vec<_> = caches
        .into_iter()
        .map(|cache| {
            let first = first.clone();
            let second = second.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                // Each racer owns an independent connection, so the Lua
                // scripts—not a client-side lock—serialize the admissions.
                barrier.wait();
                cache
                    .reserve_counter_pair(
                        &first,
                        cap,
                        &second,
                        cap,
                        window,
                        Ulid::new(),
                        Ulid::new(),
                    )
                    .expect("pair reservation failed")
                    .is_some()
            })
        })
        .collect();
    let mut admitted = 0usize;
    for handle in handles {
        if handle.join().expect("reservation worker panicked") {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, cap as usize,
        "exactly one admission per unit of cap must succeed"
    );

    let probe = connect(url);
    assert_eq!(counter(&probe, &first).map(|(count, _)| count), Some(cap));
    assert_eq!(counter(&probe, &second).map(|(count, _)| count), Some(cap));
    cleanup(&probe, &[first, second]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn successful_refund_decrements_both_windows(url: &str) {
    let window = 60u64;
    let cache = connect(url);
    let (first, second) = fresh_keys("refund");

    let windows = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    let second_windows = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    assert_eq!(second_windows.first_generation, windows.first_generation);
    assert_eq!(second_windows.second_generation, windows.second_generation);
    assert_eq!(counter(&cache, &first).map(|(count, _)| count), Some(2));
    assert_eq!(counter(&cache, &second).map(|(count, _)| count), Some(2));

    cache
        .release_counter_pair(
            &first,
            windows.first_generation,
            &second,
            windows.second_generation,
            window,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), Some((1, windows.first_generation)));
    assert_eq!(
        counter(&cache, &second),
        Some((1, windows.second_generation))
    );

    cache
        .release_counter_pair(
            &first,
            second_windows.first_generation,
            &second,
            second_windows.second_generation,
            window,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), None);
    assert_eq!(counter(&cache, &second), None);

    // The refunded room admits again.
    assert!(
        cache
            .reserve_counter_pair(&first, 4, &second, 4, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_some(),
        "refunded room must admit again"
    );
    cleanup(&cache, &[first, second]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn same_key_counter_uses_tighter_cap_and_rejects_zero(url: &str) {
    let window = 60u64;
    let cache = connect(url);
    let (key, _) = fresh_keys("same-key");

    assert!(
        cache
            .reserve_counter_pair(&key, 0, &key, 5, window, Ulid::new(), Ulid::new())
            .expect("zero-limit reservation failed")
            .is_none()
    );
    assert!(
        counter(&cache, &key).is_none(),
        "zero limit must not create a counter"
    );

    let first = cache
        .reserve_counter_pair(&key, 2, &key, 5, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("admission below the tighter cap must succeed");
    let second = cache
        .reserve_counter_pair(&key, 2, &key, 5, window, Ulid::new(), Ulid::new())
        .expect("pair reservation failed")
        .expect("second admission below the tighter cap must succeed");
    assert_eq!(first.first_generation, first.second_generation);
    assert_eq!(second.first_generation, first.first_generation);
    assert!(
        cache
            .reserve_counter_pair(&key, 2, &key, 5, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_none()
    );
    assert_eq!(counter(&cache, &key), Some((2, first.first_generation)));

    cache
        .release_counter_pair(
            &key,
            first.first_generation,
            &key,
            first.second_generation,
            window,
        )
        .expect("single-key refund failed");
    assert_eq!(counter(&cache, &key), Some((1, first.first_generation)));
    assert!(
        cache
            .reserve_counter_pair(&key, 2, &key, 5, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_some()
    );
    assert!(
        cache
            .reserve_counter_pair(&key, 2, &key, 5, window, Ulid::new(), Ulid::new())
            .expect("pair reservation failed")
            .is_none()
    );

    cleanup(&cache, &[key]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn ttl_expiry_creates_new_generation_and_stale_refund_keeps_newer(url: &str) {
    let expired_window = 1u64;
    // Keep the replacement alive across follow-up Redis calls and runner pauses;
    // cleanup below still bounds the fixture lifetime.
    let replacement_window = 60u64;
    let cache = connect(url);
    let (first, second) = fresh_keys("stale-refund");

    let old = cache
        .reserve_counter_pair(
            &first,
            4,
            &second,
            4,
            expired_window,
            Ulid::new(),
            Ulid::new(),
        )
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");

    // Real TTL expiry opens fresh windows without any caller clock input.
    thread::sleep(Duration::from_secs(2));
    let current = cache
        .reserve_counter_pair(
            &first,
            4,
            &second,
            4,
            replacement_window,
            Ulid::new(),
            Ulid::new(),
        )
        .expect("pair reservation failed")
        .expect("an expired window must admit again");
    assert_ne!(
        current.first_generation, old.first_generation,
        "TTL expiry must create a different generation"
    );
    assert_ne!(
        current.second_generation, old.second_generation,
        "TTL expiry must create a different generation"
    );

    // Refunding the stale reservation must leave the newer window alone.
    cache
        .release_counter_pair(
            &first,
            old.first_generation,
            &second,
            old.second_generation,
            expired_window,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), Some((1, current.first_generation)));
    assert_eq!(
        counter(&cache, &second),
        Some((1, current.second_generation))
    );

    cleanup(&cache, &[first, second]);
}
