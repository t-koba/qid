#![cfg(feature = "redis-cache")]

//! Real-Redis coverage for the [`SharedCache`] counter-pair Lua paths.
//!
//! The unit suite pins the [`qid_core::MemoryCache`] semantics; this target proves the
//! Redis Lua scripts (`reserve_counter_pair` / `release_counter_pair`) behave
//! the same way against a real server: atomic two-key admission, refusal that
//! spends neither axis, refunds of exactly the reserved windows, and stale
//! refunds that never touch a newer window.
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
use std::time::{SystemTime, UNIX_EPOCH};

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

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The raw `count:window_start` counter behind `key`, if any.
fn counter(cache: &RedisCache, key: &str) -> Option<(u32, u64)> {
    let raw = cache.get(key)?;
    let text = String::from_utf8(raw).ok()?;
    let (count, start) = text.split_once(':')?;
    Some((count.parse().ok()?, start.parse().ok()?))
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
    old_window_refund_keeps_newer_window(&url);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn denied_by_either_axis_leaves_other_untouched(url: &str) {
    let window = 60u64;
    let now = now_seconds();
    let cache = connect(url);

    // The first axis fills first: the next admission is denied and the
    // second axis must still hold exactly its two earlier admissions.
    let (first, second) = fresh_keys("denied-by-first");
    for _ in 0..2 {
        assert!(
            cache
                .reserve_counter_pair(&first, 2, &second, 10, window, now)
                .expect("pair reservation failed")
                .is_some(),
            "admission below both caps must succeed"
        );
    }
    assert!(
        cache
            .reserve_counter_pair(&first, 2, &second, 10, window, now)
            .expect("pair reservation failed")
            .is_none(),
        "admission past the first cap must be denied"
    );
    assert_eq!(counter(&cache, &first), Some((2, now)));
    assert_eq!(
        counter(&cache, &second),
        Some((2, now)),
        "a denial must not spend the other axis"
    );

    // Mirror image: the second axis fills first and the first axis is
    // left exactly where it was.
    let (third, fourth) = fresh_keys("denied-by-second");
    for _ in 0..3 {
        assert!(
            cache
                .reserve_counter_pair(&third, 10, &fourth, 3, window, now)
                .expect("pair reservation failed")
                .is_some(),
            "admission below both caps must succeed"
        );
    }
    assert!(
        cache
            .reserve_counter_pair(&third, 10, &fourth, 3, window, now)
            .expect("pair reservation failed")
            .is_none(),
        "admission past the second cap must be denied"
    );
    assert_eq!(
        counter(&cache, &third),
        Some((3, now)),
        "a denial must not spend the other axis"
    );
    assert_eq!(counter(&cache, &fourth), Some((3, now)));

    cleanup(&cache, &[first, second, third, fourth]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn concurrent_pair_reservations_never_exceed_cap(url: &str) {
    let window = 60u64;
    let now = now_seconds();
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
                    .reserve_counter_pair(&first, cap, &second, cap, window, now)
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
    assert_eq!(counter(&probe, &first), Some((cap, now)));
    assert_eq!(counter(&probe, &second), Some((cap, now)));
    cleanup(&probe, &[first, second]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn successful_refund_decrements_both_windows(url: &str) {
    let window = 60u64;
    let now = now_seconds();
    let cache = connect(url);
    let (first, second) = fresh_keys("refund");

    let windows = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, now)
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    let second_windows = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, now)
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");
    assert_eq!(counter(&cache, &first), Some((2, now)));
    assert_eq!(counter(&cache, &second), Some((2, now)));

    cache
        .release_counter_pair(
            &first,
            windows.first_window_start,
            &second,
            windows.second_window_start,
            window,
            now,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), Some((1, now)));
    assert_eq!(counter(&cache, &second), Some((1, now)));

    cache
        .release_counter_pair(
            &first,
            second_windows.first_window_start,
            &second,
            second_windows.second_window_start,
            window,
            now,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), None);
    assert_eq!(counter(&cache, &second), None);

    // The refunded room admits again.
    assert!(
        cache
            .reserve_counter_pair(&first, 4, &second, 4, window, now)
            .expect("pair reservation failed")
            .is_some(),
        "refunded room must admit again"
    );
    cleanup(&cache, &[first, second]);
}

#[allow(clippy::expect_used)] // Fixture setup failures are test failures.
fn old_window_refund_keeps_newer_window(url: &str) {
    let window = 60u64;
    let old_now = now_seconds();
    let cache = connect(url);
    let (first, second) = fresh_keys("stale-refund");

    let old = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, old_now)
        .expect("pair reservation failed")
        .expect("admission below both caps must succeed");

    // The injected clock moves past the window, so the next admission opens
    // fresh windows without waiting on real time.
    let new_now = old_now + window + 1;
    let current = cache
        .reserve_counter_pair(&first, 4, &second, 4, window, new_now)
        .expect("pair reservation failed")
        .expect("an expired window must admit again");
    assert_eq!(current.first_window_start, new_now);
    assert_eq!(current.second_window_start, new_now);

    // Refunding the stale reservation must leave the newer window alone.
    cache
        .release_counter_pair(
            &first,
            old.first_window_start,
            &second,
            old.second_window_start,
            window,
            new_now,
        )
        .expect("pair release failed");
    assert_eq!(counter(&cache, &first), Some((1, new_now)));
    assert_eq!(counter(&cache, &second), Some((1, new_now)));

    cleanup(&cache, &[first, second]);
}
