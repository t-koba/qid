#![cfg(feature = "redis-cache")]

//! Real-Redis coverage for the [`SharedCache`] atomic replace Lua path.
//!
//! The unit suite pins the [`qid_core::MemoryCache`] semantics; this target proves the
//! Redis Lua script (`take_and_replace_if_matches`) behaves the same way against a real
//! server: commit only on a live session plus an exact pending match, mismatch leaves both
//! keys live, zero TTL stays immediately expired, and concurrent racers admit exactly one
//! winner with the result write ordered before the session delete.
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

static CASES: AtomicU64 = AtomicU64::new(0);

fn fresh_keys(scenario: &str) -> (String, String) {
    let case = CASES.fetch_add(1, Ordering::SeqCst);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let namespace = format!(
        "qid-test-take-replace:{}:{}:{scenario}:{case}",
        std::process::id(),
        stamp
    );
    (format!("{namespace}:take"), format!("{namespace}:match"))
}

fn connect(url: &str) -> RedisCache {
    RedisCache::new(url).unwrap_or_else(|_| panic!("fixture Redis connection failed"))
}

fn cleanup(cache: &RedisCache, keys: &[String]) {
    for key in keys {
        cache.delete(key);
    }
}

#[test]
#[ignore = "requires a disposable Redis at QID_TEST_REDIS_URL (CI all-features job)"]
#[allow(clippy::expect_used)]
fn redis_take_and_replace_lua_paths() {
    let url = std::env::var("QID_TEST_REDIS_URL")
        .expect("QID_TEST_REDIS_URL must point at a disposable Redis server");
    connect(&url);

    commits_only_on_exact_pending(&url);
    mismatch_leaves_both_live(&url);
    replacement_write_error_keeps_both_live(&url);
    zero_ttl_stays_immediately_expired(&url);
    concurrent_commits_have_single_winner(&url);
    get_distinguishes_missing_and_empty(&url);
}

#[allow(clippy::expect_used)]
fn commits_only_on_exact_pending(url: &str) {
    let cache = connect(url);
    let (take, matched) = fresh_keys("commit");
    cache
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    cache
        .set(&matched, b"pending".to_vec(), 60)
        .expect("fixture failed");
    assert!(
        cache
            .take_and_replace_if_matches(&take, &matched, b"pending", b"final".to_vec(), 60)
            .expect("fixture failed"),
        "exact pending must commit"
    );
    assert_eq!(cache.get(&take), None);
    assert_eq!(cache.get(&matched), Some(b"final".to_vec()));
    // Replay cannot overwrite the finalized record.
    cache
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    assert!(
        !cache
            .take_and_replace_if_matches(&take, &matched, b"pending", b"evil".to_vec(), 60)
            .expect("fixture failed")
    );
    assert_eq!(cache.get(&matched), Some(b"final".to_vec()));
    cleanup(&cache, &[take, matched]);
}

#[allow(clippy::expect_used)]
fn mismatch_leaves_both_live(url: &str) {
    let cache = connect(url);
    let (take, matched) = fresh_keys("mismatch");
    cache
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    cache
        .set(&matched, b"pending".to_vec(), 60)
        .expect("fixture failed");
    assert!(
        !cache
            .take_and_replace_if_matches(&take, &matched, b"other", b"final".to_vec(), 60)
            .expect("fixture failed")
    );
    assert_eq!(cache.get(&take), Some(b"session".to_vec()));
    assert_eq!(cache.get(&matched), Some(b"pending".to_vec()));
    assert!(
        !cache
            .take_and_replace_if_matches("absent-take", &matched, b"pending", b"final".to_vec(), 60)
            .expect("fixture failed")
    );
    assert!(
        !cache
            .take_and_replace_if_matches(&take, "absent-match", b"pending", b"final".to_vec(), 60)
            .expect("fixture failed")
    );
    assert_eq!(cache.get(&take), Some(b"session".to_vec()));
    cleanup(&cache, &[take, matched]);
}

#[allow(clippy::expect_used)]
fn replacement_write_error_keeps_both_live(url: &str) {
    let cache = connect(url);
    let (take, matched) = fresh_keys("write-error");
    cache
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    cache
        .set(&matched, b"pending".to_vec(), 60)
        .expect("fixture failed");
    assert!(
        cache
            .take_and_replace_if_matches(&take, &matched, b"pending", b"final".to_vec(), u64::MAX)
            .is_err()
    );
    assert_eq!(cache.get(&take), Some(b"session".to_vec()));
    assert_eq!(cache.get(&matched), Some(b"pending".to_vec()));
    cleanup(&cache, &[take, matched]);
}

#[allow(clippy::expect_used)]
fn zero_ttl_stays_immediately_expired(url: &str) {
    let cache = connect(url);
    let (take, matched) = fresh_keys("zero-ttl");
    cache
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    cache
        .set(&matched, b"pending".to_vec(), 60)
        .expect("fixture failed");
    assert!(
        cache
            .take_and_replace_if_matches(&take, &matched, b"pending", b"final".to_vec(), 0)
            .expect("fixture failed"),
        "zero TTL still reports the commit"
    );
    assert_eq!(cache.get(&take), None);
    assert_eq!(cache.get(&matched), None);
    cleanup(&cache, &[take, matched]);
}

#[allow(clippy::expect_used)]
fn get_distinguishes_missing_and_empty(url: &str) {
    let cache = connect(url);
    let (missing, empty) = fresh_keys("get-empty");
    // A never-written key is absent, not an empty value.
    assert_eq!(cache.get(&missing), None);
    assert_eq!(cache.get(&empty), None);
    // A stored empty value must round-trip as `Some(empty)`, distinct from
    // the absent (`None`) case above; connection or backend failures stay
    // fail-closed as `None` via `RedisCache::get`.
    cache.set(&empty, Vec::new(), 60).expect("fixture failed");
    assert_eq!(cache.get(&empty), Some(Vec::new()));
    // Removing the empty value returns the key to absent.
    cache.delete(&empty);
    assert_eq!(cache.get(&empty), None);
    cleanup(&cache, &[missing, empty]);
}

#[allow(clippy::expect_used)]
fn concurrent_commits_have_single_winner(url: &str) {
    let (take, matched) = fresh_keys("concurrent");
    let setup = connect(url);
    setup
        .set(&take, b"session".to_vec(), 60)
        .expect("fixture failed");
    setup
        .set(&matched, b"pending".to_vec(), 60)
        .expect("fixture failed");
    drop(setup);
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let take = take.clone();
            let matched = matched.clone();
            let barrier = Arc::clone(&barrier);
            let url = url.to_string();
            thread::spawn(move || {
                let cache = connect(&url);
                barrier.wait();
                cache
                    .take_and_replace_if_matches(&take, &matched, b"pending", b"final".to_vec(), 60)
                    .expect("fixture failed")
            })
        })
        .collect();
    let mut wins = 0usize;
    for handle in handles {
        if handle.join().expect("atomic worker panicked") {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "exactly one commit must win");
    let probe = connect(url);
    assert_eq!(probe.get(&take), None);
    assert_eq!(probe.get(&matched), Some(b"final".to_vec()));
    cleanup(&probe, &[take, matched]);
}
