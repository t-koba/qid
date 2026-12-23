use super::super::{MemoryCache, SharedCache};
use std::sync::{Arc, Barrier};
#[test]
fn take_and_replace_commits_only_on_exact_pending() {
    let cache = MemoryCache::new();
    cache.set("take", b"session".to_vec(), 60).unwrap();
    cache.set("match", b"pending".to_vec(), 60).unwrap();
    assert!(
        cache
            .take_and_replace_if_matches("take", "match", b"pending", b"final".to_vec(), 60)
            .unwrap(),
        "exact pending must commit"
    );
    assert_eq!(cache.get("take"), None);
    assert_eq!(cache.get("match"), Some(b"final".to_vec()));
    // Replay cannot overwrite the finalized record.
    cache.set("take", b"session".to_vec(), 60).unwrap();
    assert!(
        !cache
            .take_and_replace_if_matches("take", "match", b"pending", b"evil".to_vec(), 60)
            .unwrap()
    );
    assert_eq!(cache.get("match"), Some(b"final".to_vec()));
    assert_eq!(cache.get("take"), Some(b"session".to_vec()));
}

#[test]
fn take_and_replace_mismatch_leaves_both_unchanged() {
    let cache = MemoryCache::new();
    cache.set("take", b"session".to_vec(), 60).unwrap();
    cache.set("match", b"pending".to_vec(), 60).unwrap();
    // Wrong expected bytes leave both keys live.
    assert!(
        !cache
            .take_and_replace_if_matches("take", "match", b"other", b"final".to_vec(), 60)
            .unwrap()
    );
    assert_eq!(cache.get("take"), Some(b"session".to_vec()));
    assert_eq!(cache.get("match"), Some(b"pending".to_vec()));
    // Missing take key commits nothing.
    assert!(
        !cache
            .take_and_replace_if_matches("missing", "match", b"pending", b"final".to_vec(), 60)
            .unwrap()
    );
    assert_eq!(cache.get("match"), Some(b"pending".to_vec()));
    // Missing match key consumes nothing.
    assert!(
        !cache
            .take_and_replace_if_matches("take", "absent", b"pending", b"final".to_vec(), 60)
            .unwrap()
    );
    assert_eq!(cache.get("take"), Some(b"session".to_vec()));
    // Aliased keys have ambiguous consume/replace semantics and fail closed.
    assert!(
        cache
            .take_and_replace_if_matches("take", "take", b"session", b"final".to_vec(), 60)
            .is_err()
    );
    assert_eq!(cache.get("take"), Some(b"session".to_vec()));
}

#[test]
fn take_and_replace_zero_ttl_consumes_and_expires() {
    let cache = MemoryCache::new();
    cache.set("take", b"session".to_vec(), 60).unwrap();
    cache.set("match", b"pending".to_vec(), 60).unwrap();
    assert!(
        cache
            .take_and_replace_if_matches("take", "match", b"pending", b"final".to_vec(), 0)
            .unwrap(),
        "zero TTL still reports the commit"
    );
    assert_eq!(cache.get("take"), None);
    assert_eq!(
        cache.get("match"),
        None,
        "zero TTL stays immediately expired"
    );
}

#[test]
fn take_and_replace_rejects_unrepresentable_ttl_without_mutation() {
    let cache = MemoryCache::new();
    cache.set("take", b"session".to_vec(), 60).unwrap();
    cache.set("match", b"pending".to_vec(), 60).unwrap();
    assert!(
        cache
            .take_and_replace_if_matches("take", "match", b"pending", b"final".to_vec(), u64::MAX)
            .is_err()
    );
    assert_eq!(cache.get("take"), Some(b"session".to_vec()));
    assert_eq!(cache.get("match"), Some(b"pending".to_vec()));
    assert!(
        cache
            .take_and_replace_if_matches("take", "match", b"pending", b"final".to_vec(), 60)
            .unwrap(),
        "overflow must not poison the cache"
    );
}

#[test]
fn take_and_replace_concurrent_single_winner() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let cache = Arc::new(MemoryCache::new());
    cache.set("take", b"session".to_vec(), 60).unwrap();
    cache.set("match", b"pending".to_vec(), 60).unwrap();
    let wins = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let cache = Arc::clone(&cache);
            let wins = Arc::clone(&wins);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                if cache
                    .take_and_replace_if_matches("take", "match", b"pending", b"final".to_vec(), 60)
                    .unwrap()
                {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("atomic worker panicked");
    }
    assert_eq!(
        wins.load(Ordering::SeqCst),
        1,
        "exactly one commit must win"
    );
    assert_eq!(cache.get("take"), None);
    assert_eq!(cache.get("match"), Some(b"final".to_vec()));
}
