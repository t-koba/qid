use super::super::{
    CacheEntry, CacheExpiryReaper, CacheExpiryState, CacheStore, MemoryCache, SessionCache,
    SharedCache, cache_expiry_reaper, cache_store_id,
};
use std::sync::{Arc, Barrier, Condvar, Mutex, Weak};
use std::time::{Duration, Instant};
#[test]

fn session_cache_put_rejects_unrepresentable_ttl_without_panicking() {
    let mut cache = SessionCache::new(4);
    cache.put("too-long".to_string(), b"value".to_vec(), u64::MAX);
    assert_eq!(cache.get("too-long"), None);

    cache.put("ordinary".to_string(), b"value".to_vec(), 60);
    assert_eq!(cache.get("ordinary"), Some(b"value".to_vec()));
}

#[test]
fn memory_cache_keeps_zero_ttl_immediately_expired() {
    let cache = MemoryCache::new();
    cache.set("expired", b"prior".to_vec(), 60).unwrap();
    cache.set("expired", b"value".to_vec(), 0).unwrap();

    assert_eq!(cache.get("expired"), None);
    let store = cache.store.lock().unwrap_or_else(|e| e.into_inner());
    assert!(store.entries.is_empty());
    assert!(store.expirations.is_empty());
}

#[test]
fn memory_cache_rejects_unrepresentable_set_without_mutating_store() {
    let cache = MemoryCache::new();
    cache.set("prior", b"kept".to_vec(), 60).unwrap();

    let error = cache
        .set("too-long", b"value".to_vec(), u64::MAX)
        .expect_err("unrepresentable TTL must fail");
    assert!(
        error.message().contains("monotonic"),
        "unexpected overflow error: {}",
        error.message()
    );
    // The failed write leaves the prior entry intact and the cache usable.
    assert_eq!(cache.get("prior"), Some(b"kept".to_vec()));
    assert_eq!(cache.get("too-long"), None);
    cache
        .set("ordinary", b"value".to_vec(), 60)
        .expect("unrepresentable TTL must not poison the cache mutex");
    assert_eq!(cache.get("ordinary"), Some(b"value".to_vec()));
    assert_eq!(cache.get("prior"), Some(b"kept".to_vec()));
}

#[test]
fn memory_cache_rejects_unrepresentable_atomic_ttl_without_poisoning_store() {
    let cache = MemoryCache::new();

    assert!(
        cache
            .set_if_absent("too-long", b"value".to_vec(), u64::MAX)
            .is_err()
    );
    assert!(
        cache
            .set_if_absent("ordinary", b"value".to_vec(), 60)
            .expect("unrepresentable TTL must not poison the cache mutex")
    );
    assert_eq!(cache.get("ordinary"), Some(b"value".to_vec()));
}

#[test]
fn memory_cache_reclaims_expired_entries_while_idle() {
    use std::time::{Duration, Instant};

    let cache = MemoryCache::new();
    cache.set("idle-expired", b"value".to_vec(), 1).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let store = cache.store.lock().unwrap_or_else(|e| e.into_inner());
        if store.entries.is_empty() {
            assert!(store.expirations.is_empty());
            return;
        }
        drop(store);
        assert!(
            Instant::now() < deadline,
            "idle cache entry was not reclaimed"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn memory_cache_keeps_expiry_index_consistent_across_mutations() {
    let cache = MemoryCache::new();
    cache.set("overwritten", b"old".to_vec(), 3_600).unwrap();
    cache.set("overwritten", b"new".to_vec(), 7_200).unwrap();
    cache.set("deleted", b"delete".to_vec(), 3_600).unwrap();
    cache.delete("deleted");
    cache.set("taken", b"once".to_vec(), 3_600).unwrap();
    assert_eq!(cache.take("taken"), Some(b"once".to_vec()));

    assert!(
        !cache
            .set_if_absent("overwritten", b"duplicate".to_vec(), 3_600)
            .unwrap()
    );
    assert!(
        cache
            .set_if_absent("new", b"fresh".to_vec(), 3_600)
            .unwrap()
    );
    let store = cache.store.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(store.entries.len(), 2);
    assert_eq!(
        store
            .expirations
            .values()
            .map(|keys| keys.len())
            .sum::<usize>(),
        2
    );
    assert_eq!(store.entries["overwritten"].value, b"new");
}

#[test]
fn memory_cache_reaper_tracks_deadline_changes_and_drop() {
    let cache = MemoryCache::new();
    let id = cache_store_id(&cache.store);
    cache.set("early", b"early".to_vec(), 3_600).unwrap();
    cache.set("later", b"later".to_vec(), 7_200).unwrap();
    assert_eq!(
        Arc::strong_count(&cache.store),
        1,
        "reaper must keep only a weak store reference"
    );
    let early_deadline = cache.store.lock().unwrap().next_expiration().unwrap();
    {
        let state = cache_expiry_reaper().state.lock().unwrap();
        assert_eq!(state.scheduled.get(&id), Some(&early_deadline));
        assert!(state.deadlines[&early_deadline].contains(&id));
    }

    cache.delete("early");
    let later_deadline = cache.store.lock().unwrap().next_expiration().unwrap();
    assert!(later_deadline > early_deadline);
    {
        let state = cache_expiry_reaper().state.lock().unwrap();
        assert_eq!(state.scheduled.get(&id), Some(&later_deadline));
        assert!(
            !state
                .deadlines
                .get(&early_deadline)
                .is_some_and(|ids| ids.contains(&id))
        );
    }

    cache.set("latest", b"latest".to_vec(), 10_800).unwrap();
    assert_eq!(cache.take("later"), Some(b"later".to_vec()));
    let latest_deadline = cache.store.lock().unwrap().next_expiration().unwrap();
    {
        let state = cache_expiry_reaper().state.lock().unwrap();
        assert_eq!(state.scheduled.get(&id), Some(&latest_deadline));
    }
    // CacheStoreId uses the Arc address, which another parallel test may reuse.
    let dropped_store = Arc::downgrade(&cache.store);
    drop(cache);
    let state = cache_expiry_reaper().state.lock().unwrap();
    let registered = state.stores.get(&id);
    assert!(
        !registered.is_some_and(|store| Weak::ptr_eq(store, &dropped_store)),
        "the reaper must not retain the dropped store registration"
    );
    if registered.is_none() {
        assert!(!state.scheduled.contains_key(&id));
        assert!(state.deadlines.values().all(|ids| !ids.contains(&id)));
    }
}

#[test]
fn memory_cache_reaper_deadlines_follow_concurrent_mutations() {
    const WORKERS: usize = 8;
    let cache = Arc::new(MemoryCache::new());
    let barrier = Arc::new(Barrier::new(WORKERS));
    std::thread::scope(|scope| {
        for worker in 0..WORKERS {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&barrier);
            scope.spawn(move || {
                barrier.wait();
                for index in 0..200 {
                    let key = format!("{worker}-{}", index % 7);
                    cache
                        .set(&key, vec![worker as u8], 3_600 + (index % 60) as u64)
                        .unwrap();
                    let _ = cache.get(&key);
                    if index % 2 == 0 {
                        cache.delete(&key);
                    }
                    if index % 3 == 0 {
                        let _ = cache.take(&key);
                    }
                    if index % 5 == 0 {
                        cache.set_if_absent(&key, vec![index as u8], 7_200).unwrap();
                    }
                }
            });
        }
    });

    let id = cache_store_id(&cache.store);
    let expected = cache.store.lock().unwrap().next_expiration();
    let state = cache_expiry_reaper().state.lock().unwrap();
    assert_eq!(state.scheduled.get(&id).copied(), expected);
    assert_eq!(
        state
            .deadlines
            .values()
            .filter(|ids| ids.contains(&id))
            .count(),
        usize::from(expected.is_some()),
        "a cache must have exactly one deadline-index entry"
    );
    drop(state);
    // CacheStoreId uses the Arc address, which another parallel test may reuse.
    let dropped_store = Arc::downgrade(&cache.store);
    drop(cache);
    let state = cache_expiry_reaper().state.lock().unwrap();
    assert!(
        !state
            .stores
            .get(&id)
            .is_some_and(|store| Weak::ptr_eq(store, &dropped_store)),
        "the reaper must not retain the dropped store registration"
    );
    if !state.stores.contains_key(&id) {
        assert!(!state.scheduled.contains_key(&id));
    }
}

#[test]
fn memory_cache_reaper_keeps_a_reused_registration_after_a_stale_due_visit() {
    let reaper = CacheExpiryReaper {
        state: Mutex::new(CacheExpiryState::default()),
        changed: Condvar::new(),
    };
    let old_store = Arc::new(Mutex::new(CacheStore::default()));
    let id = cache_store_id(&old_store);
    let expired_at = Instant::now() - Duration::from_secs(1);
    reaper.register(&old_store);
    reaper.update_deadline(id, Some(expired_at));
    {
        let mut state = reaper.state.lock().unwrap();
        let (deadline, due) = state.deadlines.pop_first().unwrap();
        assert_eq!(deadline, expired_at);
        assert!(due.contains(&id));
        for due_id in due {
            state.scheduled.remove(&due_id);
        }
    }
    reaper.unregister(&old_store);
    drop(old_store);

    // Reproduce the vulnerable interleaving deterministically: the stale
    // due lookup misses after drop, then a new store takes the same ID
    // before the stale cleanup runs.
    assert!(reaper.lookup_due_store(id).is_none());
    let new_store = Arc::new(Mutex::new(CacheStore::default()));
    new_store.lock().unwrap().insert(
        "expires".to_string(),
        CacheEntry {
            value: b"new cache".to_vec(),
            expires_at: expired_at,
        },
    );
    {
        // Reuse the old ID deterministically instead of relying on allocator
        // address reuse to reproduce the registration race.
        reaper
            .state
            .lock()
            .unwrap()
            .stores
            .insert(id, Arc::downgrade(&new_store));
    }
    reaper.remove_dead_store(id);
    assert!(
        reaper
            .state
            .lock()
            .unwrap()
            .stores
            .get(&id)
            .and_then(Weak::upgrade)
            .is_some_and(|registered| Arc::ptr_eq(&registered, &new_store))
    );
    reaper.update_deadline(id, Some(expired_at));
    {
        let mut state = reaper.state.lock().unwrap();
        let (deadline, due) = state.deadlines.pop_first().unwrap();
        assert_eq!(deadline, expired_at);
        assert!(due.contains(&id));
        for due_id in due {
            state.scheduled.remove(&due_id);
        }
    }

    reaper.process_due_cache(id);

    let store = new_store.lock().unwrap();
    assert!(store.entries.is_empty());
    assert!(store.expirations.is_empty());
    drop(store);
    let state = reaper.state.lock().unwrap();
    assert!(
        state
            .stores
            .get(&id)
            .and_then(Weak::upgrade)
            .is_some_and(|registered| Arc::ptr_eq(&registered, &new_store))
    );
    assert!(!state.scheduled.contains_key(&id));
}

#[test]
fn memory_cache_reaper_visits_only_due_store_among_thousand_idle_caches() {
    const CACHE_COUNT: usize = 1_000;
    let caches: Vec<_> = (0..CACHE_COUNT)
        .map(|index| {
            let cache = MemoryCache::new();
            cache.set(&format!("live-{index}"), vec![1], 3_600).unwrap();
            cache
        })
        .collect();
    caches[0].set("short", vec![2], 1).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let store = caches[0].store.lock().unwrap();
        if store.reaper_visits > 0 {
            assert!(!store.entries.contains_key("short"));
            break;
        }
        drop(store);
        assert!(
            Instant::now() < deadline,
            "reaper did not process the due cache"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let visits: usize = caches
        .iter()
        .map(|cache| cache.store.lock().unwrap().reaper_visits)
        .sum();
    assert_eq!(visits, 1, "expiry swept unrelated live-but-idle caches");
    for cache in &caches[1..] {
        let store = cache.store.lock().unwrap();
        assert_eq!(store.reaper_visits, 0);
        assert_eq!(store.entries.len(), 1);
    }
}
