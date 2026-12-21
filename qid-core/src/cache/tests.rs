use super::{
    ASSERTION_SCOPE_OAUTH_JWT_BEARER, ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT,
    ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, CacheEntry, CacheExpiryReaper, CacheExpiryState,
    CacheStore, DpopState, MemoryCache, SessionCache, SharedCache, assertion_replay_key,
    cache_expiry_reaper, cache_store_id, parse_counter_value,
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

#[test]
fn replay_key_is_single_use_until_expiry() {
    let state = DpopState::new();
    state
        .record_replay_key("saml:resp:assert", 1_100, 1_000, "replay")
        .unwrap();
    let replay = state
        .record_replay_key("saml:resp:assert", 1_100, 1_001, "replay")
        .unwrap_err();
    assert!(replay.message().contains("replay"));
}

#[test]
fn replay_key_recording_does_not_evict_live_jti_entries() {
    let state = DpopState::new();
    state.record_jti("jwt-jti", 1_000, 1_000).unwrap();
    state
        .record_replay_key("saml:resp:assert", 1_300, 1_001, "saml replay")
        .unwrap();
    let replay = state.record_jti("jwt-jti", 1_000, 1_002).unwrap_err();
    assert!(replay.message().contains("already used"));
}

#[test]
fn concurrent_nonce_consumers_have_exactly_one_winner() {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    const RACERS: usize = 8;
    let state = DpopState::new();
    let nonce = state.issue_nonce(1_000).unwrap();
    let barrier = Barrier::new(RACERS);
    let wins = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..RACERS {
            scope.spawn(|| {
                barrier.wait();
                if state.consume_nonce(&nonce, 1_001).is_ok() {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(wins.load(Ordering::SeqCst), 1);
    assert!(state.consume_nonce(&nonce, 1_002).is_err());
}

#[test]
fn shared_cache_take_is_atomically_single_use() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const RACERS: usize = 16;
    let cache = Arc::new(MemoryCache::new());
    cache.set("single-use", b"once".to_vec(), 60).unwrap();
    let barrier = Arc::new(Barrier::new(RACERS));
    let wins = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..RACERS {
            scope.spawn(|| {
                barrier.wait();
                if cache.take("single-use") == Some(b"once".to_vec()) {
                    wins.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(
        wins.load(Ordering::SeqCst),
        1,
        "concurrent take must have exactly one winner"
    );
    assert_eq!(cache.take("single-use"), None);
    assert_eq!(cache.get("single-use"), None);
}

#[test]
fn replay_cache_is_shared_across_state_instances() {
    let cache = Arc::new(MemoryCache::new());
    let first = DpopState::with_cache(cache.clone());
    let second = DpopState::with_cache(cache);

    first.record_jti("shared-jti", 1_000, 1_000).unwrap();
    let replay = second.record_jti("shared-jti", 1_000, 1_001).unwrap_err();

    assert!(replay.message().contains("already used"));
}

#[test]
fn assertion_replay_keys_are_scoped_and_unambiguous() {
    // Same JTI/client under different protocols must not collide.
    let oauth_pkj =
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-a", "jti-1");
    let oauth_bearer = assertion_replay_key(ASSERTION_SCOPE_OAUTH_JWT_BEARER, "client-a", "jti-1");
    let par_pkj = assertion_replay_key(ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, "client-a", "jti-1");
    assert_ne!(oauth_pkj, oauth_bearer);
    assert_ne!(oauth_pkj, par_pkj);
    assert_ne!(oauth_bearer, par_pkj);

    // Same JTI under different clients must not collide.
    assert_ne!(
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-a", "jti-1"),
        assertion_replay_key(ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT, "client-b", "jti-1"),
    );

    // Length-prefixing keeps separators unambiguous.
    assert_ne!(
        assertion_replay_key("a:b", "c", "d"),
        assertion_replay_key("a", "b:c", "d"),
    );
    assert_ne!(
        assertion_replay_key("proto", "client:x", "jti-1"),
        assertion_replay_key("proto", "client", "x:jti-1"),
    );

    // Assertion keys must not collide with a bare DPoP JTI entry.
    let cache = Arc::new(MemoryCache::new());
    let dpop = DpopState::with_cache(cache.clone());
    let assertions = DpopState::assertion_replay(cache);
    dpop.record_jti("jti-1", 1_000, 1_000).unwrap();
    assertions
        .record_assertion_jti(
            ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT,
            "client-a",
            "jti-1",
            1_000 + 3600,
            1_000,
            "client_assertion jti already used (replay detected)",
        )
        .unwrap();
}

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
