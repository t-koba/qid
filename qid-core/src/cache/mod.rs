//! Cache types shared across protocol crates.
//!
//! Contains the in-memory cache primitives for DPoP state, policy
//! decisions, and sessions that were previously spread across `dpop.rs`
//! and `state.rs`.

use crate::error::{QidError, QidResult};
use lru::LruCache;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};
use ulid::Ulid;

// ---------------------------------------------------------------------------
// Generic cache
// ---------------------------------------------------------------------------

/// A cache entry with TTL.
#[derive(Debug, Clone)]
struct CacheEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

/// The windows one atomic pair admission reserved.
///
/// Each generation is an opaque per-window token. A later release refunds
/// only the admission whose stored generation still matches, so a stale
/// release never spends a newer window's room even when wall-clock
/// timestamps repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterPairWindows {
    /// The generation token the first counter counted in.
    pub first_generation: Ulid,
    /// The generation token the second counter counted in.
    pub second_generation: Ulid,
}

/// Generic key-value cache with TTL support.
pub trait SharedCache: Send + Sync {
    fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// Store a value for the requested TTL; zero means immediately expired.
    /// Returns an error when the backend fails or cannot represent its deadline.
    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()>;
    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool>;
    fn delete(&self, key: &str);
    /// Atomically remove and return the live value for `key`, if any.
    ///
    /// The read and the removal are a single atomic step: concurrent `take`
    /// calls for the same key must allow at most one caller to observe `Some`.
    /// Expired entries behave as absent. No success path may rely on a split
    /// `get` followed by `delete`.
    fn take(&self, key: &str) -> Option<Vec<u8>>;
    /// Atomically consume `take_key` while replacing `match_key`.
    ///
    /// When the distinct `take_key` and `match_key` hold live values, and the
    /// match value exactly equals `expected_match_value`, the match entry is
    /// replaced with `replacement_value` using `replacement_ttl_seconds` and
    /// `take_key` is consumed, returning `Ok(true)`. Otherwise nothing changes
    /// and `Ok(false)` returns, so concurrent winners and replays never
    /// overwrite a finalized record. A zero replacement TTL is immediately
    /// expired, mirroring [`SharedCache::set`]. Backends must write the
    /// replacement before consuming `take_key`: an error before commit leaves
    /// both values unchanged, while a lost reply may mean the operation
    /// committed. The result must never be left pending after its take key is
    /// consumed.
    fn take_and_replace_if_matches(
        &self,
        _take_key: &str,
        _match_key: &str,
        _expected_match_value: &[u8],
        _replacement_value: Vec<u8>,
        _replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        Err(QidError::Internal {
            message: "shared cache atomic replace is not supported by this backend".to_string(),
        })
    }
    /// Atomically reserve one admission on two fixed-window counters.
    ///
    /// Cache TTL is authoritative: a missing or expired key (per the
    /// backend's TTL: monotonic `Instant` expiry for memory, key expiration
    /// for Redis) counts as zero in a new window storing `first_candidate`
    /// / `second_candidate`; a live key counts in its stored generation and
    /// keeps its existing token and TTL. Callers supply fresh
    /// `Ulid::new()` candidates per reservation. When both counters have
    /// room, both increment and the stored generations return; otherwise
    /// neither counter changes and `Ok(None)` returns, so a denied request
    /// spends neither axis. A zero window always admits without storing.
    /// No wall-clock timestamp is consulted. Any backend failure returns
    /// `Err` so the caller fails closed.
    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        _first_key: &str,
        _first_max: u32,
        _second_key: &str,
        _second_max: u32,
        _window_seconds: u64,
        _first_candidate: Ulid,
        _second_candidate: Ulid,
    ) -> QidResult<Option<CounterPairWindows>> {
        Err(QidError::Internal {
            message: "shared cache pair reservation is not supported by this backend".to_string(),
        })
    }
    /// Refund one admission reserved by [`SharedCache::reserve_counter_pair`].
    ///
    /// Each counter decrements only when its live generation still equals
    /// the reserved generation; a missing, expired, corrupted, or newer
    /// generation is left alone, so a stale refund never spends a newer
    /// window's room. A zero window is a no-op. No wall-clock timestamp is
    /// consulted. Any backend failure returns `Err` so the caller keeps
    /// the count.
    fn release_counter_pair(
        &self,
        _first_key: &str,
        _first_generation: Ulid,
        _second_key: &str,
        _second_generation: Ulid,
        _window_seconds: u64,
    ) -> QidResult<()> {
        Err(QidError::Internal {
            message: "shared cache pair release is not supported by this backend".to_string(),
        })
    }
}

/// Parse a fixed-window counter value of `count:generation`, where
/// `generation` is the canonical 26-character ULID naming the window.
fn parse_counter_value(value: &[u8]) -> QidResult<(u32, Ulid)> {
    let text = std::str::from_utf8(value).map_err(|_| QidError::Internal {
        message: "shared cache counter entry is invalid".to_string(),
    })?;
    let (count_text, generation_text) = text.split_once(':').ok_or_else(|| QidError::Internal {
        message: "shared cache counter entry is invalid".to_string(),
    })?;
    let count = count_text.parse::<u32>().map_err(|_| QidError::Internal {
        message: "shared cache counter entry is invalid".to_string(),
    })?;
    let generation = Ulid::from_string(generation_text).map_err(|_| QidError::Internal {
        message: "shared cache counter entry is invalid".to_string(),
    })?;
    Ok((count, generation))
}

/// Format a fixed-window counter value of `count:generation`.
fn format_counter_value(count: u32, generation: Ulid) -> Vec<u8> {
    format!("{count}:{generation}").into_bytes()
}

#[derive(Default)]
struct CacheStore {
    entries: HashMap<String, CacheEntry>,
    // Index deadlines so operations visit expired buckets, not all live entries.
    expirations: BTreeMap<Instant, HashSet<String>>,
    #[cfg(test)]
    reaper_visits: usize,
}

impl CacheStore {
    fn next_expiration(&self) -> Option<Instant> {
        self.expirations
            .first_key_value()
            .map(|(&expires_at, _)| expires_at)
    }

    fn insert(&mut self, key: String, entry: CacheEntry) {
        let _ = self.remove(&key);
        self.expirations
            .entry(entry.expires_at)
            .or_default()
            .insert(key.clone());
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, key: &str) -> Option<CacheEntry> {
        let entry = self.entries.remove(key)?;
        let empty_bucket = self
            .expirations
            .get_mut(&entry.expires_at)
            .is_some_and(|keys| {
                keys.remove(key);
                keys.is_empty()
            });
        if empty_bucket {
            self.expirations.remove(&entry.expires_at);
        }
        Some(entry)
    }

    fn remove_expired(&mut self, now: Instant) {
        while let Some((&expires_at, _)) = self.expirations.first_key_value() {
            if expires_at > now {
                break;
            }
            let Some((_, keys)) = self.expirations.pop_first() else {
                break;
            };
            for key in keys {
                if self
                    .entries
                    .get(&key)
                    .is_some_and(|entry| entry.expires_at == expires_at)
                {
                    self.entries.remove(&key);
                }
            }
        }
    }
}

/// One process-wide expiry worker services only caches whose next deadline is due.
/// It keeps weak references and an ordered index, not a registry-wide scan.
type CacheStoreId = usize;

#[derive(Default)]
struct CacheExpiryState {
    stores: HashMap<CacheStoreId, Weak<Mutex<CacheStore>>>,
    deadlines: BTreeMap<Instant, HashSet<CacheStoreId>>,
    scheduled: HashMap<CacheStoreId, Instant>,
}

impl CacheExpiryState {
    fn next_deadline(&self) -> Option<Instant> {
        self.deadlines
            .first_key_value()
            .map(|(&deadline, _)| deadline)
    }

    fn remove_deadline(&mut self, id: CacheStoreId) -> bool {
        let Some(deadline) = self.scheduled.remove(&id) else {
            return false;
        };
        if let Some(ids) = self.deadlines.get_mut(&deadline) {
            ids.remove(&id);
            if ids.is_empty() {
                self.deadlines.remove(&deadline);
            }
        }
        true
    }

    fn set_deadline(&mut self, id: CacheStoreId, next: Option<Instant>) -> bool {
        if self.scheduled.get(&id).copied() == next {
            return false;
        }
        let earliest = self.next_deadline();
        self.remove_deadline(id);
        if let Some(deadline) = next {
            self.deadlines.entry(deadline).or_default().insert(id);
            self.scheduled.insert(id, deadline);
        }
        self.next_deadline() != earliest
    }

    fn remove_dead_store(&mut self, id: CacheStoreId) {
        if self.stores.get(&id).and_then(Weak::upgrade).is_none() {
            self.stores.remove(&id);
        }
    }
}

struct CacheExpiryReaper {
    state: Mutex<CacheExpiryState>,
    changed: Condvar,
}

fn cache_store_id(store: &Arc<Mutex<CacheStore>>) -> CacheStoreId {
    Arc::as_ptr(store) as CacheStoreId
}

impl CacheExpiryReaper {
    fn register(&self, store: &Arc<Mutex<CacheStore>>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state
            .stores
            .insert(cache_store_id(store), Arc::downgrade(store));
    }

    fn update_deadline(&self, id: CacheStoreId, next: Option<Instant>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if !state.stores.contains_key(&id) {
            return;
        }
        if state.set_deadline(id, next) {
            self.changed.notify_one();
        }
    }

    fn unregister(&self, store: &Arc<Mutex<CacheStore>>) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let id = cache_store_id(store);
        state.stores.remove(&id);
        if state.set_deadline(id, None) {
            self.changed.notify_one();
        }
    }

    fn lookup_due_store(&self, id: CacheStoreId) -> Option<Arc<Mutex<CacheStore>>> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.stores.get(&id).and_then(Weak::upgrade)
    }

    fn remove_dead_store(&self, id: CacheStoreId) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.remove_dead_store(id);
    }

    fn process_due_cache(&self, id: CacheStoreId) {
        let Some(store) = self.lookup_due_store(id) else {
            self.remove_dead_store(id);
            return;
        };
        let mut store = store.lock().unwrap_or_else(|error| error.into_inner());
        #[cfg(test)]
        {
            store.reaper_visits += 1;
        }
        let now = Instant::now();
        let next = store.next_expiration();
        if next.is_none_or(|deadline| deadline > now) {
            self.update_deadline(id, next);
            return;
        }
        store.remove_expired(now);
        self.update_deadline(id, store.next_expiration());
    }

    fn run(self: Arc<Self>) {
        loop {
            let due = {
                let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                loop {
                    if let Some((&deadline, _)) = state.deadlines.first_key_value() {
                        let timeout = deadline.saturating_duration_since(Instant::now());
                        if timeout.is_zero() {
                            let Some((_, ids)) = state.deadlines.pop_first() else {
                                continue;
                            };
                            for id in &ids {
                                state.scheduled.remove(id);
                            }
                            break ids;
                        }
                        let (next, _) = self
                            .changed
                            .wait_timeout(state, timeout)
                            .unwrap_or_else(|error| error.into_inner());
                        state = next;
                    } else {
                        state = self
                            .changed
                            .wait(state)
                            .unwrap_or_else(|error| error.into_inner());
                    }
                }
            };

            for id in due {
                self.process_due_cache(id);
            }
        }
    }
}

fn cache_expiry_reaper() -> &'static CacheExpiryReaper {
    static REAPER: OnceLock<Arc<CacheExpiryReaper>> = OnceLock::new();
    REAPER
        .get_or_init(|| {
            let reaper = Arc::new(CacheExpiryReaper {
                state: Mutex::new(CacheExpiryState::default()),
                changed: Condvar::new(),
            });
            let worker = Arc::clone(&reaper);
            std::thread::spawn(move || worker.run());
            reaper
        })
        .as_ref()
}

/// In-memory cache backed by a HashMap and expiry-ordered TTL eviction.
pub struct MemoryCache {
    store: Arc<Mutex<CacheStore>>,
}

impl MemoryCache {
    pub fn new() -> Self {
        let store = Arc::new(Mutex::new(CacheStore::default()));
        cache_expiry_reaper().register(&store);
        Self { store }
    }

    fn lock(&self) -> QidResult<MutexGuard<'_, CacheStore>> {
        self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })
    }

    fn lock_ignoring_poison(&self) -> MutexGuard<'_, CacheStore> {
        self.store.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn update_deadline_if_changed(&self, store: &CacheStore, previous: Option<Instant>) {
        let next = store.next_expiration();
        if previous != next {
            cache_expiry_reaper().update_deadline(cache_store_id(&self.store), next);
        }
    }
}

impl Drop for MemoryCache {
    fn drop(&mut self) {
        cache_expiry_reaper().unregister(&self.store);
    }
}

impl Default for MemoryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedCache for MemoryCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        let mut store = self.lock_ignoring_poison();
        let previous = store.next_expiration();
        store.remove_expired(Instant::now());
        let value = store.entries.get(key).map(|entry| entry.value.clone());
        self.update_deadline_if_changed(&store, previous);
        value
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        let now = Instant::now();
        let expires_at = now
            .checked_add(Duration::from_secs(ttl_seconds))
            .ok_or_else(|| QidError::Internal {
                message: "memory cache TTL exceeds the monotonic clock range".to_string(),
            })?;
        let mut store = self.lock()?;
        let previous = store.next_expiration();
        store.remove_expired(now);
        store.insert(key.to_string(), CacheEntry { value, expires_at });
        self.update_deadline_if_changed(&store, previous);
        Ok(())
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        let now = Instant::now();
        let expires_at = now
            .checked_add(Duration::from_secs(ttl_seconds))
            .ok_or_else(|| QidError::Internal {
                message: "memory cache TTL exceeds the monotonic clock range".to_string(),
            })?;
        let mut store = self.lock()?;
        let previous = store.next_expiration();
        store.remove_expired(now);
        if store.entries.contains_key(key) {
            self.update_deadline_if_changed(&store, previous);
            return Ok(false);
        }
        store.insert(key.to_string(), CacheEntry { value, expires_at });
        self.update_deadline_if_changed(&store, previous);
        Ok(true)
    }

    fn delete(&self, key: &str) {
        let mut store = self.lock_ignoring_poison();
        let previous = store.next_expiration();
        store.remove_expired(Instant::now());
        store.remove(key);
        self.update_deadline_if_changed(&store, previous);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        let mut store = self.lock_ignoring_poison();
        let previous = store.next_expiration();
        store.remove_expired(Instant::now());
        let value = store.remove(key).map(|entry| entry.value);
        self.update_deadline_if_changed(&store, previous);
        value
    }

    fn take_and_replace_if_matches(
        &self,
        take_key: &str,
        match_key: &str,
        expected_match_value: &[u8],
        replacement_value: Vec<u8>,
        replacement_ttl_seconds: u64,
    ) -> QidResult<bool> {
        if take_key == match_key {
            return Err(QidError::Internal {
                message: "memory cache atomic replace keys must differ".to_string(),
            });
        }
        let now = Instant::now();
        let expires_at = now
            .checked_add(Duration::from_secs(replacement_ttl_seconds))
            .ok_or_else(|| QidError::Internal {
                message: "memory cache TTL exceeds the monotonic clock range".to_string(),
            })?;
        let mut store = self.lock()?;
        let previous = store.next_expiration();
        store.remove_expired(now);
        let take_live = store.entries.contains_key(take_key);
        let matches = store
            .entries
            .get(match_key)
            .is_some_and(|entry| entry.value.as_slice() == expected_match_value);
        if !take_live || !matches {
            self.update_deadline_if_changed(&store, previous);
            return Ok(false);
        }
        if replacement_ttl_seconds == 0 {
            // Zero TTL is immediately expired, mirroring `set` with zero:
            // the match entry becomes absent while the take entry is still
            // consumed, and the commit reports success.
            store.remove(match_key);
            store.remove(take_key);
        } else {
            store.insert(
                match_key.to_string(),
                CacheEntry {
                    value: replacement_value,
                    expires_at,
                },
            );
            store.remove(take_key);
        }
        self.update_deadline_if_changed(&store, previous);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        first_key: &str,
        first_max: u32,
        second_key: &str,
        second_max: u32,
        window_seconds: u64,
        first_candidate: Ulid,
        second_candidate: Ulid,
    ) -> QidResult<Option<CounterPairWindows>> {
        if window_seconds == 0 {
            return Ok(Some(CounterPairWindows {
                first_generation: first_candidate,
                second_generation: second_candidate,
            }));
        }
        let now_instant = Instant::now();
        let mut store = self.lock()?;
        let previous = store.next_expiration();
        // TTL is authoritative: only the monotonic expiry decides liveness.
        // No caller wall clock is consulted.
        store.remove_expired(now_instant);
        // One key naming both axes counts once against the tighter bound.
        if first_key == second_key {
            let max = first_max.min(second_max);
            if max == 0 {
                self.update_deadline_if_changed(&store, previous);
                return Ok(None);
            }
            if let Some(entry) = store.entries.get(first_key) {
                let (count, generation) = parse_counter_value(&entry.value)?;
                if count >= max {
                    self.update_deadline_if_changed(&store, previous);
                    return Ok(None);
                }
                Self::increment_live_counter(&mut store, first_key, count, generation)?;
                self.update_deadline_if_changed(&store, previous);
                return Ok(Some(CounterPairWindows {
                    first_generation: generation,
                    second_generation: generation,
                }));
            }
            // Missing or expired key opens a new window with the candidate.
            let expires_at = Self::new_counter_expiration(window_seconds, now_instant)?;
            Self::insert_new_counter(
                &mut store,
                first_key.to_string(),
                first_candidate,
                expires_at,
            );
            self.update_deadline_if_changed(&store, previous);
            return Ok(Some(CounterPairWindows {
                first_generation: first_candidate,
                second_generation: first_candidate,
            }));
        }
        let first_live = match store.entries.get(first_key) {
            Some(entry) => Some(parse_counter_value(&entry.value)?),
            None => None,
        };
        let second_live = match store.entries.get(second_key) {
            Some(entry) => Some(parse_counter_value(&entry.value)?),
            None => None,
        };
        let first_count = first_live.map(|(count, _)| count).unwrap_or(0);
        let second_count = second_live.map(|(count, _)| count).unwrap_or(0);
        if first_count >= first_max || second_count >= second_max {
            self.update_deadline_if_changed(&store, previous);
            return Ok(None);
        }
        let first_generation = first_live
            .map(|(_, generation)| generation)
            .unwrap_or(first_candidate);
        let second_generation = second_live
            .map(|(_, generation)| generation)
            .unwrap_or(second_candidate);
        // Validate the shared TTL before mutating either axis. If the clock
        // cannot represent it, an existing counter must not be incremented
        // while creation of the other counter fails.
        let new_expiration = if first_live.is_none() || second_live.is_none() {
            Some(Self::new_counter_expiration(window_seconds, now_instant)?)
        } else {
            None
        };
        match first_live {
            Some((count, generation)) => {
                Self::increment_live_counter(&mut store, first_key, count, generation)?;
            }
            None => {
                let expires_at = new_expiration.ok_or_else(|| QidError::Internal {
                    message: "memory cache counter expiry was not prepared".to_string(),
                })?;
                Self::insert_new_counter(
                    &mut store,
                    first_key.to_string(),
                    first_candidate,
                    expires_at,
                );
            }
        }
        match second_live {
            Some((count, generation)) => {
                Self::increment_live_counter(&mut store, second_key, count, generation)?;
            }
            None => {
                let expires_at = new_expiration.ok_or_else(|| QidError::Internal {
                    message: "memory cache counter expiry was not prepared".to_string(),
                })?;
                Self::insert_new_counter(
                    &mut store,
                    second_key.to_string(),
                    second_candidate,
                    expires_at,
                );
            }
        }
        self.update_deadline_if_changed(&store, previous);
        Ok(Some(CounterPairWindows {
            first_generation,
            second_generation,
        }))
    }

    fn release_counter_pair(
        &self,
        first_key: &str,
        first_generation: Ulid,
        second_key: &str,
        second_generation: Ulid,
        window_seconds: u64,
    ) -> QidResult<()> {
        if window_seconds == 0 {
            return Ok(());
        }
        let mut store = self.lock()?;
        let previous = store.next_expiration();
        store.remove_expired(Instant::now());
        if first_key == second_key {
            // One key naming both axes refunds once when either reserved
            // generation still matches; a newer generation matches neither.
            let Some(entry) = store.entries.get(first_key) else {
                self.update_deadline_if_changed(&store, previous);
                return Ok(());
            };
            let (_, live) = parse_counter_value(&entry.value)?;
            if live != first_generation && live != second_generation {
                self.update_deadline_if_changed(&store, previous);
                return Ok(());
            }
            Self::refund_live_counter(&mut store, first_key)?;
            self.update_deadline_if_changed(&store, previous);
            return Ok(());
        }
        Self::refund_if_generation_matches(&mut store, first_key, first_generation)?;
        Self::refund_if_generation_matches(&mut store, second_key, second_generation)?;
        self.update_deadline_if_changed(&store, previous);
        Ok(())
    }
}

impl MemoryCache {
    /// Calculate a new-window deadline before mutating shared counters.
    fn new_counter_expiration(window_seconds: u64, now_instant: Instant) -> QidResult<Instant> {
        now_instant
            .checked_add(Duration::from_secs(window_seconds))
            .ok_or_else(|| QidError::Internal {
                message: "memory cache TTL exceeds the monotonic clock range".to_string(),
            })
    }

    /// Insert a new-window counter with its prevalidated deadline.
    fn insert_new_counter(
        store: &mut CacheStore,
        key: String,
        candidate: Ulid,
        expires_at: Instant,
    ) {
        store.insert(
            key,
            CacheEntry {
                value: format_counter_value(1, candidate),
                expires_at,
            },
        );
    }

    /// Increment a live counter without changing its generation or TTL.
    fn increment_live_counter(
        store: &mut CacheStore,
        key: &str,
        live_count: u32,
        generation: Ulid,
    ) -> QidResult<()> {
        let Some(entry) = store.entries.get_mut(key) else {
            return Err(QidError::Internal {
                message: "shared cache counter entry is missing".to_string(),
            });
        };
        entry.value = format_counter_value(live_count.saturating_add(1), generation);
        Ok(())
    }

    /// Refund one live counter, removing it when its last admission returns.
    fn refund_live_counter(store: &mut CacheStore, key: &str) -> QidResult<()> {
        let Some(entry) = store.entries.get(key) else {
            return Ok(());
        };
        let (count, generation) = parse_counter_value(&entry.value)?;
        if count <= 1 {
            store.remove(key);
        } else if let Some(entry) = store.entries.get_mut(key) {
            entry.value = format_counter_value(count - 1, generation);
        }
        Ok(())
    }

    /// Refund one counter only when its live generation still matches.
    fn refund_if_generation_matches(
        store: &mut CacheStore,
        key: &str,
        expected: Ulid,
    ) -> QidResult<()> {
        let Some(entry) = store.entries.get(key) else {
            return Ok(());
        };
        let (_, live) = parse_counter_value(&entry.value)?;
        if live != expected {
            return Ok(());
        }
        Self::refund_live_counter(store, key)
    }
}

#[cfg(feature = "redis-cache")]
pub mod redis_cache;

mod session;
#[cfg(test)]
use session::assertion_replay_key;
pub use session::{
    ASSERTION_SCOPE_OAUTH_JWT_BEARER, ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT,
    ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, DecisionCacheEntry, DpopState, SessionCache,
};

#[cfg(test)]
mod tests;
