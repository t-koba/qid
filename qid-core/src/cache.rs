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
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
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
        let mut store = self.store.lock().unwrap_or_else(|error| error.into_inner());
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
        let mut store = self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })?;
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
        let mut store = self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })?;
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
        let mut store = self.store.lock().unwrap_or_else(|error| error.into_inner());
        let previous = store.next_expiration();
        store.remove_expired(Instant::now());
        store.remove(key);
        self.update_deadline_if_changed(&store, previous);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        let mut store = self.store.lock().unwrap_or_else(|error| error.into_inner());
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
        let mut store = self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })?;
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
        let mut store = self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })?;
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
        let mut store = self.store.lock().map_err(|error| QidError::Internal {
            message: format!("memory cache lock poisoned: {error}"),
        })?;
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
pub mod redis_cache {
    //! Redis-backed SharedCache implementation.
    use super::SharedCache;
    use redis::{Client, Commands, Connection, RedisError, Value};
    use std::num::NonZeroU32;
    use std::sync::Mutex;

    /// Redis-backed cache implementing `SharedCache`.
    pub struct RedisCache {
        conn: Mutex<Connection>,
    }

    impl RedisCache {
        pub fn new(redis_url: &str) -> Result<Self, RedisError> {
            let client = Client::open(redis_url)?;
            let conn = client.get_connection()?;
            Ok(Self {
                conn: Mutex::new(conn),
            })
        }

        /// Opt-in local-AOF durability qualification; not used by `SharedCache`.
        ///
        /// Requires Redis >= 7.2 with AOF enabled. On this same locked connection,
        /// a new `SET NX EX` is followed by `WAITAOF 1 0 timeout_ms`. The caller
        /// chooses a finite, nonzero server wait in milliseconds (zero would
        /// mean forever in Redis). Only an exact local fsync acknowledgement
        /// succeeds; duplicates return false without waiting. Errors leave any
        /// inserted key in place, rejecting retries rather than undoing a write
        /// whose durability is uncertain. Error text never includes server data.
        ///
        /// This acknowledges one server's AOF, not replica/failover durability or
        /// a production deployment guarantee. Transport deadlines are separate
        /// from the server-side wait; this operation does not change the generic
        /// cache connection's transport settings.
        pub fn set_if_absent_wait_aof(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl_seconds: u64,
            timeout_ms: NonZeroU32,
        ) -> crate::error::QidResult<bool> {
            let unavailable = || crate::error::QidError::Internal {
                message: "redis local AOF acknowledgement unavailable".into(),
            };
            let mut conn = self.conn.lock().map_err(|_| unavailable())?;
            let response = redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(ttl_seconds)
                .query::<Value>(&mut *conn)
                .map_err(|_| unavailable())?;
            match response {
                Value::Nil => return Ok(false),
                Value::Okay => {}
                _ => return Err(unavailable()),
            }
            let response = redis::cmd("WAITAOF")
                .arg(1)
                .arg(0)
                .arg(timeout_ms.get())
                .query::<Value>(&mut *conn)
                .map_err(|_| unavailable())?;
            match response {
                Value::Array(counts) if matches!(counts.as_slice(), [Value::Int(1), Value::Int(replicas)] if *replicas >= 0) => {
                    Ok(true)
                }
                _ => Err(unavailable()),
            }
        }
    }

    impl SharedCache for RedisCache {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            // `Option<Vec<u8>>` keeps a missing key (`Nil` -> `None`) distinct
            // from a stored empty value (`Some(empty)`); transport or server
            // errors stay `None` via `ok()` so callers fail closed.
            conn.get::<_, Option<Vec<u8>>>(key).ok().flatten()
        }

        fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> crate::error::QidResult<()> {
            let mut conn = self
                .conn
                .lock()
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache lock poisoned: {e}"),
                })?;
            if ttl_seconds == 0 {
                // Zero TTL stays immediately expired: remove the key so a
                // subsequent get observes nothing, preserving the prior
                // observable result while still surfacing backend failures.
                conn.del::<_, ()>(key)
                    .map_err(|e| crate::error::QidError::Internal {
                        message: format!("redis cache delete for zero TTL failed: {e}"),
                    })?;
                return Ok(());
            }
            conn.set_ex::<_, _, ()>(key, value, ttl_seconds)
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache SET EX failed: {e}"),
                })?;
            Ok(())
        }

        fn set_if_absent(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl_seconds: u64,
        ) -> crate::error::QidResult<bool> {
            let mut conn = self
                .conn
                .lock()
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache lock poisoned: {e}"),
                })?;
            redis::cmd("SET")
                .arg(key)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(ttl_seconds)
                .query::<Option<String>>(&mut *conn)
                .map(|response| response.as_deref() == Some("OK"))
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache SET NX EX failed: {e}"),
                })
        }

        fn delete(&self, key: &str) {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let _: Result<(), _> = conn.del(key);
        }

        fn take(&self, key: &str) -> Option<Vec<u8>> {
            let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            redis::Script::new(
                r"local v = redis.call('GET', KEYS[1]); if v then redis.call('DEL', KEYS[1]); return v; else return false; end",
            )
            .key(key)
            .invoke::<Option<Vec<u8>>>(&mut *conn)
            .ok()
            .flatten()
        }

        fn take_and_replace_if_matches(
            &self,
            take_key: &str,
            match_key: &str,
            expected_match_value: &[u8],
            replacement_value: Vec<u8>,
            replacement_ttl_seconds: u64,
        ) -> crate::error::QidResult<bool> {
            if take_key == match_key {
                return Err(crate::error::QidError::Internal {
                    message: "redis cache atomic replace keys must differ".to_string(),
                });
            }
            let mut conn = self
                .conn
                .lock()
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache lock poisoned: {e}"),
                })?;
            // Result write precedes session consumption so a write failure
            // cannot burn the session. The script is atomic: no other client
            // interleaves between the match check and the two writes.
            let script = redis::Script::new(
                r#"
local take_val = redis.call('GET', KEYS[1])
if take_val == false then return 0 end
local match_val = redis.call('GET', KEYS[2])
if match_val == false then return 0 end
if match_val ~= ARGV[1] then return 0 end
if ARGV[3] == '0' then
  redis.call('DEL', KEYS[2])
else
  redis.call('SET', KEYS[2], ARGV[2], 'EX', ARGV[3])
end
redis.call('DEL', KEYS[1])
return 1
"#,
            );
            let committed: i64 = script
                .key(take_key)
                .key(match_key)
                .arg(expected_match_value)
                .arg(replacement_value)
                .arg(replacement_ttl_seconds)
                .invoke(&mut *conn)
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache atomic replace failed: {e}"),
                })?;
            match committed {
                1 => Ok(true),
                0 => Ok(false),
                _ => Err(crate::error::QidError::Internal {
                    message: "redis cache atomic replace returned an unexpected reply".to_string(),
                }),
            }
        }

        #[allow(clippy::too_many_arguments)]
        fn reserve_counter_pair(
            &self,
            first_key: &str,
            first_max: u32,
            second_key: &str,
            second_max: u32,
            window_seconds: u64,
            first_candidate: super::Ulid,
            second_candidate: super::Ulid,
        ) -> crate::error::QidResult<Option<super::CounterPairWindows>> {
            if window_seconds == 0 {
                return Ok(Some(super::CounterPairWindows {
                    first_generation: first_candidate,
                    second_generation: second_candidate,
                }));
            }
            let mut conn = self
                .conn
                .lock()
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache lock poisoned: {e}"),
                })?;
            let script = redis::Script::new(
                r#"
local function parse(v)
  if v == false then return 0, nil end
  local s, e = string.match(v, "^(%d+):([^:]+)$")
  if not s then return redis.error_reply("invalid counter") end
  if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
  return tonumber(s), e
end
local window = tonumber(ARGV[1])
local a_max = tonumber(ARGV[2])
local b_max = tonumber(ARGV[3])
local a_cand = ARGV[4]
local b_cand = ARGV[5]
if KEYS[1] == KEYS[2] then
  local cap = math.min(a_max, b_max)
  if cap == 0 then return {0} end
  local count, gen = parse(redis.call('GET', KEYS[1]))
  if gen ~= nil then
    if count >= cap then return {0} end
    local n = count + 1
    redis.call('SET', KEYS[1], n .. ':' .. gen, 'KEEPTTL')
    return {1, gen, gen}
  else
    redis.call('SET', KEYS[1], '1:' .. a_cand, 'EX', window)
    return {1, a_cand, a_cand}
  end
end
local a_count, a_gen = parse(redis.call('GET', KEYS[1]))
local b_count, b_gen = parse(redis.call('GET', KEYS[2]))
local a_live = a_gen ~= nil and a_count or 0
local b_live = b_gen ~= nil and b_count or 0
if a_live >= a_max then return {0} end
if b_live >= b_max then return {0} end
local a_w = a_gen or a_cand
local b_w = b_gen or b_cand
local a_n = a_live + 1
local b_n = b_live + 1
if a_gen then
  redis.call('SET', KEYS[1], a_n .. ':' .. a_w, 'KEEPTTL')
else
  redis.call('SET', KEYS[1], a_n .. ':' .. a_w, 'EX', window)
end
if b_gen then
  redis.call('SET', KEYS[2], b_n .. ':' .. b_w, 'KEEPTTL')
else
  redis.call('SET', KEYS[2], b_n .. ':' .. b_w, 'EX', window)
end
return {1, a_w, b_w}
"#,
            );
            let result: Value = script
                .key(first_key)
                .key(second_key)
                .arg(window_seconds)
                .arg(first_max)
                .arg(second_max)
                .arg(first_candidate.to_string())
                .arg(second_candidate.to_string())
                .invoke(&mut *conn)
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache pair reservation failed: {e}"),
                })?;
            match result {
                Value::Array(items) => {
                    match items.as_slice() {
                        [Value::Int(0)] => Ok(None),
                        [Value::Int(1), first, second] => {
                            let first_text = match first {
                            Value::BulkString(bytes) => std::str::from_utf8(bytes).map_err(|_| {
                                crate::error::QidError::Internal {
                                    message: "redis cache pair reservation returned an unexpected reply"
                                        .to_string(),
                                }
                            })?,
                            Value::SimpleString(text) => text.as_str(),
                            _ => {
                                return Err(crate::error::QidError::Internal {
                                    message: "redis cache pair reservation returned an unexpected reply"
                                        .to_string(),
                                });
                            }
                        };
                            let second_text = match second {
                            Value::BulkString(bytes) => std::str::from_utf8(bytes).map_err(|_| {
                                crate::error::QidError::Internal {
                                    message: "redis cache pair reservation returned an unexpected reply"
                                        .to_string(),
                                }
                            })?,
                            Value::SimpleString(text) => text.as_str(),
                            _ => {
                                return Err(crate::error::QidError::Internal {
                                    message: "redis cache pair reservation returned an unexpected reply"
                                        .to_string(),
                                });
                            }
                        };
                            let first_generation =
                                super::Ulid::from_string(first_text).map_err(|_| {
                                    crate::error::QidError::Internal {
                                    message:
                                        "redis cache pair reservation returned an unexpected reply"
                                            .to_string(),
                                }
                                })?;
                            let second_generation =
                                super::Ulid::from_string(second_text).map_err(|_| {
                                    crate::error::QidError::Internal {
                                    message:
                                        "redis cache pair reservation returned an unexpected reply"
                                            .to_string(),
                                }
                                })?;
                            Ok(Some(super::CounterPairWindows {
                                first_generation,
                                second_generation,
                            }))
                        }
                        _ => Err(crate::error::QidError::Internal {
                            message: "redis cache pair reservation returned an unexpected reply"
                                .to_string(),
                        }),
                    }
                }
                _ => Err(crate::error::QidError::Internal {
                    message: "redis cache pair reservation returned an unexpected reply"
                        .to_string(),
                }),
            }
        }

        fn release_counter_pair(
            &self,
            first_key: &str,
            first_generation: super::Ulid,
            second_key: &str,
            second_generation: super::Ulid,
            window_seconds: u64,
        ) -> crate::error::QidResult<()> {
            if window_seconds == 0 {
                return Ok(());
            }
            let mut conn = self
                .conn
                .lock()
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache lock poisoned: {e}"),
                })?;
            let script = redis::Script::new(
                r#"
local function refund(key, expected)
  local v = redis.call('GET', key)
  if v == false then return end
  local s, e = string.match(v, "^(%d+):([^:]+)$")
  if not s then return redis.error_reply("invalid counter") end
  if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
  if e ~= expected then return end
  local count = tonumber(s)
  if count <= 1 then
    redis.call('DEL', key)
  else
    redis.call('SET', key, (count - 1) .. ':' .. e, 'KEEPTTL')
  end
end
if KEYS[1] == KEYS[2] then
  local v = redis.call('GET', KEYS[1])
  if v ~= false then
    local s, e = string.match(v, "^(%d+):([^:]+)$")
    if not s then return redis.error_reply("invalid counter") end
    if #e ~= 26 or not string.match(e, "^[0-9A-HJKMNP-TV-Z]+$") then return redis.error_reply("invalid counter") end
    if e == ARGV[1] or e == ARGV[2] then
      refund(KEYS[1], e)
    end
  end
  return {1}
end
refund(KEYS[1], ARGV[1])
refund(KEYS[2], ARGV[2])
return {1}
"#,
            );
            let _: Value = script
                .key(first_key)
                .key(second_key)
                .arg(first_generation.to_string())
                .arg(second_generation.to_string())
                .invoke(&mut *conn)
                .map_err(|e| crate::error::QidError::Internal {
                    message: format!("redis cache pair release failed: {e}"),
                })?;
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// DPoP state (was in dpop.rs)
// ---------------------------------------------------------------------------

/// TTL in seconds for cached jti replay entries.
const JTI_CACHE_TTL_SECS: u64 = 60;
const NONCE_CACHE_TTL_SECS: u64 = 300;

/// Protocol scope for OAuth token-endpoint `private_key_jwt` assertion replay keys.
pub const ASSERTION_SCOPE_OAUTH_PRIVATE_KEY_JWT: &str = "oauth-private-key-jwt";
/// Protocol scope for OAuth JWT-bearer / token-exchange assertion replay keys.
pub const ASSERTION_SCOPE_OAUTH_JWT_BEARER: &str = "oauth-jwt-bearer";
/// Protocol scope for PAR `private_key_jwt` assertion replay keys.
pub const ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT: &str = "par-private-key-jwt";

/// Build an assertion replay key scoped by protocol and client identity.
///
/// Length-prefixing keeps the encoding unambiguous even when the protocol,
/// client id, or JTI contain separator characters.
fn assertion_replay_key(protocol: &str, client_id: &str, jti: &str) -> String {
    format!(
        "assertion:{}:{}:{}:{}:{}:{}",
        protocol.len(),
        protocol,
        client_id.len(),
        client_id,
        jti.len(),
        jti
    )
}

/// Injected DPoP state for replay detection.
pub struct DpopState {
    cache: Arc<dyn SharedCache>,
    replay_namespace: String,
    nonce_namespace: String,
}

impl DpopState {
    pub fn new() -> Self {
        Self::with_cache(Arc::new(MemoryCache::new()))
    }

    pub fn with_cache(cache: Arc<dyn SharedCache>) -> Self {
        Self::with_namespaces(cache, "dpop:jti", "dpop:nonce")
    }

    pub fn assertion_replay(cache: Arc<dyn SharedCache>) -> Self {
        Self::with_namespaces(cache, "assertion:jti", "assertion:nonce")
    }

    fn with_namespaces(
        cache: Arc<dyn SharedCache>,
        replay_namespace: &str,
        nonce_namespace: &str,
    ) -> Self {
        Self {
            cache,
            replay_namespace: replay_namespace.to_string(),
            nonce_namespace: nonce_namespace.to_string(),
        }
    }

    /// Record a short-lived JTI if it has not been used before.
    pub fn record_jti(&self, jti: &str, iat: u64, now: u64) -> QidResult<()> {
        let expires_at = iat
            .saturating_add(JTI_CACHE_TTL_SECS)
            .max(now.saturating_add(JTI_CACHE_TTL_SECS));
        let inserted = self.cache.set_if_absent(
            &format!("{}:{jti}", self.replay_namespace),
            b"1".to_vec(),
            expires_at.saturating_sub(now).max(1),
        )?;
        if !inserted {
            return Err(QidError::BadRequest {
                message: "DPoP proof jti already used (replay detected)".to_string(),
            });
        }
        Ok(())
    }

    /// Record a JWT client-assertion JTI until its verified `exp`.
    ///
    /// Callers must pass the verified assertion `exp` as `expires_at` and the
    /// same injected `now` used for expiry validation. The `protocol` scope
    /// keeps OAuth `private_key_jwt`, OAuth JWT-bearer/token-exchange, and PAR
    /// `private_key_jwt` entries distinct from each other; the
    /// `assertion:jti` namespace keeps all of them distinct from DPoP proofs.
    pub fn record_assertion_jti(
        &self,
        protocol: &str,
        client_id: &str,
        jti: &str,
        expires_at: u64,
        now: u64,
        replay_message: &str,
    ) -> QidResult<()> {
        self.record_replay_key(
            &assertion_replay_key(protocol, client_id, jti),
            expires_at,
            now,
            replay_message,
        )
    }

    /// Record a replay key until its protocol expiry time.
    pub fn record_replay_key(
        &self,
        key: &str,
        expires_at: u64,
        now: u64,
        replay_message: &str,
    ) -> QidResult<()> {
        let inserted = self.cache.set_if_absent(
            &format!("{}:{key}", self.replay_namespace),
            b"1".to_vec(),
            expires_at.saturating_sub(now).max(1),
        )?;
        if !inserted {
            return Err(QidError::BadRequest {
                message: replay_message.to_string(),
            });
        }
        Ok(())
    }

    /// Issue a short-lived DPoP nonce for a client retry.
    pub fn issue_nonce(&self, now: u64) -> QidResult<String> {
        let nonce = format!("dpop_nonce_{}", ulid::Ulid::new());
        self.cache.set(
            &format!("{}:{nonce}", self.nonce_namespace),
            now.to_string().into_bytes(),
            NONCE_CACHE_TTL_SECS,
        )?;
        Ok(nonce)
    }

    /// Consume a DPoP nonce exactly once. The `take` is atomic by contract,
    /// so concurrent consumers cannot both succeed.
    pub fn consume_nonce(&self, nonce: &str, now: u64) -> QidResult<()> {
        let key = format!("{}:{nonce}", self.nonce_namespace);
        let Some(issued_at_bytes) = self.cache.take(&key) else {
            return Err(QidError::DpopNonce {
                message: "DPoP proof nonce is missing, expired, or already used".to_string(),
            });
        };
        let issued_at = String::from_utf8(issued_at_bytes)
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| QidError::Internal {
                message: "DPoP nonce cache entry is invalid".to_string(),
            })?;
        if now.saturating_sub(issued_at) >= NONCE_CACHE_TTL_SECS {
            return Err(QidError::DpopNonce {
                message: "DPoP proof nonce is expired".to_string(),
            });
        }
        Ok(())
    }
}

impl Default for DpopState {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for DpopState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopState")
            .field("replay_namespace", &self.replay_namespace)
            .field("nonce_namespace", &self.nonce_namespace)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Decision cache (was in state.rs)
// ---------------------------------------------------------------------------

/// Decision cache entry with expiry.
#[derive(Debug, Clone)]
pub struct DecisionCacheEntry {
    pub response_json: Value,
    pub expires_at: Instant,
}

// ---------------------------------------------------------------------------
// Session cache (was in state.rs)
// ---------------------------------------------------------------------------

/// Session cache with LRU capacity limit and TTL.
#[derive(Debug)]
pub struct SessionCache {
    entries: LruCache<String, SessionCacheEntry>,
}

#[derive(Debug, Clone)]
struct SessionCacheEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

impl SessionCache {
    pub fn new(capacity: usize) -> Self {
        let cap = NonZeroUsize::new(capacity.max(1)).unwrap_or(NonZeroUsize::MIN);
        Self {
            entries: LruCache::new(cap),
        }
    }

    pub fn get(&mut self, key: &str) -> Option<Vec<u8>> {
        let now = Instant::now();
        if self.entries.peek(key).is_some_and(|e| e.expires_at <= now) {
            self.entries.pop(key);
            return None;
        }
        self.entries.get(key).map(|e| e.value.clone())
    }

    pub fn put(&mut self, key: String, value: Vec<u8>, ttl_seconds: u64) {
        // An unrepresentable deadline must not panic the caller: skip
        // storing instead, mirroring MemoryCache's overflow rejection.
        // The cache is transparent, so a skipped put is only a miss.
        let Some(expires_at) = Instant::now().checked_add(Duration::from_secs(ttl_seconds)) else {
            return;
        };
        self.entries
            .put(key, SessionCacheEntry { value, expires_at });
    }

    pub fn delete(&mut self, key: &str) {
        self.entries.pop(key);
    }
}

#[cfg(test)]
mod tests {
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
        let oauth_bearer =
            assertion_replay_key(ASSERTION_SCOPE_OAUTH_JWT_BEARER, "client-a", "jti-1");
        let par_pkj =
            assertion_replay_key(ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT, "client-a", "jti-1");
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
                .take_and_replace_if_matches(
                    "take",
                    "match",
                    b"pending",
                    b"final".to_vec(),
                    u64::MAX
                )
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
                        .take_and_replace_if_matches(
                            "take",
                            "match",
                            b"pending",
                            b"final".to_vec(),
                            60,
                        )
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
}
