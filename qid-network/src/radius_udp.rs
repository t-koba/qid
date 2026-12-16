//! Duplicate Access-Request handling for UDP authentication listeners.

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use qid_core::{QidError, QidResult, config::RadiusUdpDuplicateCacheConfig, util::sha256};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

/// Space for a complete ordinary UDP datagram, including RADIUS padding beyond
/// the declared packet Length. Discard a full read, which may be truncated.
pub const DATAGRAM_BUFFER_LEN: usize = 1 << 16;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DuplicateRequestKey(SocketAddr, [u8; 32]);

impl DuplicateRequestKey {
    pub fn new(peer: SocketAddr, datagram: &[u8]) -> Self {
        Self(peer, sha256(datagram))
    }
}

/// One process-local cache per UDP authentication listener. Only insert responses
/// to verified Access-Requests. Lookups never extend a response's lifetime.
pub struct RadiusUdpDuplicateCache {
    state: Arc<CacheState>,
    max_entries: usize,
    ttl: Duration,
    expiry_task: JoinHandle<()>,
}

#[derive(Default)]
struct CacheState {
    entries: Mutex<Entries>,
    inserted: Notify,
}

impl CacheState {
    fn lock(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(|error| {
            // Do not reuse a cache whose two indexes may be out of sync.
            let mut entries = error.into_inner();
            *entries = Entries::default();
            self.entries.clear_poison();
            entries
        })
    }
}

#[derive(Default)]
struct Entries {
    responses: HashMap<DuplicateRequestKey, Arc<[u8]>>,
    oldest_first: VecDeque<(Instant, DuplicateRequestKey)>,
}

impl Entries {
    fn expire(&mut self, now: Instant) -> Option<Instant> {
        while let Some(&(deadline, _)) = self.oldest_first.front() {
            if deadline > now {
                return Some(deadline);
            }
            self.evict_oldest();
        }
        None
    }

    fn evict_oldest(&mut self) {
        if let Some((_, key)) = self.oldest_first.pop_front() {
            self.responses.remove(&key);
        }
    }
}

impl RadiusUdpDuplicateCache {
    /// Start idle expiration on the current Tokio runtime.
    pub fn new(config: RadiusUdpDuplicateCacheConfig) -> QidResult<Self> {
        let ttl = config.validated_ttl().map_err(|reason| QidError::Config {
            message: format!("radius_udp_duplicate_cache.{reason}"),
        })?;
        let state = Arc::new(CacheState::default());
        let expiry_task = tokio::spawn({
            let state = state.clone();
            async move {
                loop {
                    let deadline = state.lock().expire(Instant::now());
                    if let Some(deadline) = deadline {
                        sleep_until(deadline).await;
                    } else {
                        state.inserted.notified().await;
                    }
                }
            }
        });
        Ok(Self {
            state,
            max_entries: config.max_entries,
            ttl,
            expiry_task,
        })
    }

    pub fn get(&self, key: &DuplicateRequestKey) -> Option<Arc<[u8]>> {
        let mut entries = self.state.lock();
        entries.expire(Instant::now());
        entries.responses.get(key).cloned()
    }

    /// Reuse an encoded response, or generate it without holding the cache lock.
    pub async fn get_or_insert_with(
        &self,
        key: DuplicateRequestKey,
        generate: impl Future<Output = QidResult<Vec<u8>>>,
    ) -> QidResult<Arc<[u8]>> {
        if let Some(response) = self.get(&key) {
            return Ok(response);
        }
        Ok(self.insert(key, generate.await?))
    }

    /// Insert before sending. Concurrent completions for the same request use
    /// the first encoded response while it is still cached.
    pub fn insert(&self, key: DuplicateRequestKey, response: Vec<u8>) -> Arc<[u8]> {
        let response: Arc<[u8]> = response.into();
        let mut entries = self.state.lock();
        let now = Instant::now();
        entries.expire(now);
        if let Some(existing) = entries.responses.get(&key) {
            return existing.clone();
        }
        let Some(deadline) = now.checked_add(self.ttl) else {
            return response;
        };
        let was_empty = entries.responses.is_empty();
        if entries.responses.len() == self.max_entries {
            entries.evict_oldest();
        }
        entries.responses.insert(key, response.clone());
        entries.oldest_first.push_back((deadline, key));
        if was_empty {
            // The earliest deadline can only advance while the cache is nonempty.
            self.state.inserted.notify_one();
        }
        response
    }
}

impl Drop for RadiusUdpDuplicateCache {
    fn drop(&mut self) {
        self.expiry_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn exact_peer_and_datagram_hit_and_reads_do_not_change_eviction_order() {
        let cache = RadiusUdpDuplicateCache::new(RadiusUdpDuplicateCacheConfig {
            max_entries: 2,
            ..RadiusUdpDuplicateCacheConfig::default()
        })
        .unwrap();
        let peer = "127.0.0.1:1234".parse().unwrap();
        let other_peer = "127.0.0.1:1235".parse().unwrap();
        let first = DuplicateRequestKey::new(peer, b"request");
        let second = DuplicateRequestKey::new(other_peer, b"request");
        let third = DuplicateRequestKey::new(peer, b"request\0");
        cache.insert(first, vec![1]);
        assert!(cache.get(&second).is_none());
        assert!(cache.get(&third).is_none());
        cache.insert(second, vec![2]);
        assert_eq!(&*cache.get(&first).unwrap(), &[1]);
        cache.insert(third, vec![3]);
        assert!(cache.get(&first).is_none());
        assert_eq!(&*cache.get(&second).unwrap(), &[2]);
        assert_eq!(&*cache.get(&third).unwrap(), &[3]);
    }

    #[tokio::test(start_paused = true)]
    async fn responses_expire_without_traffic_or_ttl_extension_on_replay() {
        let cache = RadiusUdpDuplicateCache::new(RadiusUdpDuplicateCacheConfig::default()).unwrap();
        let key = DuplicateRequestKey::new("127.0.0.1:1234".parse().unwrap(), b"request");
        cache.insert(key, vec![1]);
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(&*cache.get(&key).unwrap(), &[1]);
        tokio::time::sleep(Duration::from_secs(2)).await;
        // Inspect the contents before any get/insert can prune them.
        let entries = cache.state.lock();
        assert!(entries.responses.is_empty());
        assert!(entries.oldest_first.is_empty());
    }
}
