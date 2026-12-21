//! DPoP replay state and session/decision caches.

use super::*;

// ---------------------------------------------------------------------------
// DPoP state (was in dpop.rs)
// ---------------------------------------------------------------------------

/// TTL in seconds for cached jti replay entries.
pub(super) const JTI_CACHE_TTL_SECS: u64 = 60;
pub(super) const NONCE_CACHE_TTL_SECS: u64 = 300;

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
pub(super) fn assertion_replay_key(protocol: &str, client_id: &str, jti: &str) -> String {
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
        self.record_replay_key(
            jti,
            expires_at,
            now,
            "DPoP proof jti already used (replay detected)",
        )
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
