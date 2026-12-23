use super::*;

use qid_core::config::PasswordConfig;

use qid_core::{MemoryCache, QidError, QidResult};

use std::sync::Arc;

use std::sync::atomic::{AtomicUsize, Ordering};

/// A policy with the numbers a test states.
fn policy(max_failed_attempts: u32, lockout_duration_seconds: u64) -> PasswordPolicy {
    let mut policy = PasswordPolicy::from_config(&PasswordConfig::default());
    policy.max_failed_attempts = max_failed_attempts;
    policy.lockout_duration_seconds = lockout_duration_seconds;
    policy
}

/// A policy whose realm bound a test states.
fn policy_with_realm(
    max_failed_attempts: u32,
    max_failed_attempts_per_realm: u32,
    lockout_duration_seconds: u64,
) -> PasswordPolicy {
    let mut policy = policy(max_failed_attempts, lockout_duration_seconds);
    policy.max_failed_attempts_per_realm = max_failed_attempts_per_realm;
    policy
}

/// Admit one login or panic; the tests below count admissions.
fn admit(
    limiter: &PasswordAttemptLimiter,
    realm: &str,
    email: &str,
    policy: &PasswordPolicy,
) -> PasswordAdmission {
    limiter
        .admit(realm, email, policy)
        .expect("admission within budget")
}

/// A shared cache every limiter below uses.
fn shared_cache() -> Arc<dyn SharedCache> {
    Arc::new(MemoryCache::new())
}

/// A cache whose pair operations always fail.
struct FailingPairCache {
    inner: MemoryCache,
}

impl SharedCache for FailingPairCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_counter_pair(
        &self,
        _first_key: &str,
        _first_max: u32,
        _second_key: &str,
        _second_max: u32,
        _window_seconds: u64,
        _first_candidate: ulid::Ulid,
        _second_candidate: ulid::Ulid,
    ) -> QidResult<Option<qid_core::CounterPairWindows>> {
        Err(QidError::Internal {
            message: "injected pair reservation failure".to_string(),
        })
    }

    fn release_counter_pair(
        &self,
        _first_key: &str,
        _first_generation: ulid::Ulid,
        _second_key: &str,
        _second_generation: ulid::Ulid,
        _window_seconds: u64,
    ) -> QidResult<()> {
        Err(QidError::Internal {
            message: "injected pair release failure".to_string(),
        })
    }
}

mod hashing;
mod local;
mod shared;
mod stale;
