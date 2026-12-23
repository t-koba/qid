//! Admission control for password logins.
//!
//! The realm's password policy bounds the failures a login may spend, and
//! the realm's failure budget bounds the failures the realm accepts as a
//! whole. Both count failures, so both are settled after a credential has
//! been verified. This limiter counts *admissions*: the password logins
//! that reach the credential work at all. It answers before the credential
//! lookup and before any Argon2id work, so a spray of guesses costs the
//! deployment nothing once the admission limit is spent.

use qid_core::SharedCache;
use qid_http::ratelimit::{AxisLimit, RateLimitConfig, RateLimiter};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use ulid::Ulid;

use crate::auth::PasswordPolicy;

/// The admission limiter the password login paths share.
///
/// The limiter holds no policy of its own: the account's limit and window
/// are the realm's `max_failed_attempts` and `lockout_duration_seconds`,
/// and the realm's limit is the realm's `max_failed_attempts_per_realm`
/// over the same window.
///
/// A limiter built with [`PasswordAttemptLimiter::new`] counts in process
/// memory. A limiter built with
/// [`PasswordAttemptLimiter::with_shared_cache`] reserves the same two
/// axes in the shared cache, so qidd replicas sharing one Redis/Valkey
/// cache enforce one account budget and one realm budget together.
pub struct PasswordAttemptLimiter {
    limiter: RateLimiter,
    shared: Option<Arc<dyn SharedCache>>,
}

impl Default for PasswordAttemptLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// One admitted password login.
///
/// The admission names the exact windows it counted in: wall-clock starts
/// for the local limiter, opaque generation tokens for the shared cache.
/// Passing it to [`PasswordAttemptLimiter::succeeded`] refunds exactly
/// those windows and never a newer one. Dropping it without calling
/// `succeeded` keeps the count, so a failed login spends the admission it
/// reserved.
pub struct PasswordAdmission {
    user_key: String,
    tenant: String,
    account_cache_key: String,
    realm_cache_key: String,
    account_window_start: u64,
    realm_window_start: u64,
    account_generation: Ulid,
    realm_generation: Ulid,
    window_seconds: u64,
    shared: bool,
}

impl PasswordAttemptLimiter {
    /// A limiter that takes every limit from the realm's password policy.
    ///
    /// The counts live in this process only, which suits single-instance
    /// use and the test routers that build a fresh router per test.
    pub fn new() -> Self {
        Self {
            limiter: RateLimiter::new(RateLimitConfig::default()),
            shared: None,
        }
    }

    /// A limiter that reserves admissions in the shared cache.
    ///
    /// The two login routes of one deployment share one limiter built this
    /// way from the deployment's `state.shared_cache`, so the account and
    /// realm axes stay coordinated across replicas. The cache keys hold
    /// only SHA-256 hashes of the account and realm material.
    pub fn with_shared_cache(cache: Arc<dyn SharedCache>) -> Self {
        Self {
            limiter: RateLimiter::new(RateLimitConfig::default()),
            shared: Some(cache),
        }
    }

    /// The admission key of one account in one realm.
    ///
    /// The realm's own identifier and the exact bytes of the submitted
    /// email address name the account, so two realms never share a count
    /// and an address is never normalized before it is counted.
    fn user_key(realm: &str, email: &str) -> String {
        format!("{}:{realm}:{email}", realm.len())
    }

    /// The shared-cache key of one account's counter (a hash, never raw).
    fn account_cache_key(realm: &str, email: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(Self::user_key(realm, email).as_bytes());
        format!("pwd-admit:v1:acct:{:x}", hasher.finalize())
    }

    /// The shared-cache key of one realm's counter (a hash, never raw).
    fn realm_cache_key(realm: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(realm.as_bytes());
        format!("pwd-admit:v1:realm:{:x}", hasher.finalize())
    }

    /// Whether a password login may reach the credential work.
    ///
    /// The account's count follows the realm's `max_failed_attempts` and
    /// `lockout_duration_seconds`, and the realm's own count follows the
    /// realm's `max_failed_attempts_per_realm` and the same window, so
    /// one policy owns both bounds. The two axes reserve together: a
    /// login refused by either spends neither. A login refused here never
    /// spends the realm's failure budget, so the refusal is a temporary
    /// condition of the deployment rather than a statement about the
    /// account the caller named. A shared-cache failure denies as well.
    pub fn admit(
        &self,
        realm: &str,
        email: &str,
        policy: &PasswordPolicy,
    ) -> Option<PasswordAdmission> {
        self.admit_at(realm, email, policy, qid_core::util::now_seconds())
    }

    pub(crate) fn admit_at(
        &self,
        realm: &str,
        email: &str,
        policy: &PasswordPolicy,
        now: u64,
    ) -> Option<PasswordAdmission> {
        let window = policy.lockout_duration_seconds;
        let user_key = Self::user_key(realm, email);
        let account_key = Self::account_cache_key(realm, email);
        let realm_key = Self::realm_cache_key(realm);
        if window == 0 {
            // Zero windows never touch the cache; generations are dummies.
            let generation = Ulid::new();
            return Some(PasswordAdmission {
                user_key,
                tenant: realm.to_string(),
                account_cache_key: account_key,
                realm_cache_key: realm_key,
                account_window_start: now,
                realm_window_start: now,
                account_generation: generation,
                realm_generation: generation,
                window_seconds: window,
                shared: self.shared.is_some(),
            });
        }
        if let Some(shared) = &self.shared {
            // Shared admissions ignore the caller wall clock: TTL is
            // authoritative. Fresh candidates name a new window; a live key
            // keeps its stored generation.
            let first_candidate = Ulid::new();
            let second_candidate = Ulid::new();
            match shared.reserve_counter_pair(
                &account_key,
                policy.max_failed_attempts,
                &realm_key,
                policy.max_failed_attempts_per_realm,
                window,
                first_candidate,
                second_candidate,
            ) {
                Ok(Some(windows)) => Some(PasswordAdmission {
                    user_key,
                    tenant: realm.to_string(),
                    account_cache_key: account_key,
                    realm_cache_key: realm_key,
                    account_window_start: 0,
                    realm_window_start: 0,
                    account_generation: windows.first_generation,
                    realm_generation: windows.second_generation,
                    window_seconds: window,
                    shared: true,
                }),
                Ok(None) => None,
                Err(error) => {
                    tracing::error!(%error, "password admission shared reservation failed; denying");
                    None
                }
            }
        } else {
            self.limiter
                .check_user_tenant_reserved_at(
                    now,
                    Some(&user_key),
                    AxisLimit::new(policy.max_failed_attempts, window),
                    Some(realm),
                    AxisLimit::new(policy.max_failed_attempts_per_realm, window),
                )
                .map(|windows| PasswordAdmission {
                    user_key,
                    tenant: realm.to_string(),
                    account_cache_key: account_key,
                    realm_cache_key: realm_key,
                    account_window_start: windows.user_window_start,
                    realm_window_start: windows.tenant_window_start,
                    account_generation: Ulid::nil(),
                    realm_generation: Ulid::nil(),
                    window_seconds: window,
                    shared: false,
                })
        }
    }

    /// Record a successful login of one admitted account in one realm.
    ///
    /// The successful login gives back exactly the admission it spent on
    /// its account and on its realm, so both counts follow the logins that
    /// failed and the ones still in flight: a realm whose logins succeed
    /// keeps its room, and a successful login never spends the room of
    /// the realm it belongs to. A stale admission whose window has passed
    /// refunds nothing, and a shared-cache failure keeps the count.
    pub fn succeeded(&self, admission: PasswordAdmission) {
        self.succeeded_at(admission, qid_core::util::now_seconds());
    }

    pub(crate) fn succeeded_at(&self, admission: PasswordAdmission, now: u64) {
        if admission.window_seconds == 0 {
            return;
        }
        if admission.shared {
            let Some(shared) = &self.shared else {
                return;
            };
            if let Err(error) = shared.release_counter_pair(
                &admission.account_cache_key,
                admission.account_generation,
                &admission.realm_cache_key,
                admission.realm_generation,
                admission.window_seconds,
            ) {
                tracing::error!(%error, "password admission shared release failed; keeping the count");
            }
        } else {
            self.limiter.release_user_tenant_if_window_at(
                now,
                Some(&admission.user_key),
                admission.account_window_start,
                Some(&admission.tenant),
                admission.realm_window_start,
            );
        }
    }
}

#[cfg(test)]
#[path = "password_limit/tests/mod.rs"]
mod tests;
