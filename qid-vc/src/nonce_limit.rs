//! Bounded, configuration-keyed issuance budget for the OID4VCI Nonce Endpoint.
//!
//! The Nonce Endpoint is unauthenticated, so each request can mint state in
//! the shared cache. The budget bounds how many nonces one configured realm
//! may mint within its window in this process. Only the resolved realm id
//! names a counter: neither `X-Forwarded-For`, the peer address, nor any
//! other request data contributes to the key, so a caller cannot choose a
//! counter or grow the registry by inventing names. Counters live in
//! `SharedState`, so a new configuration starts with new budgets rather than
//! inheriting process-old counters.

use qid_core::config::{
    DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS,
    VcProtocolConfig,
};
use qid_core::error::{QidError, QidResult};
use qid_core::state::SharedState;
use qid_core::throttle::AttemptBudget;
use qid_http::ratelimit::{RateLimitConfig, RateLimiter};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Generic refusal for a spent issuance budget. The message names no limit,
/// window, counter, or configuration value.
const DENIED_MESSAGE: &str = "VC nonce issuance is temporarily unavailable";

type Budgets = RwLock<HashMap<String, Arc<dyn AttemptBudget>>>;

#[derive(Debug)]
struct NonceBudget {
    key: String,
    limiter: RateLimiter,
}

impl AttemptBudget for NonceBudget {
    fn spend(&self, now: u64) -> bool {
        self.limiter
            .check_at(now, None, None, None, None, Some(&self.key))
    }
}

fn denied() -> QidError {
    QidError::TooManyRequests {
        message: DENIED_MESSAGE.to_string(),
    }
}

/// Spend one Nonce Endpoint issuance from the budget configured for this realm.
///
/// The caller enforces this before generating a nonce or writing to the
/// shared cache, so a denied request allocates nothing. Denial is HTTP 429
/// with a generic message that discloses no budget internals.
pub(crate) fn enforce<R>(
    state: &SharedState<R>,
    realm_id: &str,
    vc: &VcProtocolConfig,
) -> QidResult<()> {
    enforce_in(
        &state.vc_nonce_budgets,
        realm_id,
        vc,
        qid_http::ratelimit::now_seconds(),
    )
}

/// Spend one issuance from the realm's budget at an explicit time (Unix seconds).
fn enforce_in(budgets: &Budgets, realm_id: &str, vc: &VcProtocolConfig, now: u64) -> QidResult<()> {
    // The key is the configured realm alone: no caller-controlled network
    // identity participates, so key creation cannot be driven by the caller.
    let key = realm_id.to_string();
    // One write guard covers lookup and insertion. Nothing here depends on
    // `if let` temporary scope: a read guard in the scrutinee would remain
    // alive through the else branch under some editions, so a cold key could
    // try to take the write lock while still holding the read lock.
    let mut guard = budgets.write().map_err(|_| denied())?;
    let budget = Arc::clone(guard.entry(key.clone()).or_insert_with(|| {
        Arc::new(NonceBudget {
            key: key.clone(),
            limiter: RateLimiter::new(RateLimitConfig {
                max_per_tenant: vc
                    .nonce_rate_limit_max_attempts
                    .unwrap_or(DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS),
                window_seconds: vc
                    .nonce_rate_limit_window_seconds
                    .unwrap_or(DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS),
                ..RateLimitConfig::default()
            }),
        })
    }));
    drop(guard);

    if !budget.spend(now) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::config::VcProtocolConfig;

    fn empty_budgets() -> Budgets {
        RwLock::new(HashMap::new())
    }

    fn vc_config(max: u32, window: u64) -> VcProtocolConfig {
        VcProtocolConfig {
            nonce_rate_limit_max_attempts: Some(max),
            nonce_rate_limit_window_seconds: Some(window),
            ..VcProtocolConfig::default()
        }
    }

    #[test]
    fn configured_attempts_pass_and_the_next_is_rejected_without_internals() {
        let budgets = empty_budgets();
        let config = vc_config(2, 60);
        assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());
        assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());

        let error = enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).unwrap_err();
        assert_eq!(error.status_code(), 429);
        assert_eq!(
            error.message(),
            format!("too many requests: {DENIED_MESSAGE}")
        );
        let message = error.message().to_ascii_lowercase();
        assert!(!message.contains("budget"));
        assert!(!message.contains("rate"));
        assert!(!message.contains("limit"));
        assert!(!message.contains("window"));
        assert!(!message.contains("realm-limit-a"));
    }

    #[test]
    fn each_configured_realm_has_an_independent_counter() {
        let budgets = empty_budgets();
        let now = 1_700_000_000;
        let config = vc_config(1, 60);
        assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_ok());
        assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_err());
        assert!(enforce_in(&budgets, "realm-limit-c", &config, now).is_ok());
    }

    #[test]
    fn expired_window_allows_attempts_again_at_explicit_times() {
        let budgets = empty_budgets();
        let config = vc_config(1, 60);
        let now = 1_700_000_000;
        assert!(enforce_in(&budgets, "realm-limit-expiry", &config, now).is_ok());
        assert_eq!(
            enforce_in(&budgets, "realm-limit-expiry", &config, now)
                .unwrap_err()
                .status_code(),
            429
        );
        assert!(enforce_in(&budgets, "realm-limit-expiry", &config, now + 61).is_ok());
    }

    #[test]
    fn a_fresh_budget_map_starts_with_empty_counters() {
        let config = vc_config(1, 60);
        let now = 1_700_000_000;
        let old = empty_budgets();
        assert!(enforce_in(&old, "realm-lifetime", &config, now).is_ok());
        assert!(enforce_in(&old, "realm-lifetime", &config, now).is_err());

        // A new state (and its new configuration) starts with fresh budgets.
        let fresh = empty_budgets();
        assert!(enforce_in(&fresh, "realm-lifetime", &config, now).is_ok());
    }

    #[test]
    fn missing_configuration_falls_back_to_the_documented_defaults() {
        let budgets = empty_budgets();
        let config = VcProtocolConfig::default();
        assert_eq!(
            config.nonce_rate_limit_max_attempts, None,
            "absent attempts must mean the documented default"
        );
        assert_eq!(
            config.nonce_rate_limit_window_seconds, None,
            "absent window must mean the documented default"
        );
        assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_MAX_ATTEMPTS, 5_000);
        assert_eq!(DEFAULT_VC_NONCE_RATE_LIMIT_WINDOW_SECONDS, 300);
        // One admission under real defaults spends nothing observable here;
        // the check is that defaults construct a usable budget.
        assert!(enforce_in(&budgets, "realm-defaults", &config, 1_700_000_000).is_ok());
    }
}
