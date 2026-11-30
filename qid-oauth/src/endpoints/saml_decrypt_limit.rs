//! Bounded, configuration-keyed limiter for RSA-OAEP SAML assertion decryption.
//!
//! The token endpoint decrypts XML supplied by the caller, so each request can
//! force an asymmetric decryption. Only the realm id and the realm's configured
//! decryption key path name a counter: neither the assertion nor any other
//! request data contributes to the key, so a caller cannot choose a counter or
//! grow the registry by inventing names. Counters live in `SharedState`, so a
//! new configuration starts with new budgets rather than inheriting process-old
//! counters.

use qid_core::config::{
    DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS,
    SamlProtocolConfig,
};
use qid_core::error::{QidError, QidResult};
use qid_core::state::SharedState;
use qid_core::throttle::AttemptBudget;
use qid_http::ratelimit::{RateLimitConfig, RateLimiter};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const DENIED_MESSAGE: &str = "SAML assertion decryption failed";

type Budgets = RwLock<HashMap<String, Arc<dyn AttemptBudget>>>;

#[derive(Debug)]
struct SamlBudget {
    key: String,
    limiter: RateLimiter,
}

impl AttemptBudget for SamlBudget {
    fn spend(&self, now: u64) -> bool {
        self.limiter
            .check_at(now, Some(&self.key), None, None, None, None)
    }
}

fn denied() -> QidError {
    QidError::Unauthorized {
        message: DENIED_MESSAGE.to_string(),
    }
}

/// Spend one decryption attempt from the budget configured for this realm and
/// key path. Callers use the same rejection as a failed decryption, without
/// revealing why the key transport failed.
pub(super) fn enforce<R>(
    state: &SharedState<R>,
    realm_id: &str,
    saml: &SamlProtocolConfig,
) -> QidResult<()> {
    enforce_in(
        &state.saml_decrypt_budgets,
        realm_id,
        saml,
        qid_http::ratelimit::now_seconds(),
    )
}

/// Spend one decryption attempt at an explicit time (Unix seconds).
fn enforce_in(
    budgets: &Budgets,
    realm_id: &str,
    saml: &SamlProtocolConfig,
    now: u64,
) -> QidResult<()> {
    let Some(key_path) = saml.idp_encryption_key_pem_path.as_deref() else {
        return Err(denied());
    };
    let key = format!("{realm_id}:{key_path}");
    // One write guard covers lookup and insertion. Nothing here depends on
    // `if let` temporary scope: a read guard in the scrutinee would remain
    // alive through the else branch under some editions, so a cold key could
    // try to take the write lock while still holding the read lock.
    let mut guard = budgets.write().map_err(|_| denied())?;
    let budget = Arc::clone(guard.entry(key.clone()).or_insert_with(|| {
        Arc::new(SamlBudget {
            key: key.clone(),
            limiter: RateLimiter::new(RateLimitConfig {
                max_per_user: saml
                    .decrypt_rate_limit_max_attempts
                    .unwrap_or(DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS),
                window_seconds: saml
                    .decrypt_rate_limit_window_seconds
                    .unwrap_or(DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS),
                ..RateLimitConfig::default()
            }),
        })
    }));

    if !budget.spend(now) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::error::ErrorCode;

    fn empty_budgets() -> Budgets {
        RwLock::new(HashMap::new())
    }

    fn saml_config(max: u32, window: u64, key_path: &str) -> SamlProtocolConfig {
        SamlProtocolConfig {
            idp_encryption_key_pem_path: Some(key_path.to_string()),
            decrypt_rate_limit_max_attempts: Some(max),
            decrypt_rate_limit_window_seconds: Some(window),
            ..SamlProtocolConfig::default()
        }
    }

    #[test]
    fn configured_attempts_pass_and_the_next_is_rejected() {
        let budgets = empty_budgets();
        let config = saml_config(2, 60, "keys/limit-a.pem");
        assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());
        assert!(enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).is_ok());

        let error = enforce_in(&budgets, "realm-limit-a", &config, 1_700_000_000).unwrap_err();
        assert_eq!(error.message(), format!("unauthorized: {DENIED_MESSAGE}"));
        assert_eq!(error.error_code(), ErrorCode::AccessDenied);
        let message = error.message().to_ascii_lowercase();
        assert!(!message.contains("rsa"));
        assert!(!message.contains("oaep"));
        assert!(!message.contains("padding"));
    }

    #[test]
    fn each_configured_realm_and_key_has_an_independent_counter() {
        let budgets = empty_budgets();
        let now = 1_700_000_000;
        let config = saml_config(1, 60, "keys/limit-b.pem");
        assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_ok());
        assert!(enforce_in(&budgets, "realm-limit-b", &config, now).is_err());

        let other_key = saml_config(1, 60, "keys/limit-b-other.pem");
        assert!(enforce_in(&budgets, "realm-limit-b", &other_key, now).is_ok());
        let other_realm = saml_config(1, 60, "keys/limit-b.pem");
        assert!(enforce_in(&budgets, "realm-limit-c", &other_realm, now).is_ok());
    }

    #[test]
    fn expired_window_allows_attempts_again_at_explicit_times() {
        let budgets = empty_budgets();
        let realm_id = format!("realm-limit-expiry-{}", ulid::Ulid::new());
        let config = saml_config(1, 60, "keys/limit-expiry.pem");
        let now = 1_700_000_000;
        assert!(enforce_in(&budgets, &realm_id, &config, now).is_ok());
        let error = enforce_in(&budgets, &realm_id, &config, now).unwrap_err();
        assert_eq!(error.message(), format!("unauthorized: {DENIED_MESSAGE}"));
        assert!(enforce_in(&budgets, &realm_id, &config, now + 61).is_ok());
    }

    #[test]
    fn budgets_die_with_the_state_that_owns_them() {
        let config = saml_config(1, 60, "keys/limit-lifetime.pem");
        let now = 1_700_000_000;
        let old = empty_budgets();
        assert!(enforce_in(&old, "realm-lifetime", &config, now).is_ok());
        assert!(enforce_in(&old, "realm-lifetime", &config, now).is_err());

        // A new state (and its new configuration) starts with fresh budgets.
        let fresh = empty_budgets();
        assert!(enforce_in(&fresh, "realm-lifetime", &config, now).is_ok());
    }

    #[test]
    fn more_than_a_thousand_configured_pairs_all_get_a_budget() {
        let budgets = empty_budgets();
        let now = 1_700_000_000;
        for index in 0..1025 {
            let config = saml_config(1, 60, &format!("keys/limit-{index}.pem"));
            assert!(
                enforce_in(&budgets, &format!("realm-{index}"), &config, now).is_ok(),
                "configured pair {index} must not hit a process-lifetime cap"
            );
        }
    }

    #[test]
    fn missing_key_path_fails_closed() {
        let budgets = empty_budgets();
        let mut config = saml_config(2, 60, "keys/limit-missing.pem");
        config.idp_encryption_key_pem_path = None;
        assert!(enforce_in(&budgets, "realm-limit-missing", &config, 1_700_000_000).is_err());
    }
}
