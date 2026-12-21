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
        qid_core::util::now_seconds(),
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
#[path = "saml_decrypt_limit/tests.rs"]
mod tests;
