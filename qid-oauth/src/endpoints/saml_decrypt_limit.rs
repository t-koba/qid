//! Bounded, configuration-keyed limiter for RSA-OAEP SAML assertion decryption.
//!
//! The token endpoint decrypts XML supplied by the caller, so each request can
//! force an asymmetric decryption. Only the realm id and the realm's configured
//! decryption key path name a counter: neither the assertion nor any other
//! request data contributes to the key, so a caller cannot choose a counter or
//! grow the registry by inventing names.

use qid_core::config::{
    DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS, DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS,
    SamlProtocolConfig,
};
use qid_core::error::{QidError, QidResult};
use qid_http::ratelimit::{RateLimitConfig, RateLimiter};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// Upper bound on distinct configured limiters in this process. A configured
/// pair beyond this bound is denied rather than evicting a live counter.
const MAX_CONFIGURED_LIMITERS: usize = 1024;

const DENIED_MESSAGE: &str = "SAML assertion decryption failed";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConfiguredKey {
    realm_id: String,
    key_path: String,
}

static LIMITERS: LazyLock<Mutex<HashMap<ConfiguredKey, Arc<RateLimiter>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn denied() -> QidError {
    QidError::Unauthorized {
        message: DENIED_MESSAGE.to_string(),
    }
}

/// Spend one decryption attempt from the bucket configured for this realm and
/// key path. Callers use the same rejection as a failed decryption, without
/// revealing why the key transport failed.
pub(super) fn enforce(realm_id: &str, saml: &SamlProtocolConfig) -> QidResult<()> {
    enforce_at(realm_id, saml, qid_http::ratelimit::now_seconds())
}

/// Spend one decryption attempt at an explicit time (Unix seconds).
fn enforce_at(realm_id: &str, saml: &SamlProtocolConfig, now: u64) -> QidResult<()> {
    let Some(key_path) = saml.idp_encryption_key_pem_path.as_deref() else {
        return Err(denied());
    };
    let configured_key = ConfiguredKey {
        realm_id: realm_id.to_string(),
        key_path: key_path.to_string(),
    };
    let limiter = {
        let Ok(mut limiters) = LIMITERS.lock() else {
            tracing::error!("SAML decryption limiter lock poisoned; denying request");
            return Err(denied());
        };
        if let Some(limiter) = limiters.get(&configured_key) {
            Arc::clone(limiter)
        } else {
            if limiters.len() >= MAX_CONFIGURED_LIMITERS {
                tracing::warn!("SAML decryption limiter registry is full; denying request");
                return Err(denied());
            }
            let limiter = Arc::new(RateLimiter::new(RateLimitConfig {
                max_per_user: saml
                    .decrypt_rate_limit_max_attempts
                    .unwrap_or(DEFAULT_SAML_DECRYPT_RATE_LIMIT_MAX_ATTEMPTS),
                window_seconds: saml
                    .decrypt_rate_limit_window_seconds
                    .unwrap_or(DEFAULT_SAML_DECRYPT_RATE_LIMIT_WINDOW_SECONDS),
                ..RateLimitConfig::default()
            }));
            limiters.insert(configured_key, Arc::clone(&limiter));
            limiter
        }
    };

    // The counter name is the same configuration pair that selected the
    // limiter; no attacker-controlled value is ever passed to the limiter.
    let key = format!("{realm_id}:{key_path}");
    if !limiter.check_at(now, Some(&key), None, None, None, None) {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::error::ErrorCode;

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
        let config = saml_config(2, 60, "keys/limit-a.pem");
        assert!(enforce("realm-limit-a", &config).is_ok());
        assert!(enforce("realm-limit-a", &config).is_ok());

        let error = enforce("realm-limit-a", &config).unwrap_err();
        assert_eq!(error.message(), format!("unauthorized: {DENIED_MESSAGE}"));
        assert_eq!(error.error_code(), ErrorCode::AccessDenied);
        let message = error.message().to_ascii_lowercase();
        assert!(!message.contains("rsa"));
        assert!(!message.contains("oaep"));
        assert!(!message.contains("padding"));
    }

    #[test]
    fn each_configured_realm_and_key_has_an_independent_counter() {
        let config = saml_config(1, 60, "keys/limit-b.pem");
        assert!(enforce("realm-limit-b", &config).is_ok());
        assert!(enforce("realm-limit-b", &config).is_err());

        let other_key = saml_config(1, 60, "keys/limit-b-other.pem");
        assert!(enforce("realm-limit-b", &other_key).is_ok());
        let other_realm = saml_config(1, 60, "keys/limit-b.pem");
        assert!(enforce("realm-limit-c", &other_realm).is_ok());
    }

    #[test]
    fn expired_window_allows_attempts_again_at_explicit_times() {
        let realm_id = format!("realm-limit-expiry-{}", ulid::Ulid::new());
        let config = saml_config(1, 60, "keys/limit-expiry.pem");
        let now = 1_700_000_000;
        assert!(enforce_at(&realm_id, &config, now).is_ok());
        let error = enforce_at(&realm_id, &config, now).unwrap_err();
        assert_eq!(error.message(), format!("unauthorized: {DENIED_MESSAGE}"));
        assert!(enforce_at(&realm_id, &config, now + 61).is_ok());
    }

    #[test]
    fn missing_key_path_fails_closed() {
        let mut config = saml_config(2, 60, "keys/limit-missing.pem");
        config.idp_encryption_key_pem_path = None;
        assert!(enforce("realm-limit-missing", &config).is_err());
    }
}
