//! Admission control for TOTP proof attempts.
//!
//! The realm's TOTP policy bounds the failed proofs one account may spend
//! within a fixed window. This limiter counts *admissions*: the proofs that
//! reach verification at all. It answers after the user and the TOTP
//! credential are known and before any code verification, so a spray of
//! guesses costs the deployment nothing once the admission budget is spent.
//! A proof that verifies and wins the step claim gives its admission back;
//! wrong codes, malformed codes, replays and step-claim losers keep the
//! admission they spent.
//!
//! The limiter is process-local memory: restarting the process, or running
//! more than one process, does not share counts. It is not a distributed
//! protection mechanism.

use qid_core::config::TotpConfig;
use qid_http::ratelimit::{AxisLimit, RateLimitConfig, RateLimiter};

/// The admission limiter the TOTP confirmation and authentication paths share.
///
/// The limiter holds no policy of its own: the account's limit and window
/// are the realm's `max_failed_attempts` and `failed_attempt_window_seconds`.
pub struct TotpAttemptLimiter {
    limiter: RateLimiter,
}

impl Default for TotpAttemptLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl TotpAttemptLimiter {
    /// A limiter that takes every limit from the realm's TOTP policy.
    pub fn new() -> Self {
        Self {
            limiter: RateLimiter::new(RateLimitConfig::default()),
        }
    }

    /// The admission key of one account in one realm.
    ///
    /// The realm's own identifier and the exact bytes of the user identifier
    /// name the account, so two realms never share a count. The length
    /// prefix keeps a realm identifier that itself contains a colon from
    /// colliding with another realm and user pair.
    fn account_key(realm: &str, user_id: &str) -> String {
        format!("{}:{realm}:{user_id}", realm.len())
    }

    /// Whether a TOTP proof may reach verification.
    ///
    /// The account's count follows the realm's `max_failed_attempts` and
    /// `failed_attempt_window_seconds`. The window is fixed: attempts do not
    /// extend it, and a TOTP code step rolling over does not reset it. A
    /// proof refused here never reaches code verification, step consumption,
    /// enrolment activation or session creation.
    pub fn admit(&self, realm: &str, user_id: &str, policy: &TotpConfig) -> bool {
        // The tenant axis is absent: each account carries its own budget and
        // there is no realm-wide TOTP aggregate. Its limit is unused.
        let window = policy.failed_attempt_window_seconds;
        self.limiter.check_user_tenant(
            Some(&Self::account_key(realm, user_id)),
            AxisLimit::new(policy.max_failed_attempts, window),
            None,
            AxisLimit::new(u32::MAX, window),
        )
    }

    /// Record a successful TOTP proof of one account in one realm.
    ///
    /// The successful proof gives back the admission it spent, so the count
    /// follows the proofs that failed and the ones still in flight. A failure
    /// before the success is still counted.
    pub fn succeeded(&self, realm: &str, user_id: &str) {
        self.limiter
            .release_user(&Self::account_key(realm, user_id));
    }
}

#[cfg(test)]
#[path = "totp_limit/tests.rs"]
mod tests;
