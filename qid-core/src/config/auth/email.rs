use super::*;

/// Reserved HttpOnly cookie used to bind email magic-link redemption to its initiating browser.
pub const EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME: &str = "__Host-qid_email_magic_binding";

/// Standalone passwordless email authentication, not an MFA factor.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EmailMagicLinkConfig {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub max_attempts: u32,
    pub max_issuances_per_window: u32,
    pub issuance_window_seconds: u64,
}

impl Default for EmailMagicLinkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_seconds: 600,
            max_attempts: 5,
            max_issuances_per_window: 5,
            issuance_window_seconds: 3600,
        }
    }
}

impl EmailMagicLinkConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.ttl_seconds == 0
            || self.max_attempts == 0
            || self.max_issuances_per_window == 0
            || self.issuance_window_seconds == 0
        {
            return Err(QidError::Config {
                message: "authentication.email_magic_link requires positive ttl_seconds, max_attempts, max_issuances_per_window and issuance_window_seconds".into(),
            });
        }
        if !ttl_expiry_representable(self.ttl_seconds) {
            return Err(QidError::Config {
                message: "authentication.email_magic_link.ttl_seconds is not representable: stored expiries are i64 epoch seconds; ttl_seconds must not exceed i64::MAX".into(),
            });
        }
        Ok(())
    }
}

/// Server-authored expiry and rolling per-account issuance policy.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PasswordResetConfig {
    pub ttl_seconds: u64,
    pub max_issuances_per_window: u32,
    pub issuance_window_seconds: u64,
}

impl Default for PasswordResetConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: 900,
            max_issuances_per_window: 5,
            issuance_window_seconds: 3600,
        }
    }
}

impl PasswordResetConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.ttl_seconds == 0
            || self.max_issuances_per_window == 0
            || self.issuance_window_seconds == 0
        {
            return Err(QidError::Config {
                message: "authentication.password_reset requires positive ttl_seconds, max_issuances_per_window and issuance_window_seconds".into(),
            });
        }
        if !ttl_expiry_representable(self.ttl_seconds) {
            return Err(QidError::Config {
                message: "authentication.password_reset.ttl_seconds is not representable: stored expiries are i64 epoch seconds; ttl_seconds must not exceed i64::MAX".into(),
            });
        }
        Ok(())
    }
}

/// Policy for delivered, session-bound email ownership challenges.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct EmailVerificationConfig {
    pub ttl_seconds: u64,
    pub max_attempts: u32,
    pub max_issuances_per_window: u32,
    pub issuance_window_seconds: u64,
}

impl Default for EmailVerificationConfig {
    fn default() -> Self {
        Self {
            ttl_seconds: 600,
            max_attempts: 5,
            max_issuances_per_window: 5,
            issuance_window_seconds: 3600,
        }
    }
}

impl EmailVerificationConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.ttl_seconds == 0
            || self.max_attempts == 0
            || self.max_issuances_per_window == 0
            || self.issuance_window_seconds == 0
        {
            return Err(QidError::Config {
                message: "authentication.email_verification requires positive ttl_seconds, max_attempts, max_issuances_per_window and issuance_window_seconds".into(),
            });
        }
        if !ttl_expiry_representable(self.ttl_seconds) {
            return Err(QidError::Config {
                message: "authentication.email_verification.ttl_seconds is not representable: stored expiries are i64 epoch seconds; ttl_seconds must not exceed i64::MAX".into(),
            });
        }
        Ok(())
    }
}
