use super::*;

/// Recovery only. Destinations are enrolled out of band by the operator, never by a login request.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SmsRecoveryConfig {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub max_attempts: u32,
    pub max_issuances_per_window: u32,
    pub issuance_window_seconds: u64,
    pub destinations: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for SmsRecoveryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmsRecoveryConfig")
            .field("enabled", &self.enabled)
            .field("destinations", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Default for SmsRecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_seconds: 300,
            max_attempts: 5,
            max_issuances_per_window: 5,
            issuance_window_seconds: 3600,
            destinations: Default::default(),
        }
    }
}

impl SmsRecoveryConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if !ttl_expiry_representable(self.ttl_seconds) {
            return Err(QidError::Config {
                message: "authentication.mfa.sms_recovery.ttl_seconds is not representable: stored expiries are i64 epoch seconds; ttl_seconds must not exceed i64::MAX".into(),
            });
        }
        if self.ttl_seconds == 0
            || self.max_attempts == 0
            || self.max_issuances_per_window == 0
            || self.issuance_window_seconds == 0
            || self.destinations.iter().any(|(user, phone)| {
                user.trim().is_empty()
                    || !phone.starts_with('+')
                    || !(9..=16).contains(&phone.len())
                    || !phone.as_bytes()[1..].iter().all(u8::is_ascii_digit)
            })
        {
            return Err(QidError::Config { message: "authentication.mfa.sms_recovery requires positive ttl_seconds, max_attempts, max_issuances_per_window and issuance_window_seconds and account-keyed international phone destinations".into() });
        }
        Ok(())
    }
}

pub const SMS_RECOVERY_BINDING_COOKIE_NAME: &str = "__Host-qid_sms_recovery";
