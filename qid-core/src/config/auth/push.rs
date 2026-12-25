use super::*;

/// Push proof and issuance policy. Provider availability is a separate runtime
/// prerequisite; enabling this flag alone never authorizes login or enrollment.
/// Disabling delivery must not permit password-only login for an enrolled user.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PushConfig {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub max_attempts: u32,
    /// Realm + user + purpose budget, shared by every device.
    pub max_issuances_per_window: u32,
    pub issuance_window_seconds: u64,
    /// Independent quota-history floor for cleanup, in seconds.
    pub retention_seconds: Option<u64>,
    pub resend_cooldown_seconds: u64,
    pub recent_reauth_seconds: u64,
    pub max_destination_bytes: usize,
    pub max_proof_bytes: usize,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_seconds: 300,
            max_attempts: 5,
            max_issuances_per_window: 5,
            issuance_window_seconds: 3600,
            retention_seconds: None,
            resend_cooldown_seconds: 30,
            recent_reauth_seconds: 300,
            max_destination_bytes: 1024,
            max_proof_bytes: 4096,
        }
    }
}

/// Retain push issuance history through every realm's effective quota horizon.
///
/// The cleanup API stores one repository-wide retention horizon, so use the
/// largest per-realm issuance window or configured retention floor. With no
/// realms, keep the default 24-hour history floor.
pub fn push_retention_seconds<'a>(policies: impl IntoIterator<Item = &'a PushConfig>) -> u64 {
    const DEFAULT_FLOOR: u64 = 86_400;
    policies
        .into_iter()
        .map(|push| {
            push.issuance_window_seconds
                .max(push.retention_seconds.unwrap_or(DEFAULT_FLOOR))
        })
        .max()
        .unwrap_or(DEFAULT_FLOOR)
}

impl PushConfig {
    pub(crate) fn validate(&self) -> QidResult<()> {
        if self.ttl_seconds == 0
            || self.max_attempts == 0
            || self.max_issuances_per_window == 0
            || self.issuance_window_seconds == 0
            || self.retention_seconds == Some(0)
            || self.resend_cooldown_seconds == 0
            || self.recent_reauth_seconds == 0
            || self.max_destination_bytes == 0
            || self.max_proof_bytes == 0
        {
            return Err(QidError::Config { message: "authentication.mfa.push requires positive ttl_seconds, max_attempts, max_issuances_per_window, issuance_window_seconds, retention_seconds (if set), resend_cooldown_seconds, recent_reauth_seconds, max_destination_bytes and max_proof_bytes".into() });
        }
        if !ttl_expiry_representable(self.ttl_seconds) {
            return Err(QidError::Config {
                message: "authentication.mfa.push.ttl_seconds is not representable: stored expiries are i64 epoch seconds; ttl_seconds must not exceed i64::MAX".into(),
            });
        }
        Ok(())
    }
}
