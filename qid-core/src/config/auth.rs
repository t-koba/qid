use super::*;

pub use email::{
    EMAIL_MAGIC_LINK_BINDING_COOKIE_NAME, EmailMagicLinkConfig, EmailVerificationConfig,
    PasswordResetConfig,
};
pub use mfa::{MfaConfig, TotpConfig};
pub use observability::{LogConfig, MetricsConfig, ObservabilityConfig, TracingConfig};
pub use passkey::PasskeyConfig;
pub use password::{
    Argon2idCostConfig, PASSWORD_HASH_ALGORITHM, PasswordConfig, PasswordPepperConfig,
    PasswordSecretSource,
};
pub use pep::{
    DecisionCacheClass, PepAuthMethod, PepCapabilityConfig, PepDecisionCacheConfig,
    PepDecisionConfig, PepRegistrationAuthConfig, PepRegistrationConfig, PepRegistrationsConfig,
    ProxyAssertionConfig,
};
pub use policy::{PolicyBundleConfig, PolicyConfig};
pub use push::{PushConfig, push_retention_seconds};
pub use refresh_token::{REFRESH_REUSE_DETECTION_REVOKE_FAMILY, RefreshTokenConfig};
pub use session::{BrowserSessionConfig, SessionConfig};
pub use sms_recovery::{SMS_RECOVERY_BINDING_COOKIE_NAME, SmsRecoveryConfig};
mod email;
mod mfa;
mod observability;
mod passkey;
mod password;
mod pep;
mod policy;
mod push;
mod refresh_token;
mod session;
mod sms_recovery;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct AuthenticationConfig {
    #[serde(default)]
    pub email_magic_link: EmailMagicLinkConfig,
    #[serde(default)]
    pub email_verification: EmailVerificationConfig,
    #[serde(default)]
    pub password_reset: PasswordResetConfig,
    #[serde(default)]
    pub passkeys: PasskeyConfig,
    #[serde(default)]
    pub password: PasswordConfig,
    #[serde(default)]
    pub mfa: MfaConfig,
    /// When true, password authentication is explicitly blocked.
    /// Passkeys must be enabled. Password config is ignored.
    #[serde(default = "default_false")]
    pub passwordless_only: bool,
}
