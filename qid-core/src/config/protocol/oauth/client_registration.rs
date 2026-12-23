use super::*;
use std::num::{NonZeroU32, NonZeroUsize};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicClientRegistrationConfig {
    pub enabled: bool,
    /// Allow dynamic client registration without an initial access token; default `false`.
    pub allow_open_registration: bool,
    /// Maximum successful registrations per initial access token. Absent means unlimited.
    pub initial_access_token_max_registrations: Option<NonZeroU32>,
    /// Maximum tokenless (open) registrations persisted per realm. Absent means unlimited.
    pub open_registration_max_clients: Option<NonZeroUsize>,
}

impl<'de> Deserialize<'de> for DynamicClientRegistrationConfig {
    enabled_or_object!(enabled = "bool::default";
        allow_open_registration: bool = "bool::default",
        initial_access_token_max_registrations: Option<NonZeroU32> = "Option::default",
        open_registration_max_clients: Option<NonZeroUsize> = "Option::default",
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CibaMode {
    #[default]
    Poll,
    Ping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CibaConfig {
    pub enabled: bool,
    pub mode: CibaMode,
}

impl Default for CibaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: CibaMode::Poll,
        }
    }
}

impl<'de> Deserialize<'de> for CibaConfig {
    enabled_or_object!(enabled = "bool::default"; mode: CibaMode = "CibaMode::default");
}

/// The realm's pushed authorization request setting.
///
/// Realm-wide enforcement uses `require_pushed_authorization_requests`, while
/// RFC 9126 also defines the separate per-client metadata on `Client`. The
/// former config list named clients the product never read, so it was removed:
/// a configuration that still sets `required_for` is a configuration error
/// naming the key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParConfig {
    pub enabled: bool,
}

impl<'de> Deserialize<'de> for ParConfig {
    enabled_or_object!(enabled = "bool::default";);
}
