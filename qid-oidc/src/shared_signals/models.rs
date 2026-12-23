use super::*;

/// Configuration published at `/.well-known/ssf-configuration`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsfStreamConfiguration {
    pub issuer: String,
    pub jwks_uri: String,
    pub delivery_methods_supported: Vec<DeliveryMethod>,
    pub events_supported: Vec<String>,
    pub events_delivered: Vec<String>,
    pub default_subjects_supported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "delivery_method", rename_all = "snake_case")]
pub enum DeliveryMethod {
    /// HTTPS POST as defined in the SSF Profile 1.0 §4.1.
    HttpPost {
        url: String,
        #[serde(default)]
        authorization_header_name: Option<String>,
    },
}

/// A single registered event stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsfStream {
    pub realm_id: String,
    pub stream_id: String,
    pub delivery: DeliveryMethod,
    pub events_requested: Vec<String>,
    #[serde(default)]
    pub outbound_transmission: bool,
    pub transmitter_issuer: String,
    pub transmitter_jwks: JwkSet,
    pub transmitter_alg: String,
    pub audience: String,
    pub status: String,
}

pub(super) const SESSION_REVOKED: &str =
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
pub(super) const CAEP_EVENT_TYPES: &[&str] = &[
    SESSION_REVOKED,
    "https://schemas.openid.net/secevent/caep/event-type/token-claims-change",
    "https://schemas.openid.net/secevent/caep/event-type/credential-change",
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change",
];

pub(super) const RISC_EVENT_TYPES: &[&str] = &[
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required",
    "https://schemas.openid.net/secevent/risc/event-type/account-purged",
    "https://schemas.openid.net/secevent/risc/event-type/account-disabled",
    "https://schemas.openid.net/secevent/risc/event-type/account-enabled",
    "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked",
];

pub(super) const SCIM_EVENT_TYPES: &[&str] = &[
    "urn:ietf:params:scim:event:create",
    "urn:ietf:params:scim:event:update",
    "urn:ietf:params:scim:event:delete",
];
