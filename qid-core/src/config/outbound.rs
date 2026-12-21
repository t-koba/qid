use serde::Deserialize;
use url::Url;

use crate::error::{QidError, QidResult};

/// Realm-local authorization for registration-controlled, server-fetched callbacks.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ClientCallbackDestinationsConfig {
    pub backchannel_logout: DestinationPolicyConfig,
    pub ciba_notification: DestinationPolicyConfig,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationPolicyConfig {
    pub allowed_origins: Vec<String>,
}

/// Bounded reasons, deliberately containing no submitted URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestinationAuthorizationError {
    InvalidUrl,
    InvalidOrigin,
    NotAllowed,
}

impl std::fmt::Display for DestinationAuthorizationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid_callback_url",
            Self::InvalidOrigin => "invalid_allowed_origin",
            Self::NotAllowed => "origin_not_allowed",
        })
    }
}

impl std::error::Error for DestinationAuthorizationError {}

fn parse_endpoint(raw: &str) -> Result<Url, DestinationAuthorizationError> {
    let invalid = DestinationAuthorizationError::InvalidUrl;
    // Url's browser-compatible parser repairs whitespace, missing slashes and
    // backslashes. Reject those inputs rather than silently repairing metadata.
    if raw.is_empty()
        || raw.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || raw.contains('\\')
    {
        return Err(invalid);
    }
    let (_, rest) = raw.split_once("://").ok_or(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or(invalid)?;
    if authority.is_empty() || authority.contains('@') || authority.ends_with(':') {
        return Err(invalid);
    }
    let url = Url::parse(raw).map_err(|_| invalid)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port_or_known_default().is_none_or(|port| port == 0)
        || url
            .host_str()
            .is_some_and(|host| host.contains('*') || host.starts_with('.'))
    {
        return Err(invalid);
    }
    Ok(url)
}

fn parse_origin(raw: &str) -> Result<Url, DestinationAuthorizationError> {
    let invalid = DestinationAuthorizationError::InvalidOrigin;
    let url = parse_endpoint(raw).map_err(|_| invalid)?;
    // Check the input path too: normalization must not turn /foo/.. into an origin.
    let rest = raw.split_once("://").ok_or(invalid)?.1;
    let path = rest.find('/').map(|index| &rest[index..]).unwrap_or("");
    if !matches!(path, "" | "/") || url.query().is_some() {
        return Err(invalid);
    }
    Ok(url)
}

impl DestinationPolicyConfig {
    pub fn authorize(&self, raw: &str) -> Result<Url, DestinationAuthorizationError> {
        let endpoint = parse_endpoint(raw)?;
        // Invalid configuration fails closed even when constructed without validation.
        let origins = self.allowed_origins.iter().map(|raw| parse_origin(raw));
        let mut allowed = false;
        for origin in origins {
            if origin?.origin() == endpoint.origin() {
                allowed = true;
            }
        }
        if allowed {
            Ok(endpoint)
        } else {
            Err(DestinationAuthorizationError::NotAllowed)
        }
    }

    pub(super) fn validate(&self, realm_id: &str, purpose: &str) -> QidResult<()> {
        for raw in &self.allowed_origins {
            parse_origin(raw).map_err(|reason| QidError::Config {
                message: format!("realm {realm_id} client callback {purpose}: {reason}"),
            })?;
        }
        Ok(())
    }
}

impl ClientCallbackDestinationsConfig {
    pub(super) fn validate(&self, realm_id: &str) -> QidResult<()> {
        self.backchannel_logout
            .validate(realm_id, "backchannel_logout")?;
        self.ciba_notification
            .validate(realm_id, "ciba_notification")
    }
}

#[cfg(test)]
#[path = "outbound/tests.rs"]
mod tests;
