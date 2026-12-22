//! Realm configuration and its validation.

use super::*;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    #[serde(default)]
    pub client_callback_destinations: ClientCallbackDestinationsConfig,
    pub id: String,
    pub issuer: String,
    /// Secret that keys pairwise subjects. Absent means this realm cannot
    /// issue pairwise subjects; public subjects are unaffected.
    #[serde(default)]
    pub pairwise_subject_secret: Option<PairwiseSubjectSecret>,
    /// Trusted mapping from the exact immutable client record ID (`Client.id`)
    /// to canonical sector host. Empty by default; each pairwise client
    /// record must be listed by its record ID, never by the caller-chosen
    /// public `client_id`.
    #[serde(default)]
    pub pairwise_sector_memberships: HashMap<String, String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub clients: Vec<StaticClientConfig>,
    #[serde(default)]
    pub protocols: ProtocolConfig,
    #[serde(default)]
    pub authentication: AuthenticationConfig,
    #[serde(default)]
    pub sessions: SessionConfig,
    #[serde(default)]
    pub pep_registrations: PepRegistrationsConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
}

impl RealmConfig {
    pub(super) fn validate(&self) -> QidResult<()> {
        self.validate_oidc_logout()?;
        self.client_callback_destinations.validate(&self.id)?;
        self.protocols.workload.validate(&self.id)?;
        self.protocols.aauth.validate(&self.id)?;
        self.protocols.ciam.attestation.validate(&self.id)?;
        self.validate_network_aaa()?;
        self.validate_realm_identity()?;
        self.validate_pairwise_subjects()?;
        self.validate_policy_bundles()?;
        self.validate_oidc_flows()?;
        self.validate_iga_access_request()?;
        self.validate_oauth()?;
        self.validate_clients()?;
        self.validate_directory()?;
        self.validate_saml()?;
        self.validate_federation()?;
        self.validate_inbound_providers()?;
        self.validate_scim()?;
        self.validate_pep_registrations()?;
        self.validate_sessions()?;
        self.validate_authentication()?;
        self.validate_vc()?;
        Ok(())
    }
}

fn is_url_safe_realm_id(realm_id: &str) -> bool {
    realm_id.bytes().all(
        |byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'~' | b'-'),
    ) && !is_dot_segment(realm_id)
}

pub(crate) fn validate_person_server_issuer_uniqueness(config: &QidConfig) -> QidResult<()> {
    use crate::config::protocol::person_server_host_key;
    // The Person Server has a dedicated host: it must never share the main
    // public host, or its discovery paths would be served there too.
    let public_host = url::Url::parse(&config.server.public_base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_ascii_lowercase));
    let mut seen: std::collections::HashMap<(String, u16), &str> = std::collections::HashMap::new();
    for realm in &config.realms {
        let Some(issuer) = realm.protocols.aauth.person_server_issuer.as_deref() else {
            continue;
        };
        let Some(key) = person_server_host_key(issuer) else {
            continue;
        };
        if public_host.as_deref() == Some(key.0.as_str()) {
            return Err(QidError::Config {
                message: format!(
                    "protocols.aauth.person_server_issuer in realm {} must use a dedicated host different from server.public_base_url host {}",
                    realm.id, key.0
                ),
            });
        }
        if let Some(first) = seen.get(&key) {
            return Err(QidError::Config {
                message: format!(
                    "duplicate protocols.aauth.person_server_issuer {issuer} in realms {first} and {}",
                    realm.id
                ),
            });
        }
        seen.insert(key, realm.id.as_str());
    }
    Ok(())
}

pub(crate) fn validate_multi_realm_issuer_routes(config: &QidConfig) -> QidResult<()> {
    if config.realms.len() < 2 {
        return Ok(());
    }
    let base = config.server.public_base_url.trim_end_matches('/');
    for realm in &config.realms {
        let expected = format!("{base}/realms/{}", realm.id);
        if realm.issuer.trim_end_matches('/') != expected {
            return Err(QidError::Config {
                message: format!(
                    "multi-realm issuer for realm {} must be {} to match realm-scoped discovery routes",
                    realm.id, expected
                ),
            });
        }
    }
    Ok(())
}
mod identity_directory;
mod inbound_providers;

#[cfg(test)]
pub(crate) use inbound_providers::validate_inbound_provider_issuer_uniqueness;
pub use inbound_providers::{
    is_front_channel_inbound_provider_kind, is_known_inbound_provider_kind,
};
mod oauth;
mod oidc;
mod saml_federation;
mod sessions_vc;
