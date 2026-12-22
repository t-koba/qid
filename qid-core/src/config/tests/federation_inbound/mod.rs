use super::super::*;
use super::{minimal_config, temp_config_path};
pub(super) fn config_with_provider_kind(kind: &str) -> QidConfig {
    let mut config = minimal_config();
    config.realms[0].protocols.federation.inbound_providers = vec![InboundProviderConfig {
        id: "provider".to_string(),
        kind: kind.to_string(),
        issuer: "https://idp.example.com".to_string(),
        authorization_response_iss_parameter_supported: false,
        enabled: false,
        domains: Vec::new(),
        social_provider: None,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jit_provisioning: false,
        account_linking: false,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }];
    config
}
mod federation;
mod inbound_providers;
mod kerberos;
mod pairwise;
