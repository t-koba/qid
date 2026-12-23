use super::types::{ClaimMapping, InboundIdentityProvider, InboundProviderKind};

// ---------------------------------------------------------------------------
// F1: Named Inbound IdP Connector Profiles
// ---------------------------------------------------------------------------

/// Azure AD / Entra ID connector profile with well-known endpoints and claim mappings.
///
/// The `tenant_id` can be a UUID or a well-known value such as `"common"`, `"organizations"`,
/// or `"consumers"`.
pub fn azure_ad_provider(
    tenant_id: &str,
    client_id: &str,
    client_secret: &str,
) -> InboundIdentityProvider {
    InboundIdentityProvider {
        id: format!("entra-{tenant_id}"),
        kind: InboundProviderKind::EntraId,
        issuer: format!("https://login.microsoftonline.com/{tenant_id}/v2.0"),
        enabled: true,
        domains: vec![format!("{tenant_id}.onmicrosoft.com")],
        social_provider: None,
        client_id: Some(client_id.to_owned()),
        client_secret: Some(client_secret.to_owned()),
        token_url: Some(format!(
            "https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
        )),
        userinfo_url: Some("https://graph.microsoft.com/oidc/userinfo".to_owned()),
        jit_provisioning: true,
        account_linking: true,
        jwks_uri: Some(format!(
            "https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
        )),
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: vec![
            ClaimMapping {
                source: "oid".to_owned(),
                target: "sub".to_owned(),
                required: true,
            },
            ClaimMapping {
                source: "preferred_username".to_owned(),
                target: "email".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "name".to_owned(),
                target: "name".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "tid".to_owned(),
                target: "tenant_id".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "unique_name".to_owned(),
                target: "username".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "groups".to_owned(),
                target: "groups".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "roles".to_owned(),
                target: "roles".to_owned(),
                required: false,
            },
        ],
    }
}
/// Google Workspace connector profile with well-known endpoints and claim mappings.
pub fn google_workspace_provider(client_id: &str, client_secret: &str) -> InboundIdentityProvider {
    InboundIdentityProvider {
        id: "google-workspace".to_owned(),
        kind: InboundProviderKind::GoogleWorkspace,
        issuer: "https://accounts.google.com".to_owned(),
        enabled: true,
        domains: vec![],
        social_provider: None,
        client_id: Some(client_id.to_owned()),
        client_secret: Some(client_secret.to_owned()),
        token_url: Some("https://oauth2.googleapis.com/token".to_owned()),
        userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".to_owned()),
        jit_provisioning: true,
        account_linking: true,
        jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs".to_owned()),
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: vec![
            ClaimMapping {
                source: "sub".to_owned(),
                target: "sub".to_owned(),
                required: true,
            },
            ClaimMapping {
                source: "email".to_owned(),
                target: "email".to_owned(),
                required: true,
            },
            ClaimMapping {
                source: "email_verified".to_owned(),
                target: "email_verified".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "name".to_owned(),
                target: "name".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "given_name".to_owned(),
                target: "given_name".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "family_name".to_owned(),
                target: "family_name".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "picture".to_owned(),
                target: "picture".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "hd".to_owned(),
                target: "domain".to_owned(),
                required: false,
            },
        ],
    }
}
/// Okta connector profile with well-known endpoints and claim mappings.
///
/// The `domain` is the Okta organisation domain (e.g. `"dev-123456.okta.com"`).
pub fn okta_provider(
    domain: &str,
    client_id: &str,
    client_secret: &str,
) -> InboundIdentityProvider {
    let issuer = format!("https://{domain}/oauth2/default");
    InboundIdentityProvider {
        id: format!("okta-{domain}"),
        kind: InboundProviderKind::Okta,
        issuer: issuer.clone(),
        enabled: true,
        domains: vec![],
        social_provider: None,
        client_id: Some(client_id.to_owned()),
        client_secret: Some(client_secret.to_owned()),
        token_url: Some(format!("{issuer}/v1/token")),
        userinfo_url: Some(format!("{issuer}/v1/userinfo")),
        jit_provisioning: true,
        account_linking: true,
        jwks_uri: Some(format!("{issuer}/v1/keys")),
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: vec![
            ClaimMapping {
                source: "sub".to_owned(),
                target: "sub".to_owned(),
                required: true,
            },
            ClaimMapping {
                source: "email".to_owned(),
                target: "email".to_owned(),
                required: true,
            },
            ClaimMapping {
                source: "email_verified".to_owned(),
                target: "email_verified".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "name".to_owned(),
                target: "name".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "preferred_username".to_owned(),
                target: "username".to_owned(),
                required: false,
            },
            ClaimMapping {
                source: "groups".to_owned(),
                target: "groups".to_owned(),
                required: false,
            },
        ],
    }
}
