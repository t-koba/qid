use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InboundProviderKind {
    Oidc,
    Saml,
    EntraId,
    GoogleWorkspace,
    Okta,
    LdapAdBind,
    Social,
    KerberosSpnego,
}

impl InboundProviderKind {
    pub fn from_kind_str(s: &str) -> Option<Self> {
        match s {
            "oidc" => Some(Self::Oidc),
            "saml" => Some(Self::Saml),
            "entra_id" | "entra" | "azure_ad" => Some(Self::EntraId),
            "google_workspace" | "google" => Some(Self::GoogleWorkspace),
            "okta" => Some(Self::Okta),
            "ldap_ad_bind" | "ldap" => Some(Self::LdapAdBind),
            "social" => Some(Self::Social),
            "kerberos_spnego" | "kerberos" => Some(Self::KerberosSpnego),
            _ => None,
        }
    }

    /// Whether this provider completes its authorization code flow through the
    /// shared and provider-specific OIDC broker callbacks.
    pub fn uses_oidc_code_callback(&self) -> bool {
        matches!(
            self,
            Self::Oidc | Self::EntraId | Self::GoogleWorkspace | Self::Okta
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Saml => "saml",
            Self::EntraId => "entra_id",
            Self::GoogleWorkspace => "google_workspace",
            Self::Okta => "okta",
            Self::LdapAdBind => "ldap_ad_bind",
            Self::Social => "social",
            Self::KerberosSpnego => "kerberos_spnego",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimMapping {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub required: bool,
}

pub use qid_core::config::KerberosSpnegoConfig;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboundIdentityProvider {
    pub id: String,
    pub kind: InboundProviderKind,
    pub issuer: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub social_provider: Option<String>,
    /// OAuth 2.0 client credentials for code exchange.
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    /// Token endpoint URL for exchanging authorization code for tokens.
    #[serde(default)]
    pub token_url: Option<String>,
    /// Userinfo endpoint URL for fetching user claims (used when ID token is unavailable).
    #[serde(default)]
    pub userinfo_url: Option<String>,
    #[serde(default)]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub account_linking: bool,
    #[serde(default)]
    pub claim_mappings: Vec<ClaimMapping>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    #[serde(default)]
    pub saml_signing_certificates: Vec<String>,
    /// Additional inbound OIDC ID-token audiences trusted for this provider.
    /// The `expected_audience` (configured `client_id` at the OIDC/social
    /// callbacks) is always trusted; an omitted or empty list trusts only it.
    #[serde(default)]
    pub trusted_audiences: Vec<String>,
    #[serde(default)]
    pub kerberos_spnego: Option<KerberosSpnegoConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct HomeRealmDiscoveryRequest {
    #[serde(default)]
    pub login_hint: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub idp_hint: Option<String>,
    #[serde(default)]
    pub social_provider: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalIdentityClaims {
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub claims: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerAccountLink {
    pub provider_id: String,
    pub external_subject: String,
    pub local_subject: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerRouteDecision {
    pub provider_id: String,
    pub provider_kind: InboundProviderKind,
    pub reason: String,
    pub jit_provisioning: bool,
    pub account_linking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrokerLoginPlan {
    pub route: BrokerRouteDecision,
    pub normalized_claims: BTreeMap<String, serde_json::Value>,
    pub linked_subject: Option<String>,
    pub create_subject: bool,
}
