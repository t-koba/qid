//! Inbound identity broker: provider models, routing, connector profiles, claims
//! normalization and inbound ID-token verification.

mod claims;
mod error;
mod profiles;
mod routing;
mod types;
mod validation;
mod verification;

pub use claims::normalize_enterprise_claims;
pub use profiles::{azure_ad_provider, google_workspace_provider, okta_provider};
pub use routing::{plan_inbound_login, route_inbound_provider};
pub use types::{
    BrokerAccountLink, BrokerLoginPlan, BrokerRouteDecision, ClaimMapping, ExternalIdentityClaims,
    HomeRealmDiscoveryRequest, InboundIdentityProvider, InboundProviderKind, KerberosSpnegoConfig,
};
pub use verification::verify_inbound_idp_token;

pub(crate) use claims::extract_oidc_subject;
pub(crate) use verification::verify_inbound_idp_token_with_jwks;
