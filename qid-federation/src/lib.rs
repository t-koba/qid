//! OpenID Federation surface.
#![forbid(unsafe_code)]

use qid_core::{QidError, jwt::JwtClaims};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

mod broker;
mod models;
pub use models::*;
mod statement;
pub use statement::*;
mod trust_chain;
pub use trust_chain::*;
mod errors;
mod trust_marks;
pub use errors::*;
pub(crate) mod jwks;
pub mod kerberos_acceptor;
pub mod kerberos_keytab;
mod kerberos_replay;
mod policy;

pub use policy::apply_metadata_policy;
use policy::{apply_superior_metadata_policies, invalid_policy};
mod routes;

pub use broker::{
    BrokerAccountLink, BrokerLoginPlan, BrokerRouteDecision, ClaimMapping, ExternalIdentityClaims,
    HomeRealmDiscoveryRequest, InboundIdentityProvider, InboundProviderKind, KerberosSpnegoConfig,
    azure_ad_provider, google_workspace_provider, normalize_enterprise_claims, okta_provider,
    plan_inbound_login, route_inbound_provider, verify_inbound_idp_token,
};
pub use kerberos_replay::KerberosReplayStore;
pub use routes::{
    TrustChainValidationRequest, TrustChainValidationResponse, exchange_code_for_tokens,
    federation_routes, fetch_userinfo, providers_from_config,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod test_support;
