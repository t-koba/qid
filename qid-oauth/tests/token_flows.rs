#![allow(clippy::expect_used, clippy::unwrap_used)]

#[path = "token_flows/client_credentials/mod.rs"]
mod client_credentials;
#[path = "token_flows/code_refresh/mod.rs"]
mod code_refresh;
#[path = "token_flows/common.rs"]
mod common;
#[path = "token_flows/dcr/mod.rs"]
mod dcr;
#[path = "token_flows/device/mod.rs"]
mod device;
#[path = "token_flows/identity_chaining.rs"]
mod identity_chaining;
#[path = "token_flows/introspection_revocation/mod.rs"]
mod introspection_revocation;
#[path = "token_flows/jwt_bearer.rs"]
mod jwt_bearer;
#[path = "token_flows/pairwise/mod.rs"]
mod pairwise;
#[path = "token_flows/token_exchange/mod.rs"]
mod token_exchange;
