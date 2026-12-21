//! OAuth 2.0 Authorization Server implementation.
//!
//! Serves the token, introspection and revocation endpoints, dynamic client
//! registration, DPoP and mTLS sender constraints, grant management and
//! transaction tokens; [`routes`] wires them together.
#![forbid(unsafe_code)]

pub mod client_metadata;
pub mod dpop;
pub mod endpoints;
pub mod grant_management;
pub mod mtls;
pub mod transaction_tokens;

#[cfg(feature = "gnap")]
pub mod gnap;

pub use endpoints::{routes, signed_routes, unsigned_routes};
