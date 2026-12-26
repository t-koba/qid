#![cfg(test)]

//! Cross-backend contract tests for owner-bound and globally keyed storage records.
//!
//! Each ownership contract runs once per
//! backend, so the file and SQL backends answer the same ownership or identity
//! questions the same way.

#[path = "../support/contracts/mod.rs"]
mod contracts;
#[path = "../support/mod.rs"]
mod support;

mod client_lifecycle;
mod clients;
mod identity;
mod iga_realm_policy;
mod protocol_grants;
mod saas;
