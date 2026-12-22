//! Cross-backend contract tests for owner-bound and globally keyed storage records.
//!
//! Every contract body lives in the shared support module and runs once per
//! backend, so the file and SQL backends answer the same ownership or identity
//! questions the same way.

#[path = "../support/mod.rs"]
mod support;

mod client_lifecycle;
mod clients;
mod identity;
mod iga_realm_policy;
mod legacy_migration;
mod protocol_grants;
