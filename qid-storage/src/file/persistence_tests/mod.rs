//! File-persistence tests, split by persistence responsibility.

mod ciam_admin_audit;
mod credential_lifecycle;
mod format_version;
mod provisioning_scim;
mod stage_recovery;
mod support;
mod token_rotation;

// Re-export the shared fixture so existing paths keep working: production
// code (`FileRepository` hooks) and the `attestation`/`hr`/`realm`/`iga`
// suites refer to `persistence_tests::{FlushHook, RotationHook, TestFile,
// ...}`.
pub(super) use support::*;
