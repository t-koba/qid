//! File-persistence tests, split by persistence responsibility.
//!
//! The cases that lived in `persistence_tests.rs` are grouped here by the
//! responsibility under test:
//!
//! - [`support`] — hooks (`FlushHook`, rotation/write pauses), `TestFile`
//!   fixture/family builders, stage paths/seed markers and the journal
//!   invariant. Nothing else lives here; every child module uses only what it
//!   needs through `super::support::*`.
//! - [`token_rotation`] — refresh-token rotation, selector expiry and replay
//!   durability.
//! - [`credential_lifecycle`] — password-reset tokens and magic-link challenges.
//! - [`ciam_admin_audit`] — CIAM progressive profiles/attempts, audit
//!   retention and admin-elevation cleanup.
//! - [`provisioning_scim`] — federated provisioning, metered/DCR registration
//!   and SCIM batches.
//! - [`stage_recovery`] — abandoned files, recovery guards, migration and
//!   versioned/owner-marker saves.
//! - [`stage_legacy_save`] — legacy staged-save guards (foreign temps,
//!   journals, oversized containers).
//! - [`stage_sidecar_pending`] — sidecar sync barriers and pending-intent
//!   recovery/finalization.
//!
//! # Test selection
//!
//! The test target is unchanged (`qid-storage` unit tests). The full suite is
//! still `cargo test -p qid-storage file::persistence_tests`. Because each
//! group is a module, filters compose by path: e.g.
//! `cargo test -p qid-storage file::persistence_tests::stage_legacy_save::`
//! runs only that group, and a single case accepts its full path.

mod ciam_admin_audit;
mod credential_lifecycle;
mod provisioning_scim;
mod stage_legacy_save;
mod stage_recovery;
mod stage_sidecar_pending;
mod support;
mod token_rotation;

// Re-export the shared fixture so existing paths keep working: production
// code (`FileRepository` hooks) and the `attestation`/`hr`/`realm`/`iga`
// suites refer to `persistence_tests::{FlushHook, RotationHook, TestFile,
// ...}`.
pub(super) use support::*;
