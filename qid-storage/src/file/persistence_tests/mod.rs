//! File-persistence tests, split by persistence responsibility.

mod ciam_admin_audit;
mod credential_lifecycle;
mod format_version;
mod provisioning_scim;
mod stage_recovery;
mod support;
mod token_rotation;

pub(super) use support::*;
