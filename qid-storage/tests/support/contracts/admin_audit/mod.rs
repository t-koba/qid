//! Administration and audit contracts: admins, elevations, delegated administration, audit events and policy bundles.

use qid_core::error::QidError;
use qid_core::models::{
    Admin, AdminApproval, AdminElevation, AuditEvent, AuditRetentionConfig, DelegatedTenantAdmin,
    PolicyBundle,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::prelude::*;

mod admin;
mod audit;
mod delegated;
mod elevation;
mod policy_bundle;

// A contract is re-exported for every target, while each target uses a subset.
pub use admin::*;
pub use audit::*;
pub use delegated::*;
pub use elevation::*;
pub use policy_bundle::*;
