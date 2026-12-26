//! Owner-bound identity contracts: users, workloads, service accounts, devices, FedCM and realms.

use qid_core::models::{
    Device, FedCmIdentity, ServiceAccount, User, WorkloadCertificate, WorkloadIdentity,
};
use qid_core::tenant::{RealmId, TenantId};
use qid_storage::prelude::*;

mod device;
mod fedcm;
mod realm;
mod service_account;
mod user;
mod workload;

// A contract is re-exported for every target, while each target uses a subset.
pub use device::*;
pub use fedcm::*;
pub use realm::*;
pub use service_account::*;
pub use user::*;
pub use workload::*;
