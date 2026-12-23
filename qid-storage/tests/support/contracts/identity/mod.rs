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
#[allow(unused_imports)]
pub use device::*;
#[allow(unused_imports)]
pub use fedcm::*;
#[allow(unused_imports)]
pub use realm::*;
#[allow(unused_imports)]
pub use service_account::*;
#[allow(unused_imports)]
pub use user::*;
#[allow(unused_imports)]
pub use workload::*;
