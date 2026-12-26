//! Shared storage-contract helpers, grouped by domain.
//!
//! Each submodule owns one cohesive set of `assert_*` storage contracts shared
//! by the file and SQL backends.

pub mod admin_audit;
pub mod ciam;
pub mod clients;
pub mod credentials;
pub mod governance;
pub mod grants;
pub mod identity;
pub mod list_ordering;
pub mod tenancy;

pub use self::{
    admin_audit::*, ciam::*, clients::*, credentials::*, governance::*, grants::*, identity::*,
    list_ordering::*, tenancy::*,
};
