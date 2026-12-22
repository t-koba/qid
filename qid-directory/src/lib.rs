//! Directory lifecycle worker surface.
#![forbid(unsafe_code)]

use axum::{Json, Router, response::IntoResponse};
use qid_core::{
    error::{QidError, QidResult},
    models::{ScimGroup, ScimUser},
    state::SharedState,
    tenant::RealmId,
    util::now_seconds,
};
use qid_storage::{ScimMutation, prelude::*};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub const HR_SOURCE_SCHEMA: &str = "urn:qid:directory:hr";
pub const LIFECYCLE_SCHEMA: &str = "urn:qid:directory:lifecycle";
pub const LDAP_SOURCE_SCHEMA: &str = "urn:qid:directory:ldap";
pub const BREAK_GLASS_SCHEMA: &str = "urn:qid:directory:break_glass";

pub mod csv;
pub mod ldap_filter;

mod webhook;
pub(crate) use webhook::{HrEnvelope, import_hr_webhook};
mod routes;
pub use routes::directory_routes;

mod types;
pub use types::*;

pub mod connector;

mod dynamic_groups;
#[cfg(test)]
mod tests;
pub use dynamic_groups::*;
mod ldap;
pub use ldap::*;
mod hr;
pub(crate) use hr::*;
mod deprovision;
pub use deprovision::*;
mod preflight;
pub(crate) use preflight::*;
mod manager_chain;
pub use manager_chain::*;
mod sync;
pub(crate) use sync::*;
