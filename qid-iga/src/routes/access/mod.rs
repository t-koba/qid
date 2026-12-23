use super::*;
use axum::response::Response;
use qid_core::web::JsonObject;

mod access_requests;
mod approvals;
mod grants;
mod jit;

pub(in crate::routes) use access_requests::*;
pub(in crate::routes) use approvals::*;
pub(in crate::routes) use grants::*;
pub(in crate::routes) use jit::*;
