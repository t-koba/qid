use super::*;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{jwt::Signer, state::SharedState, test_helpers, util};
use qid_crypto::LocalSigner;
use qid_storage::FileRepository;
use qid_storage::{AuditRepository, RealmRepository};
use std::collections::BTreeMap;
use std::sync::Arc;
use tower::ServiceExt;

mod fixtures;
mod inbound;
mod policy;
mod routes;
mod trust_chain;

use fixtures::*;
