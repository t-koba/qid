#![cfg(test)]

mod common;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use common::{
    ADMIN_SESSION_ID_HEADER, json, post_json, post_raw, request_with_headers,
    seed_default_erp_catalog, setup_app, store_iga_approval,
};
use qid_core::models::{
    IgaAccessGrantRecord, IgaAccessRequestRecord, IgaAccessReviewCampaignRecord, IgaApprovalRecord,
    IgaFindingRecord,
};
use qid_storage::{FileRepository, prelude::*};
use std::sync::Arc;
use tower::ServiceExt;

async fn setup_with_repo() -> (common::TestStoreDir, Router, Arc<FileRepository>, String) {
    setup_app("qid-iga", Some("test"), "security-admin").await
}

#[path = "iga_routes/approvals_jit/mod.rs"]
mod approvals_jit;
#[path = "iga_routes/certification_reviews/mod.rs"]
mod certification_reviews;
#[path = "iga_routes/entitlement_access_packages/mod.rs"]
mod entitlement_access_packages;
#[path = "iga_routes/session_guards.rs"]
mod session_guards;
