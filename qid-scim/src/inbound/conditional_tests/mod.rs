//! Deterministic interleaving: capture the client condition at V1, commit V2,
//! then evaluate each mutation against the current resource.
use super::*;
use crate::inbound::{PatchRequest, groups::delete_group_record, write::WriteError};
use axum::{http::StatusCode, response::IntoResponse};
use qid_core::{
    models::{ScimGroup, ScimUser},
    tenant::{RealmId, TenantId},
    test_helpers,
};
use qid_crypto::LocalSigner;
use qid_storage::{AnyRepository, RealmRepository, ScimRepository};

const USER_LOCATION: &str = "/scim/v2/Users/user";
const GROUP_LOCATION: &str = "/scim/v2/Groups/group";

fn patch(path: &str, value: &str) -> PatchRequest {
    super::super::parse_patch(
        serde_json::json!({"Operations": [{"op": "replace", "path": path, "value": value}]}),
        "patch request",
    )
    .unwrap()
}

fn remove_missing(collection: &str) -> PatchRequest {
    super::super::parse_patch(
        serde_json::json!({"Operations": [{
            "op": "remove", "path": format!(r#"{collection}[value eq "absent"]"#)
        }]}),
        "patch request",
    )
    .unwrap()
}

fn assert_stale<T: std::fmt::Debug>(result: Result<T, WriteError>) {
    let error = result.unwrap_err();
    assert_eq!(error.status_code(), 412);
    assert_eq!(
        error.into_response().status(),
        StatusCode::PRECONDITION_FAILED
    );
}

/// Deterministically release every backend handle before the temp directory is
/// deleted. Windows fails `remove_dir_all` with ERROR_SHARING_VIOLATION while
/// any handle is open: the file backend holds an exclusive `.lock` file and
/// SQLite holds the database file in its pool. Each variant is released
/// explicitly so the drop is sequenced before directory removal.
async fn close_repository_for_cleanup(repo: std::sync::Arc<AnyRepository>) {
    let repo = std::sync::Arc::try_unwrap(repo).ok().unwrap();
    match repo {
        AnyRepository::Sql(repo) => repo.close().await,
        AnyRepository::File(repo) => {
            repo.flush().await.unwrap();
            drop(repo);
        }
    }
}

mod error_mapping;
mod if_match;
mod preconditions;
mod realm_move;
