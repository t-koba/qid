use super::super::authzen_search::{SEARCH_EVALUATION_COUNT, SEARCH_FETCH_COUNT, SearchPagination};
use super::authzen::{boxcar_app, post_authzen_body_at};
use super::cache::{cache_ttl_state, state_with_bundle};
use super::*;

mod action;
mod budget;
mod resource;
mod subject;
mod validation;

fn search_user(id: &str, email: Option<&str>) -> qid_core::models::User {
    qid_core::models::User {
        id: id.to_string(),
        realm_id: "test".to_string(),
        email: email.map(str::to_string),
        email_verified: email.is_some(),
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn search_service_account(id: &str, client_id: &str) -> qid_core::models::ServiceAccount {
    qid_core::models::ServiceAccount {
        id: id.to_string(),
        client_id: client_id.to_string(),
        realm_id: "test".to_string(),
        description: None,
        created_at: 0,
    }
}

async fn post_search_body_at(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    uri: &str,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, uri, body).await
}

fn search_results(json: &serde_json::Value) -> &Vec<serde_json::Value> {
    json.get("results")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("expected results array: {json}"))
}

fn search_page(json: &serde_json::Value) -> Option<&serde_json::Value> {
    json.get("page")
}
