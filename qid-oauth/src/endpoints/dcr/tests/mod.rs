use super::*;
use axum::{
    Router,
    body::Body,
    http::{
        HeaderMap, HeaderValue, Method, Request, StatusCode, header::AUTHORIZATION,
        header::CONTENT_TYPE,
    },
};
use qid_storage::{FileRepository, SqlRepository};
use tower::ServiceExt;

fn dcr_binding_client(id: &str, public_id: &str, name: &str) -> Client {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "realm_id": "test",
        "client_id": public_id,
        "client_type": "public",
        "token_endpoint_auth_method": "none",
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "client_name": name,
    }))
    .unwrap()
}

async fn dcr_management_status_and_body<R: Repository>(
    app: &Router,
    state: &Arc<SharedState<R>>,
    method: Method,
    client_id: &str,
    auth: Option<String>,
    body: Option<String>,
) -> (StatusCode, serde_json::Value) {
    use http_body_util::BodyExt as _;
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", client_id);
    let mut builder = Request::builder().method(method).uri(&path);
    if let Some(auth) = auth {
        builder = builder.header(AUTHORIZATION, auth);
    }
    if body.is_some() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let request = builder.body(Body::from(body.unwrap_or_default())).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

mod binding;
mod management;
mod metadata;
