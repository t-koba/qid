use super::support::*;
use qid_core::models::{AccessToken, Session};
use serde_json::{Value, json};

async fn send(app: &Router, request: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn get_request(app: &Router, uri: &str) -> axum::response::Response {
    send(
        app,
        Request::builder().uri(uri).body(Body::empty()).unwrap(),
    )
    .await
}

async fn delete_request(
    app: &Router,
    uri: &str,
    version: Option<&str>,
) -> axum::response::Response {
    let mut request = Request::builder().method(Method::DELETE).uri(uri);
    if let Some(version) = version {
        request = request.header(IF_MATCH, version);
    }
    send(app, request.body(Body::empty()).unwrap()).await
}

async fn create_user(app: &Router, body: &str) -> Value {
    let (status, created) = post_user(app, body).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created
}

async fn get_user_resource(app: &Router, id: &str) -> Value {
    let response = get_request(app, &format!("/scim/v2/Users/{id}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    response_json(response).await
}

async fn assert_no_content(response: axum::response::Response) {
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(!response.headers().contains_key(CONTENT_TYPE));
    assert!(
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

async fn ok_etag(app: &Router, uri: &str) -> (String, Value) {
    let (etag, value) =
        custom_user_request(app, Method::GET, uri, Value::Null, None, StatusCode::OK).await;
    (etag.expect("ETag on successful SCIM response"), value)
}

fn json_request(method: Method, uri: &str, body: &str, version: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json");
    if let Some(version) = version {
        request = request.header(IF_MATCH, version);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

async fn assert_owned_conflict(app: &Router, uri: &str, method: Method, body: &str, owner: &str) {
    let response = send(app, json_request(method, uri, body, None)).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = response_json(response).await;
    let error = body["error"].as_str().unwrap();
    assert!(
        error.starts_with("conflict:"),
        "unexpected error body: {body}"
    );
    assert!(
        !error.contains(owner),
        "internal provider ownership must not be disclosed: {body}"
    );
}

async fn ok(app: &Router, method: Method, uri: &str, body: Value, version: Option<&str>) -> Value {
    custom_user_request(app, method, uri, body, version, StatusCode::OK)
        .await
        .1
}

async fn bad(app: &Router, method: Method, uri: &str, body: Value) -> Value {
    custom_user_request(app, method, uri, body, None, StatusCode::BAD_REQUEST)
        .await
        .1
}

mod enterprise_manager;
mod enterprise_projection;
mod external_id;
mod lifecycle;
