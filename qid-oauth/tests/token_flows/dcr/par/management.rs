use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_management_rejects_client_id_mismatch() {
    let (app, _, state) = setup_with_config(test_config_with_dcr()).await;
    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-path-client");
    let request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-body-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_management_requires_client_auth() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.dynamic_client_registration)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-auth-required","redirect_uris":["https://app.example.com/cb"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-auth-required");
    let unauthenticated_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .body(Body::empty())
        .unwrap();
    let unauthenticated_response = app.oneshot(unauthenticated_request).await.unwrap();
    assert_eq!(unauthenticated_response.status(), StatusCode::UNAUTHORIZED);
}
