use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_management_omits_client_id_issued_at() {
    const CLIENT_ID: &str = "dcr-issued-at-client";
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", CLIENT_ID);
    let metadata = format!(
        r#"{{"client_id":"{CLIENT_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}}"#
    );
    let registration = register_dcr_client(&app, &register_path, &metadata).await;
    assert!(registration["client_id_issued_at"].as_u64().is_some());
    let rat = registration["registration_access_token"].as_str().unwrap();

    let update_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(&management_path)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::from(metadata))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    let update_json = json_body(update_response).await;
    assert!(update_json.get("client_id_issued_at").is_none());
    assert!(update_json.get("client_secret_expires_at").is_none());

    let get_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&management_path)
                .header("Authorization", format!("Bearer {rat}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_json = json_body(get_response).await;
    assert!(get_json.get("client_id_issued_at").is_none());
    assert!(get_json.get("client_secret_expires_at").is_none());
    assert!(
        get_json["registration_access_token"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
}
