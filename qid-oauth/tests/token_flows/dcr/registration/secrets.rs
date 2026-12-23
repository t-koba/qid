use super::super::super::common::*;
use super::*;

#[tokio::test]
async fn dynamic_client_registration_returns_secret_for_confidential_client() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-secret-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    let secret = json["client_secret"].as_str().unwrap();
    assert!(secret.starts_with("secret_"));
    assert!(json["registration_access_token"].as_str().unwrap().len() > 20);
    assert_eq!(
        json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-secret-client"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-secret-client")
        .await
        .unwrap()
        .expect("DCR should persist confidential client");
    let expected_hash = qid_core::util::client_secret_hash(secret);
    assert_eq!(
        client.client_secret_hash.as_deref(),
        Some(expected_hash.as_str())
    );
}

#[tokio::test]
async fn dynamic_client_registration_reports_secret_expiry_and_issued_at() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();
    let json = register_dcr_client(
        &app,
        &path,
        r#"{"client_id":"dcr-expiry-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_basic"}"#,
    )
    .await;
    assert!(
        json["client_secret"]
            .as_str()
            .unwrap()
            .starts_with("secret_")
    );
    assert_eq!(json["client_secret_expires_at"].as_u64(), Some(0));
    assert!(json["client_id_issued_at"].as_u64().is_some());
}

#[tokio::test]
async fn dynamic_client_registration_public_client_omits_secret_expiry() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();
    let json = register_dcr_client(
        &app,
        &path,
        r#"{"client_id":"dcr-public-expiry-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
    )
    .await;
    assert!(json.get("client_secret").is_none());
    assert!(json.get("client_secret_expires_at").is_none());
    assert!(json["client_id_issued_at"].as_u64().is_some());
}
