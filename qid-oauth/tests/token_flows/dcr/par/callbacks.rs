use super::super::super::common::*;
use super::*;

// Exercise both public polling protocols against the same resource policy,
// without bypassing either approval surface or token-endpoint proof validation.
#[tokio::test]
async fn dynamic_client_registration_authorizes_callbacks_on_create_and_update() {
    let mut config = dcr_open_config();
    let realm = &mut config.realms[0];
    // CIBA remains disabled: callback metadata must still be authorized.
    realm
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://logout.example".into()];
    realm
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec!["https://ping.example".into()];
    let mut other = realm.clone();
    other.id = "other".into();
    other.issuer = "https://other.example".into();
    other
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = false;
    other
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec![
        "https://unauthorized.example".into(),
        "https://ping.example".into(),
    ];
    other
        .client_callback_destinations
        .ciba_notification
        .allowed_origins = vec![
        "https://unauthorized.example".into(),
        "https://logout.example".into(),
    ];
    config.realms.insert(0, other);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let baseline = serde_json::json!({
        "client_id": "dcr-callbacks", "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none",
        "backchannel_logout_uri": "https://logout.example/logout?app=1",
        "backchannel_client_notification_endpoint": "https://ping.example/ping",
    });
    // Each unauthorized field independently rejects creation without persisting.
    for (field, denied) in [
        ("backchannel_logout_uri", "https://ping.example/logout"),
        (
            "backchannel_client_notification_endpoint",
            "https://logout.example/ping",
        ),
    ] {
        let mut body = baseline.clone();
        body[field] = denied.into();
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("Content-Type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client_metadata"
        );
        assert!(
            state
                .repo
                .get_client_by_client_id(&"test".into(), "dcr-callbacks")
                .await
                .unwrap()
                .is_none()
        );
    }
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json")
        .body(Body::from(baseline.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    let token = registration["registration_access_token"].as_str().unwrap();
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-callbacks");
    let prior = state
        .repo
        .get_client_by_client_id(&"test".into(), "dcr-callbacks")
        .await
        .unwrap()
        .unwrap();
    for field in [
        "backchannel_logout_uri",
        "backchannel_client_notification_endpoint",
    ] {
        let mut body = baseline.clone();
        body[field] = "https://unauthorized.example/callback".into();
        body["client_name"] = "must not be persisted".into();
        let request = Request::builder()
            .method(Method::PUT)
            .uri(&path)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body(response).await["error"],
            "invalid_client_metadata"
        );
        let after = state
            .repo
            .get_client_by_client_id(&"test".into(), "dcr-callbacks")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_value(&after).unwrap(),
            serde_json::to_value(&prior).unwrap()
        );
    }
    let mut body = baseline;
    body["backchannel_logout_uri"] = "https://logout.example/new-path".into();
    let request = Request::builder()
        .method(Method::PUT)
        .uri(&path)
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
}
