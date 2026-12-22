use super::super::common::*;
use super::registration::{dcr_open_config, test_config_with_dcr};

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
async fn dynamic_client_registration_rejects_unsupported_auth_method() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"bad-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_jwt"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_is_disabled_by_default() {
    let (app, _, state) = setup().await;
    let request = Request::builder()
        .method(Method::POST)
        .uri(&state.paths.dynamic_client_registration)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"disabled-dcr","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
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

#[tokio::test]
async fn dynamic_client_registration_defaults_require_par_to_false() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();

    // A request that omits the RFC 9126 metadata registers an opt-out
    // client, so existing integrations keep their behavior.
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-default","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = json_body(response).await;
    assert_eq!(
        json["require_pushed_authorization_requests"],
        serde_json::Value::Bool(false)
    );
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-default")
        .await
        .unwrap()
        .expect("DCR should persist the default client");
    assert!(
        !client.require_pushed_authorization_requests,
        "an omitted PAR metadata must persist as false"
    );
}

#[tokio::test]
async fn dynamic_client_registration_round_trips_require_par() {
    let mut config = dcr_open_config();
    config.realms[0].protocols.oauth.par.enabled = true;
    let (app, _, state) = setup_with_config(config).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-flagged","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let create_json = json_body(create_response).await;
    assert_eq!(
        create_json["require_pushed_authorization_requests"],
        serde_json::Value::Bool(true)
    );
    let registration_access_token = create_json["registration_access_token"]
        .as_str()
        .expect("DCR must issue a management token")
        .to_string();

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-flagged")
        .await
        .unwrap()
        .expect("DCR should persist the flagged client");
    assert!(
        client.require_pushed_authorization_requests,
        "the RFC 9126 metadata must persist on create"
    );

    // The management read answers the stored metadata.
    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-par-flagged");
    let get_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    assert_eq!(
        json_body(get_response).await["require_pushed_authorization_requests"],
        serde_json::Value::Bool(true)
    );

    // The management update carries the metadata back to opt-out.
    let update_request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-par-flagged","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":false}"#,
        ))
        .unwrap();
    let update_response = app.oneshot(update_request).await.unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    assert_eq!(
        json_body(update_response).await["require_pushed_authorization_requests"],
        serde_json::Value::Bool(false)
    );
    let updated = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-flagged")
        .await
        .unwrap()
        .expect("DCR management update should preserve client");
    assert!(
        !updated.require_pushed_authorization_requests,
        "the RFC 9126 metadata must persist on update"
    );
}

#[tokio::test]
async fn dynamic_client_registration_refuses_required_par_when_par_is_disabled() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();

    let rejected_create = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected_create).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"],
        "invalid_client_metadata"
    );

    // The rejected create left no client; an opt-out client can register in
    // this realm, but cannot change to requiring PAR while the endpoint is
    // disabled.
    let accepted_create = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(accepted_create).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    let registration_access_token = registration["registration_access_token"]
        .as_str()
        .expect("DCR must issue a management token")
        .to_string();

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-par-disabled");
    let rejected_update = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-par-disabled","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","require_pushed_authorization_requests":true}"#,
        ))
        .unwrap();
    let response = app.oneshot(rejected_update).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(response).await["error"],
        "invalid_client_metadata"
    );

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-par-disabled")
        .await
        .unwrap()
        .expect("the original unmarked client must remain");
    assert!(
        !client.require_pushed_authorization_requests,
        "rejected DCR metadata must not mutate the existing client"
    );
}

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

#[tokio::test]
async fn dynamic_client_registration_round_trips_logout_uris() {
    let mut config = dcr_open_config();
    let realm = &mut config.realms[0];
    realm
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = vec!["https://logout.example".into()];
    let (app, _, state) = setup_with_config(config).await;
    let backchannel = "https://logout.example/logout?app=1";
    let frontchannel = "https://app.example.com/logout?app=1";
    let (status, registration) = post_json(
        app.clone(),
        &state.paths.dynamic_client_registration,
        serde_json::json!({
            "client_id": "dcr-logout-round-trip",
            "client_name": "Original name",
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
            "backchannel_logout_uri": backchannel,
            "frontchannel_logout_uri": frontchannel,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(registration["backchannel_logout_uri"], backchannel);
    assert_eq!(registration["frontchannel_logout_uri"], frontchannel);
    let stored = state
        .repo
        .get_client_by_client_id(&"test".into(), "dcr-logout-round-trip")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.backchannel_logout_uri.as_deref(), Some(backchannel));
    assert_eq!(
        stored.frontchannel_logout_uri.as_deref(),
        Some(frontchannel)
    );

    let token = registration["registration_access_token"].as_str().unwrap();
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-logout-round-trip");
    let request = Request::builder()
        .method(Method::GET)
        .uri(&path)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut metadata = json_body(response).await;
    assert_eq!(metadata["backchannel_logout_uri"], backchannel);
    assert_eq!(metadata["frontchannel_logout_uri"], frontchannel);
    metadata["client_name"] = "Updated name".into();

    // First round-trip the GET metadata; then omit both endpoints to clear them.
    for clear in [false, true] {
        if clear {
            let object = metadata.as_object_mut().unwrap();
            object.remove("backchannel_logout_uri");
            object.remove("frontchannel_logout_uri");
        }
        let request = Request::builder()
            .method(Method::PUT)
            .uri(&path)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {token}"))
            .body(Body::from(metadata.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        metadata = json_body(response).await;
        let stored = state
            .repo
            .get_client_by_client_id(&"test".into(), "dcr-logout-round-trip")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(metadata["client_name"], "Updated name");
        assert_eq!(stored.client_name.as_deref(), Some("Updated name"));
        assert_eq!(
            stored.backchannel_logout_uri.as_deref(),
            (!clear).then_some(backchannel)
        );
        assert_eq!(
            stored.frontchannel_logout_uri.as_deref(),
            (!clear).then_some(frontchannel)
        );
        if clear {
            assert!(metadata.get("backchannel_logout_uri").is_none());
            assert!(metadata.get("frontchannel_logout_uri").is_none());
        } else {
            assert_eq!(metadata["backchannel_logout_uri"], backchannel);
            assert_eq!(metadata["frontchannel_logout_uri"], frontchannel);
        }
    }
}
