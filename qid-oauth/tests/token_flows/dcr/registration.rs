use super::super::common::*;
use super::rat::{dcr_iat, dcr_metadata, dcr_register, register_dcr_client};

#[tokio::test]
async fn dynamic_client_registration_creates_client() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-client")
        .await
        .unwrap();
    assert!(client.is_some(), "DCR should persist the registered client");
}

#[tokio::test]
async fn dynamic_client_registration_rejects_oversized_body() {
    let mut config = dcr_open_config();
    config.server.max_dcr_request_bytes = 1 << 20;
    let (app, _, state) = setup_with_config(config).await;
    let path = state.paths.dynamic_client_registration.clone();

    // Pad an ignored-but-declared field (jwks is unchecked for this auth
    // method) so the body exceeds 1 MiB while passing metadata validation.
    // Without the route body limit this would register successfully; the
    // limit must reject it during extraction before validation runs.
    let pad = "a".repeat((1 << 20) + 1024);
    let body = format!(
        r#"{{"redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","jwks":{{"keys":[],"pad":"{pad}"}}}}"#
    );
    assert!(body.len() > (1 << 20), "body must exceed 1 MiB");
    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dynamic_client_registration_rejects_unsupported_grant_type() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let path = state.paths.dynamic_client_registration.clone();

    let rejected = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-unsupported-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code","authorization_codee"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("unsupported grant_type")
    );
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), "dcr-unsupported-grant")
            .await
            .unwrap()
            .is_none(),
        "an unsupported grant_type must not create a client"
    );

    let accepted = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-jwt-bearer-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code","urn:ietf:params:oauth:grant-type:jwt-bearer"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();
    let response = app.oneshot(accepted).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-jwt-bearer-grant")
        .await
        .unwrap()
        .expect("supported extension grant should register a client");
    assert_eq!(
        client.grant_types,
        [
            "authorization_code",
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        ]
    );
}

#[tokio::test]
async fn dynamic_client_registration_open_cap_returns_conflict_but_protected_still_succeeds() {
    // The shared fixture pre-seeds the realm, so size the cap from the live
    // count: two more tokenless registrations fit, the third does not.
    let (_, _, probe) = setup_with_config(dcr_open_config()).await;
    let seeded = probe
        .repo
        .list_clients(&RealmId::from("test"))
        .await
        .unwrap()
        .len();
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .open_registration_max_clients = std::num::NonZeroUsize::new(seeded + 2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for id in ["open-cap-one", "open-cap-two"] {
        assert_eq!(
            dcr_register(&app, path, None, &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    let refused = dcr_register(&app, path, None, &dcr_metadata("open-cap-three")).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert!(
        json_body(refused).await["error"]
            .as_str()
            .unwrap()
            .contains("open registration limit"),
        "conflict must report admission exhaustion"
    );
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), "open-cap-three")
            .await
            .unwrap()
            .is_none(),
        "a capped registration must not persist"
    );
    // Protected (IAT) registration is not admission-controlled by the open cap.
    let token = dcr_iat(&state, "open-cap-iat");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &dcr_metadata("open-cap-protected")
        )
        .await
        .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_management_rejects_unsupported_grant_type() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let registration_access_token = json_body(create_response).await["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-managed-grant");
    let rejected = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/typo"],"grant_types":["authorization_code","authorizaton_code"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let response = app.clone().oneshot(rejected).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(
        json_body(response).await["error"]
            .as_str()
            .unwrap()
            .contains("unsupported grant_type")
    );
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-grant")
        .await
        .unwrap()
        .expect("rejected update must preserve the client");
    assert_eq!(client.grant_types, ["authorization_code"]);
    assert_eq!(
        client.redirect_uris,
        ["https://app.example.com/cb".to_string()]
    );

    let accepted = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-grant","redirect_uris":["https://app.example.com/cb"],"grant_types":["urn:ietf:params:oauth:grant-type:jwt-bearer"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let response = app.oneshot(accepted).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-grant")
        .await
        .unwrap()
        .expect("supported extension grant should update the client");
    assert_eq!(
        client.grant_types,
        ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
    );
}

#[tokio::test]
async fn dynamic_client_registration_refuses_a_client_id_another_realm_holds() {
    let mut config = dcr_open_config();
    let mut other = config.realms[0].clone();
    other.id = "other".to_string();
    other.issuer = "https://id.example.com/realms/other".to_string();
    other.protocols.oauth.dynamic_client_registration.enabled = false;
    other
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = false;
    config.realms.push(other);
    let (app, _, state) = setup_with_config(config).await;
    state
        .repo
        .create_realm(
            &"tenant-other".into(),
            &"other".into(),
            "https://id.example.com/realms/other",
            Some("Other Realm"),
        )
        .await
        .unwrap();
    state
        .repo
        .create_client(&Client {
            id: "other-client".to_string(),
            realm_id: "other".to_string(),
            client_id: "dcr-shared".to_string(),
            client_type: ClientType::Public,
            token_endpoint_auth_method: "none".to_string(),
            client_secret_hash: None,
            mtls_certificate_thumbprints: Vec::new(),
            jwks: qid_core::models::default_client_jwks(),
            redirect_uris: vec!["https://other.example.com/callback".to_string()],
            grant_types: vec!["authorization_code".to_string()],
            client_name: None,
            client_uri: None,
            logo_uri: None,
            contacts: Vec::new(),
            post_logout_redirect_uris: Vec::new(),
            default_max_age: None,
            require_auth_time: false,
            sector_identifier_uri: None,
            subject_type: None,
            backchannel_logout_uri: None,
            frontchannel_logout_uri: None,
            backchannel_client_notification_endpoint: None,
            require_pushed_authorization_requests: false,
        })
        .await
        .unwrap();
    let path = state.paths.dynamic_client_registration.clone();

    let request = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-shared","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}"#,
        ))
        .unwrap();

    // The client id names a client of two realms the deployment serves,
    // so the registration is refused and names the realm that holds it.
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body = json_body(response).await;
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("dcr-shared")),
        "{body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("other")),
        "{body}"
    );
}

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
async fn dynamic_client_registration_management_updates_client() {
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let create_path = state.paths.dynamic_client_registration.clone();
    let create_request = Request::builder()
        .method(Method::POST)
        .uri(&create_path)
        .header("Content-Type", "application/json")
        .body(Body::from(
            r#"{"client_id":"dcr-managed-client","redirect_uris":["https://app.example.com/cb"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let create_response = app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(create_response.status(), StatusCode::OK);
    let create_json = json_body(create_response).await;
    let secret = create_json["client_secret"].as_str().unwrap();
    let registration_access_token = create_json["registration_access_token"].as_str().unwrap();
    assert_eq!(
        create_json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-managed-client"
    );

    let update_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "dcr-managed-client");
    let update_request = Request::builder()
        .method(Method::PUT)
        .uri(&update_path)
        .header("Content-Type", "application/json")
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::from(
            r#"{"client_id":"dcr-managed-client","redirect_uris":["https://app.example.com/updated"],"grant_types":["client_credentials"],"token_endpoint_auth_method":"client_secret_post"}"#,
        ))
        .unwrap();
    let update_response = app.clone().oneshot(update_request).await.unwrap();
    assert_eq!(update_response.status(), StatusCode::OK);
    let json = json_body(update_response).await;
    assert!(json.get("client_secret").is_none());
    assert!(json["registration_access_token"].as_str().unwrap().len() > 20);

    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), "dcr-managed-client")
        .await
        .unwrap()
        .expect("DCR management update should preserve client");
    assert_eq!(client.client_type, ClientType::Confidential);
    assert_eq!(client.token_endpoint_auth_method, "client_secret_post");
    assert_eq!(
        client.redirect_uris,
        vec!["https://app.example.com/updated"]
    );
    assert_eq!(client.grant_types, vec!["client_credentials"]);
    assert_eq!(
        client.client_secret_hash.as_deref(),
        Some(qid_core::util::client_secret_hash(secret).as_str())
    );

    let get_request = Request::builder()
        .method(Method::GET)
        .uri(&update_path)
        .header(
            "Authorization",
            format!("Bearer {registration_access_token}"),
        )
        .body(Body::empty())
        .unwrap();
    let get_response = app.oneshot(get_request).await.unwrap();
    assert_eq!(get_response.status(), StatusCode::OK);
    let get_json = json_body(get_response).await;
    assert_eq!(
        get_json["registration_client_uri"],
        "https://id.example.com/oauth2/register/dcr-managed-client"
    );
    assert!(
        get_json["registration_access_token"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
    assert!(get_json.get("client_secret").is_none());
}

pub(crate) fn test_config_with_dcr() -> QidConfig {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .enabled = true;
    config
}

pub(crate) fn dcr_open_config() -> QidConfig {
    let mut config = test_config_with_dcr();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .allow_open_registration = true;
    config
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
