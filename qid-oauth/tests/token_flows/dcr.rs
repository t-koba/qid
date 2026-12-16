use super::common::*;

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

pub(crate) async fn register_dcr_client(
    app: &Router,
    path: &str,
    metadata: &str,
) -> serde_json::Value {
    let response = dcr_register(app, path, None, metadata).await;
    assert_eq!(response.status(), StatusCode::OK);
    json_body(response).await
}

pub(crate) async fn dcr_register(
    app: &Router,
    path: &str,
    iat: Option<&str>,
    metadata: &str,
) -> axum::response::Response {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("Content-Type", "application/json");
    if let Some(iat) = iat {
        req = req.header("Authorization", format!("Bearer {iat}"));
    }
    app.clone()
        .oneshot(req.body(Body::from(metadata.to_string())).unwrap())
        .await
        .unwrap()
}

pub(crate) fn dcr_iat(state: &SharedState<SqlRepository>, subject: &str) -> String {
    dcr_iat_with_jti_opt(state, subject, None)
}

pub(crate) fn dcr_iat_with_jti_opt(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: Option<&str>,
) -> String {
    let issuer = &state.plan.realms[0].issuer;
    state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: Some(subject.to_string()),
            aud: Some(Audience::single(format!(
                "{}{}",
                issuer.trim_end_matches('/'),
                state.paths.dynamic_client_registration
            ))),
            exp: Some((util::now_seconds() + 600) as usize),
            nbf: None,
            iat: None,
            jti: jti.map(str::to_string),
            extra: HashMap::new(),
        })
        .unwrap()
}

pub(crate) fn dcr_iat_with_jti(
    state: &SharedState<SqlRepository>,
    subject: &str,
    jti: &str,
) -> String {
    dcr_iat_with_jti_opt(state, subject, Some(jti))
}

pub(crate) fn dcr_metadata(client_id: &str) -> String {
    serde_json::json!({
        "client_id": client_id,
        "redirect_uris": ["https://app.example.com/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string()
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_is_reusable_by_default() {
    let (app, _, state) = setup_with_config(test_config_with_dcr()).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat(&state, "default");
    for id in ["default-one", "default-two", "default-three"] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata(id))
                .await
                .status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(u64::MAX, 10)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn dynamic_client_registration_initial_access_token_limits_successes_only() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let token = dcr_iat_with_jti(&state, "limited", "limited-grant");
    let first = dcr_metadata("limited-one");
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&token),
            &first.replace("https://", "http://")
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    let response = dcr_register(&app, path, Some(&token), &first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let registration = json_body(response).await;
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::OK
    );
    let blocked = dcr_metadata("limited-three");
    assert_eq!(
        dcr_register(&app, path, Some(&token), &blocked)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        dcr_register(&app, path, Some(&token), &dcr_metadata("limited-two"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    // Open creation and RAT-based deletion are independent of the exhausted IAT.
    assert_eq!(
        dcr_register(&app, path, None, &blocked).await.status(),
        StatusCode::OK
    );
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", "limited-one");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(management_path)
                .header(
                    "Authorization",
                    format!(
                        "Bearer {}",
                        registration["registration_access_token"].as_str().unwrap()
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        dcr_register(&app, path, Some(&token), &first)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let fresh_token = dcr_iat_with_jti(&state, "fresh", "fresh-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_token), &first)
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_token_requires_jti() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(2);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    for token in [
        dcr_iat(&state, "missing-jti"),
        dcr_iat_with_jti(&state, "blank-jti", ""),
        dcr_iat_with_jti(&state, "spaces-jti", "   "),
    ] {
        assert_eq!(
            dcr_register(&app, path, Some(&token), &dcr_metadata("jti-required-one"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // Rejected `jti` failures consume no quota: a well-formed grant still has its full limit.
    let valid = dcr_iat_with_jti(&state, "valid", "jti-required-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&valid), &dcr_metadata("jti-required-two"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&valid),
            &dcr_metadata("jti-required-three")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_by_stable_jti_identity() {
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let claims = JwtClaims {
        iss: Some(issuer),
        sub: Some("stable-subject".to_string()),
        aud: Some(Audience::single(audience)),
        exp: Some((util::now_seconds() + 600) as usize),
        nbf: None,
        iat: None,
        jti: Some("stable-grant".to_string()),
        extra: HashMap::new(),
    };
    let first_encoding = state.signer.sign_with_typ(&claims, "JWT").unwrap();
    let second_encoding = state.signer.sign_with_typ(&claims, "at+jwt").unwrap();
    assert_ne!(first_encoding, second_encoding);
    // Both encodings verify and carry the same verified `jti`.
    assert_eq!(
        decode_claims(&state, &first_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        decode_claims(&state, &second_encoding).jti,
        Some("stable-grant".to_string())
    );
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&first_encoding),
            &dcr_metadata("stable-one")
        )
        .await
        .status(),
        StatusCode::OK
    );
    // An equivalent valid representation shares the single quota entry.
    assert_eq!(
        dcr_register(
            &app,
            path,
            Some(&second_encoding),
            &dcr_metadata("stable-two")
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    // A fresh `jti` is a distinct grant with its own quota.
    let fresh = dcr_iat_with_jti(&state, "stable-subject", "fresh-stable-grant");
    assert_eq!(
        dcr_register(&app, path, Some(&fresh), &dcr_metadata("stable-two"))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn dynamic_client_registration_metered_jti_shares_quota_across_exp() {
    use qid_storage::ClientRepository;
    let mut config = dcr_open_config();
    config.realms[0]
        .protocols
        .oauth
        .dynamic_client_registration
        .initial_access_token_max_registrations = std::num::NonZeroU32::new(1);
    let (app, _, state) = setup_with_config(config).await;
    let path = &state.paths.dynamic_client_registration;
    let issuer = state.plan.realms[0].issuer.clone();
    let audience = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    let now = util::now_seconds();
    let exp_early = now + 600;
    let exp_later = now + 1200;
    let exp_latest = now + 1800;
    let token_for = |jti: &str, exp: u64| {
        state
            .signer
            .sign(&JwtClaims {
                iss: Some(issuer.clone()),
                sub: Some("exp-subject".to_string()),
                aud: Some(Audience::single(audience.clone())),
                exp: Some(exp as usize),
                nbf: None,
                iat: None,
                jti: Some(jti.to_string()),
                extra: HashMap::new(),
            })
            .unwrap()
    };
    let early = token_for("shared-exp-grant", exp_early);
    let later = token_for("shared-exp-grant", exp_later);
    let latest = token_for("shared-exp-grant", exp_latest);
    // Same verified `jti` with a different valid `exp` shares one quota entry.
    assert_eq!(
        dcr_register(&app, path, Some(&early), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        dcr_register(&app, path, Some(&later), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "same jti with a different exp must not exceed one quota"
    );
    // The exhausted attempt extended the row: cleanup at the old exp retains it.
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_early, 10)
            .await
            .unwrap(),
        0
    );
    // A conflicting valid token with a later exp still extends without consuming.
    assert_eq!(
        dcr_register(&app, path, Some(&latest), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_later, 10)
            .await
            .unwrap(),
        0,
        "cleanup at the superseded exp must retain the extended row"
    );
    assert_eq!(
        state
            .repo
            .cleanup_expired_dcr_iat_uses(exp_latest, 10)
            .await
            .unwrap(),
        1,
        "cleanup at the latest observed exp removes the row"
    );
    // A fresh jti has its own quota. A first conflict records retention, but
    // leaves that quota available to a shorter-lived token with the same jti.
    let fresh_later = token_for("fresh-exp-grant", exp_latest);
    let fresh_earlier = token_for("fresh-exp-grant", exp_later);
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_later), &dcr_metadata("exp-one"))
            .await
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        dcr_register(&app, path, Some(&fresh_earlier), &dcr_metadata("exp-two"))
            .await
            .status(),
        StatusCode::OK
    );
    for (expiry, expected) in [(exp_later, 0), (exp_latest, 1)] {
        assert_eq!(
            state
                .repo
                .cleanup_expired_dcr_iat_uses(expiry, 10)
                .await
                .unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn dynamic_client_registration_rat_is_bound_to_client_record() {
    const PUBLIC_ID: &str = "dcr-rebound-client";
    let (app, _, state) = setup_with_config(dcr_open_config()).await;
    let register_path = state.paths.dynamic_client_registration.clone();
    let management_path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", PUBLIC_ID);
    let metadata = format!(
        r#"{{"client_id":"{PUBLIC_ID}","redirect_uris":["https://app.example.com/cb"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none"}}"#
    );
    let management_request = |method: Method, token: &str, body: Option<&str>| {
        let mut builder = Request::builder()
            .method(method)
            .uri(&management_path)
            .header("Authorization", format!("Bearer {token}"));
        if let Some(body) = body {
            builder = builder.header("Content-Type", "application/json");
            builder.body(Body::from(body.to_string())).unwrap()
        } else {
            builder.body(Body::empty()).unwrap()
        }
    };

    let registration_a = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_a = registration_a["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_a = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    // The claim is the storage-independent contract: every backend must bind
    // the RAT to the internal record it was issued for, not just the public id.
    let claims = decode_claims(&state, &rat_a);
    assert_eq!(claims.sub.as_deref(), Some(PUBLIC_ID));
    assert_eq!(
        claims
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_a.id.as_str())
    );
    let get_a = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(get_a.status(), StatusCode::OK);

    let delete_a = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_a, None))
        .await
        .unwrap();
    assert_eq!(delete_a.status(), StatusCode::NO_CONTENT);
    assert!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .is_none()
    );

    let registration_b = register_dcr_client(&app, &register_path, &metadata).await;
    let rat_b = registration_b["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let client_b = state
        .repo
        .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(client_a.id, client_b.id);
    assert_eq!(
        decode_claims(&state, &rat_b)
            .extra
            .get("client_record_id")
            .and_then(|id| id.as_str()),
        Some(client_b.id.as_str())
    );

    for (method, body) in [
        (Method::GET, None),
        (Method::PUT, Some(metadata.as_str())),
        (Method::DELETE, None),
    ] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_a, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} must reject the deleted client's RAT"
        );
    }
    assert_eq!(
        state
            .repo
            .get_client_by_client_id(&RealmId::from("test"), PUBLIC_ID)
            .await
            .unwrap()
            .unwrap()
            .id,
        client_b.id
    );

    let now = util::now_seconds();
    let rat_without_record = state
        .signer
        .sign(&JwtClaims {
            iss: Some("https://id.example.com".to_string()),
            sub: Some(PUBLIC_ID.to_string()),
            aud: Some(Audience::single(management_path.clone())),
            exp: Some((now + 3600) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some("rat-without-record".to_string()),
            extra: HashMap::new(),
        })
        .unwrap();
    let response = app
        .clone()
        .oneshot(management_request(Method::GET, &rat_without_record, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    for (method, body) in [(Method::GET, None), (Method::PUT, Some(metadata.as_str()))] {
        let response = app
            .clone()
            .oneshot(management_request(method.clone(), &rat_b, body))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{method} must accept the current client's RAT"
        );
    }
    // PUT replaced the RAT; deleting with the original one still works because
    // the record id is unchanged.
    let delete_b = app
        .clone()
        .oneshot(management_request(Method::DELETE, &rat_b, None))
        .await
        .unwrap();
    assert_eq!(delete_b.status(), StatusCode::NO_CONTENT);
}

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
