use super::*;

pub(super) async fn setup() -> (Router, Arc<SharedState<SqlRepository>>) {
    setup_with_logout_origins(Vec::new()).await
}

pub(super) async fn setup_with_logout_origins(
    origins: Vec<String>,
) -> (Router, Arc<SharedState<SqlRepository>>) {
    let mut config = test_helpers::test_config();
    config.realms[0]
        .client_callback_destinations
        .backchannel_logout
        .allowed_origins = origins;
    // The test signer is HS256-based; permit HS256 for the test realm so
    // signed request objects and JARM responses can round-trip.
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .request_object_signing_alg_values
        .push("HS256".to_string());
    setup_with_config(config).await
}

pub(super) async fn setup_with_config(
    mut config: QidConfig,
) -> (Router, Arc<SharedState<SqlRepository>>) {
    // These OIDC tests do not measure password work-factor calibration.
    // Use the minimum accepted cost; password-policy tests cover the higher costs.
    for realm in &mut config.realms {
        let argon2id = &mut realm.authentication.password.argon2id;
        argon2id.memory_kib = 8;
        argon2id.time_cost = 1;
        argon2id.parallelism = 1;
    }
    let url = db_url();
    let path = std::path::Path::new(url.strip_prefix("sqlite:").unwrap());
    // Migrations are run once here and covered on fresh databases by qid-storage;
    // copying keeps every OIDC case isolated without repeating the migration set.
    let schema = schema_template().await;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap()
        .write_all(schema)
        .unwrap();
    let repo = Arc::new(SqlRepository::connect(&url).await.unwrap());
    DATABASES.with(|databases| databases.borrow_mut().repositories.push((*repo).clone()));
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .unwrap();
    repo.create_client(&test_client()).await.unwrap();
    repo.create_user(&User {
        id: "par-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("par@example.com".to_string()),
        email_verified: true,
        display_name: Some("PAR User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "par-user".to_string(),
        hash: correct_password_hash(),
        algorithm: "argon2id".to_string(),
    })
    .await
    .unwrap();

    let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
    let state = Arc::new(SharedState::new(config, repo, signer, serde_json::json!({})).unwrap());
    let app = qid_oidc::routes(&state.paths)
        .merge(qid_oauth::routes(
            &state.paths,
            state.config.server.max_dcr_request_bytes,
        ))
        .with_state(state.clone());
    (app, state)
}

pub(super) fn test_client() -> Client {
    Client {
        id: "par-client-id".to_string(),
        realm_id: "test".to_string(),
        client_id: "par-client".to_string(),
        client_type: ClientType::Public,
        token_endpoint_auth_method: "none".to_string(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/callback".to_string()],
        grant_types: vec!["authorization_code".to_string()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: Vec::new(),
        post_logout_redirect_uris: vec!["https://app.example.com/callback".to_string()],
        default_max_age: None,
        require_auth_time: false,
        sector_identifier_uri: None,
        subject_type: None,
        backchannel_logout_uri: None,
        frontchannel_logout_uri: None,
        backchannel_client_notification_endpoint: None,
        require_pushed_authorization_requests: false,
    }
}

pub(super) fn verified_release_config() -> QidConfig {
    let mut config = test_helpers::test_config();
    let ciam = &mut config.realms[0].protocols.ciam;
    ciam.identity_proofing = true;
    ciam.consent = true;
    ciam.attestation.trusted_admin_ids = vec!["admin-1".to_string()];
    ciam.attestation.allowed_frameworks = vec!["local".to_string()];
    ciam.attestation.allowed_claims = vec!["given_name".to_string()];
    ciam.attestation.release_client_ids = vec!["par-client".to_string()];
    config
}
