use super::*;
use qid_core::test_helpers;

fn boundary_realm() -> RealmConfig {
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience": "api://profile",
            "resources": ["https://api.example.com/profile"],
            "scopes": ["read"]
        }))
        .unwrap(),
    );
    realm.protocols.oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 1,
            "max_bytes": 4096,
            "resource": "https://api.example.com/profile",
            "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    config.realms.into_iter().next().unwrap()
}

#[test]
fn supported_boundary_only_under_same_gates() {
    let mut realm = boundary_realm();
    assert!(supported(&realm));
    realm.protocols.oauth.require_pushed_authorization_requests = true;
    assert!(!supported(&realm));
    realm.protocols.oauth.require_pushed_authorization_requests = false;
    realm
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object = true;
    assert!(!supported(&realm));
}

#[test]
fn boundary_source_request_stays_offline() {
    let realm = boundary_realm();
    let boundary = realm.protocols.oauth.cimd_boundary.as_ref().unwrap();
    let id = "https://sub.example.com/client";
    let source = MetadataSource::boundary(id, boundary);
    assert!(source.is_resolve());
    assert!(source.request(id).is_ok());
    assert!(source.request("https://evil-example.com/client").is_err());
    assert!(source.request("https://1.1.1.1/client").is_err());
}

#[tokio::test]
async fn boundary_resolve_uses_fixture_and_blocks_collisions() {
    use qid_core::state::SharedState;
    use qid_core::tenant::{RealmId as CoreRealmId, TenantId};
    use qid_crypto::LocalSigner;
    use qid_storage::FileRepository;
    use qid_storage::prelude::*;
    use std::sync::Arc;

    async fn state_with(
        config: qid_core::config::QidConfig,
    ) -> (Arc<SharedState<FileRepository>>, Arc<FileRepository>) {
        let tmp = std::env::temp_dir().join(format!("qid_cimd_b_{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(tmp.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        let state = Arc::new(
            SharedState::new(config, repo.clone(), signer, serde_json::json!({})).unwrap(),
        );
        (state, repo)
    }

    const ID: &str = "https://sub.example.com/client";
    const DOC: &[u8] = br#"{"client_id":"https://sub.example.com/client","redirect_uris":["https://sub.example.com/cb"]}"#;
    let mut config = test_helpers::test_config();
    let realm = &mut config.realms[0];
    realm.protocols.oauth.resource_servers.push(
        serde_json::from_value(serde_json::json!({
            "audience": "api://profile",
            "resources": ["https://api.example.com/profile"],
            "scopes": ["read"]
        }))
        .unwrap(),
    );
    realm.protocols.oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 1,
            "max_bytes": 4096,
            "resource": "https://api.example.com/profile",
            "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    let (state, repo) = state_with(config).await;
    qid_storage::RealmRepository::create_realm(
        repo.as_ref(),
        &TenantId::from("tenant-1"),
        &CoreRealmId::from("test"),
        "https://id.example.com",
        None,
    )
    .await
    .unwrap();
    // Admitted host resolves via the offline fixture.
    let client = with_document(state.clone(), ID, Ok(DOC), resolve(&state, ID))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client.client_id, ID);
    assert_eq!(client.realm_id, "test");
    // Non-admitted host resolves to no policy without touching the network.
    let none = with_document(
        state.clone(),
        "https://evil-example.com/client",
        Ok(DOC),
        resolve(&state, "https://evil-example.com/client"),
    )
    .await
    .unwrap();
    assert!(none.is_none());
    // A stored client with a boundary-admitted ID blocks discovery.
    repo.create_client(&qid_core::models::Client {
        id: "stored".into(),
        realm_id: "test".into(),
        client_id: ID.into(),
        client_type: qid_core::models::ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_basic".into(),
        client_secret_hash: None,
        mtls_certificate_thumbprints: vec![],
        jwks: serde_json::json!({"keys": []}),
        redirect_uris: vec!["https://sub.example.com/cb".into()],
        grant_types: vec!["authorization_code".into()],
        client_name: None,
        client_uri: None,
        logo_uri: None,
        contacts: vec![],
        post_logout_redirect_uris: vec![],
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
    let blocked = with_document(state.clone(), ID, Ok(DOC), resolve(&state, ID)).await;
    assert!(matches!(blocked, Err(ResolutionError::Metadata(_))));
}
