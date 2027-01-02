use super::super::*;
use qid_core::models::AuditRetentionConfig;

#[cfg(unix)]
fn assert_store_is_private(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;

    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

fn sample_user(id: &str, realm: &str) -> User {
    User {
        id: id.into(),
        realm_id: realm.into(),
        email: Some(format!("{id}@example.com")),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

fn retention_config(realm_id: Option<&str>) -> AuditRetentionConfig {
    AuditRetentionConfig {
        realm_id: realm_id.map(str::to_owned),
        retention_days: 30,
        legal_hold: false,
        updated_by: "admin".into(),
        reason: "retention".into(),
        updated_at: 1,
    }
}

#[tokio::test]
async fn checked_in_local_dev_seed_opens_as_current_format() {
    let seed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/data/01-getting-started/local-dev.json");
    let repo = FileRepository::open_read_only(seed.to_str().unwrap())
        .await
        .expect("checked-in local-dev seed must open in the current format");
    let user = repo
        .get_user_by_id("01KW748B8S0ZC44ED93N2HTT00")
        .await
        .unwrap()
        .expect("sample user must exist in the local-dev seed");
    assert_eq!(user.email.as_deref(), Some("alice@example.test"));
    assert_eq!(user.realm_id, "dev");
}

#[tokio::test]
async fn current_store_round_trips_as_versioned_document() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.migrate().await.unwrap();
    repo.create_realm(
        &"tenant".into(),
        &"realm".into(),
        "https://realm.example.com",
        None,
    )
    .await
    .unwrap();
    #[cfg(unix)]
    assert_store_is_private(&path);

    let raw = std::fs::read_to_string(&path).unwrap();
    let document: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(document["format_version"], 2);
    assert_eq!(
        document["store"]["realm_issuers"]["realm"],
        "https://realm.example.com"
    );
    assert!(document.get("realm_issuers").is_none());
    drop(repo);

    let reopened = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert_eq!(
        reopened
            .get_realm_issuer(&"realm".into())
            .await
            .unwrap()
            .as_deref(),
        Some("https://realm.example.com")
    );
    drop(reopened);
    let read_only = FileRepository::open_read_only(path.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(
        read_only
            .get_realm_issuer(&"realm".into())
            .await
            .unwrap()
            .as_deref(),
        Some("https://realm.example.com")
    );
}

#[tokio::test]
async fn writable_open_rewrites_v1_authorization_codes_to_current_format() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let code = qid_core::models::AuthorizationCode {
        id_token_verified_claims: None,
        userinfo_verified_claims: None,
        code_hash: "migration-code".into(),
        client_id: "migration-client".into(),
        client_registration_id: None,
        user_id: "migration-user".into(),
        realm_id: "migration-realm".into(),
        redirect_uri: "https://app.example/callback".into(),
        state: None,
        nonce: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        code_challenge: None,
        code_challenge_method: None,
        scopes: Vec::new(),
        resource: Vec::new(),
        authorization_details: None,
        expires_at: 100,
        used: false,
        redemption: None,
        created_at: 1,
        session_id: None,
        dpop_jkt: None,
    };
    let mut store = Store::default();
    store
        .authorization_codes
        .insert(code.code_hash.clone(), code);
    let mut document = current_store_document(&store);
    document["format_version"] = serde_json::json!(1);
    document["store"]["authorization_codes"]["migration-code"]
        .as_object_mut()
        .unwrap()
        .remove("redemption");
    std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert!(
        repo.get_authorization_code("migration-code")
            .await
            .unwrap()
            .is_some_and(|code| code.redemption.is_none())
    );
    drop(repo);
    let upgraded: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(upgraded["format_version"], 2);
    assert_eq!(
        upgraded["store"]["authorization_codes"]["migration-code"]["redemption"],
        serde_json::Value::Null
    );
    FileRepository::open_read_only(path.to_str().unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn runtime_rejects_unversioned_and_unsupported_documents_without_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let legacy = serde_json::to_vec(&Store::default()).unwrap();
    std::fs::write(&path, &legacy).unwrap();
    let error = FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(error.message().contains("unversioned"));
    assert_eq!(std::fs::read(&path).unwrap(), legacy);
    let error = FileRepository::open_read_only(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(error.message().contains("unversioned"));
    assert_eq!(std::fs::read(&path).unwrap(), legacy);

    let mut document = current_store_document(&Store::default());
    document["format_version"] = serde_json::json!(3);
    let unsupported = serde_json::to_vec(&document).unwrap();
    std::fs::write(&path, &unsupported).unwrap();
    let error = FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("unsupported file store format_version 3")
    );
    assert_eq!(std::fs::read(&path).unwrap(), unsupported);
    let error = FileRepository::open_read_only(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("unsupported file store format_version 3")
    );
    assert_eq!(std::fs::read(&path).unwrap(), unsupported);
}

#[tokio::test]
async fn current_documents_reject_unknown_nested_and_incomplete_data() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let mut store = Store::default();
    store
        .realm_issuers
        .insert("r".into(), "https://r.example.com".into());
    store.users.insert("u".into(), sample_user("u", "r"));

    let mut cases = Vec::new();
    let mut unknown_top = current_store_document(&store);
    unknown_top["store"]["unexpected"] = serde_json::json!(true);
    cases.push((
        unknown_top,
        "unknown fields or is not in canonical current format",
    ));
    let mut unknown_nested = current_store_document(&store);
    unknown_nested["store"]["users"]["u"]["unexpected"] = serde_json::json!(true);
    cases.push((
        unknown_nested,
        "unknown fields or is not in canonical current format",
    ));
    let mut incomplete = current_store_document(&store);
    incomplete["store"]
        .as_object_mut()
        .unwrap()
        .remove("saml_persistent_name_ids");
    cases.push((incomplete, "missing field `saml_persistent_name_ids`"));

    for (document, expected) in cases {
        let bytes = serde_json::to_vec(&document).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let error = FileRepository::new(path.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(error.message().contains(expected), "{}", error.message());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let error = FileRepository::open_read_only(path.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(error.message().contains(expected), "{}", error.message());
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
}

#[tokio::test]
async fn duplicate_object_keys_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let base = serde_json::to_string(&Store::default()).unwrap();
    let duplicate_current =
        format!("{{\"format_version\":1,\"format_version\":1,\"store\":{base}}}");
    std::fs::write(&path, &duplicate_current).unwrap();
    let error = FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(error.message().contains("duplicate object key"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), duplicate_current);
}

#[tokio::test]
async fn runtime_rejects_current_documents_requiring_normalization() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.json");
    let mut store = Store::default();
    store
        .audit_retention_configs
        .insert("realm".into(), retention_config(Some("realm")));
    let document = current_store_document(&store);
    let bytes = serde_json::to_vec(&document).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    for error in [
        FileRepository::new(path.to_str().unwrap())
            .await
            .unwrap_err(),
        FileRepository::open_read_only(path.to_str().unwrap())
            .await
            .unwrap_err(),
    ] {
        assert!(
            error.message().contains("contains unnormalized keys"),
            "{}",
            error.message()
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    let mut document = current_store_document(&Store::default());
    document["store"]["dcr_iat_uses"] = serde_json::json!({"1000": {"fingerprint": 1}});
    let bytes = serde_json::to_vec(&document).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let error = FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(error.message().contains("failed to parse store file"));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}
