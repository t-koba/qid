use super::super::process_lock::acquire_process_lock;
use super::super::*;
use qid_core::aauth::AgentEnrollment;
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
    assert_eq!(document["format_version"], 1);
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
    document["format_version"] = serde_json::json!(2);
    let unsupported = serde_json::to_vec(&document).unwrap();
    std::fs::write(&path, &unsupported).unwrap();
    let error = FileRepository::new(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("unsupported file store format_version 2")
    );
    assert_eq!(std::fs::read(&path).unwrap(), unsupported);
    let error = FileRepository::open_read_only(path.to_str().unwrap())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .contains("unsupported file store format_version 2")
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
    cases.push(unknown_top);
    let mut unknown_nested = current_store_document(&store);
    unknown_nested["store"]["users"]["u"]["unexpected"] = serde_json::json!(true);
    cases.push(unknown_nested);
    let mut incomplete = current_store_document(&store);
    incomplete["store"]
        .as_object_mut()
        .unwrap()
        .remove("saml_persistent_name_ids");
    cases.push(incomplete);

    for document in cases {
        let bytes = serde_json::to_vec(&document).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let error = FileRepository::new(path.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(
            error
                .message()
                .contains("unknown fields or is not in canonical current format"),
            "{}",
            error.message()
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let error = FileRepository::open_read_only(path.to_str().unwrap())
            .await
            .unwrap_err();
        assert!(error.message().contains("unknown fields"));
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

    let input = dir.path().join("legacy.json");
    let output = dir.path().join("converted.json");
    let duplicate_legacy = "{\"users\":{},\"users\":{},\"realm_issuers\":{}}";
    std::fs::write(&input, duplicate_legacy).unwrap();
    let error = migrate_legacy_file_store(&input, &output).unwrap_err();
    assert!(error.message().contains("duplicate object key"));
    assert_eq!(std::fs::read_to_string(&input).unwrap(), duplicate_legacy);
    assert!(!output.exists());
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
            error
                .message()
                .contains("requires key normalization or legacy DCR migration"),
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
    assert!(error.message().contains("legacy DCR migration"));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[tokio::test]
async fn legacy_conversion_writes_current_document_and_preserves_records() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("legacy.json");
    let output = dir.path().join("converted.json");
    let mut store = Store::default();
    store
        .realm_issuers
        .insert("r".into(), "https://r.example.com".into());
    store.users.insert("u".into(), sample_user("u", "r"));
    store.workload_certificates.insert(
        "cert".into(),
        WorkloadCertificate {
            id: "cert".into(),
            realm_id: "r".into(),
            workload_id: "w".into(),
            spiffe_id: "spiffe://r.example/w".into(),
            serial_number: "serial".into(),
            x5t_s256: "a".repeat(64),
            public_key_sha256: "b".repeat(64),
            csr_sha256: None,
            certificate_pem: "certificate".into(),
            issuer_key_ref: "issuer".into(),
            issued_at: 1,
            not_before: 1,
            not_after: 100,
            revoked_at: None,
        },
    );
    let enrollment = AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: "https://ps.example.com".into(),
        agent_id: "aauth:legacy@example.com".into(),
        user_id: "u".into(),
        public_key_jwk: serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "legacy"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 10,
        revoked_at_epoch_seconds: None,
    };
    assert!(enrollment.validate().is_err());
    let enrollment_key = super::super::aauth::enrollment_key(
        &enrollment.realm_id,
        &enrollment.person_server_issuer,
        &enrollment.agent_id,
    );
    store
        .aauth_agent_enrollments
        .insert(enrollment_key.clone(), enrollment.clone());
    store
        .audit_retention_configs
        .insert("r".into(), retention_config(Some("r")));
    let mut source_value = serde_json::to_value(&store).unwrap();
    source_value["workload_certificates"]["cert"]["csr_sha256"] = serde_json::Value::Null;
    let source = serde_json::to_vec(&source_value).unwrap();
    std::fs::write(&input, &source).unwrap();

    migrate_legacy_file_store(&input, &output).unwrap();
    assert_eq!(std::fs::read(&input).unwrap(), source);
    #[cfg(unix)]
    assert_store_is_private(&output);
    let converted_bytes = std::fs::read(&output).unwrap();
    let document: serde_json::Value = serde_json::from_slice(&converted_bytes).unwrap();
    assert_eq!(document["format_version"], 1);
    let converted = decode_current_store_bytes(&converted_bytes);
    assert_eq!(
        converted.realm_issuers.get("r").map(String::as_str),
        Some("https://r.example.com")
    );
    assert_eq!(
        converted.aauth_agent_enrollments.get(&enrollment_key),
        Some(&enrollment)
    );
    assert_eq!(
        converted.workload_certificates["cert"].public_key_sha256,
        "b".repeat(64)
    );
    assert_eq!(converted.workload_certificates["cert"].csr_sha256, None);
    assert!(converted.audit_retention_configs.contains_key("realm:r"));
    assert!(!converted.audit_retention_configs.contains_key("r"));

    let error = migrate_legacy_file_store(&input, &output).unwrap_err();
    assert!(error.message().contains("already exists"));
    assert_eq!(std::fs::read(&output).unwrap(), converted_bytes);
    let error = migrate_legacy_file_store(&input, &input).unwrap_err();
    assert!(error.message().contains("distinct"));
    assert_eq!(std::fs::read(&input).unwrap(), source);

    let repo = FileRepository::new(output.to_str().unwrap()).await.unwrap();
    assert_eq!(repo.get_user_by_id("u").await.unwrap().unwrap().id, "u");
    repo.create_realm(
        &"tenant".into(),
        &"new-realm".into(),
        "https://new-realm.example.com",
        None,
    )
    .await
    .unwrap();
    #[cfg(unix)]
    assert_store_is_private(&output);
}

#[test]
fn legacy_conversion_failures_leave_source_and_output_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("legacy.json");
    let output = dir.path().join("converted.json");

    let invalid = b"{not json".to_vec();
    std::fs::write(&input, &invalid).unwrap();
    let error = migrate_legacy_file_store(&input, &output).unwrap_err();
    assert!(error.message().contains("failed to parse store file"));
    assert_eq!(std::fs::read(&input).unwrap(), invalid);
    assert!(!output.exists());

    let mut store = Store::default();
    store.users.insert("u".into(), sample_user("u", "r"));
    let mut raw = serde_json::to_value(&store).unwrap();
    raw["users"]["u"]["unexpected"] = serde_json::json!(true);
    let unknown = serde_json::to_vec(&raw).unwrap();
    std::fs::write(&input, &unknown).unwrap();
    let error = migrate_legacy_file_store(&input, &output).unwrap_err();
    assert!(error.message().contains("unknown fields"));
    assert_eq!(std::fs::read(&input).unwrap(), unknown);
    assert!(!output.exists());

    let valid = serde_json::to_vec(&store).unwrap();
    std::fs::write(&input, &valid).unwrap();
    let source_lock = acquire_process_lock(&input).unwrap();
    let error = migrate_legacy_file_store(&input, &output).unwrap_err();
    assert!(error.message().contains("already locked"));
    assert_eq!(std::fs::read(&input).unwrap(), valid);
    assert!(!output.exists());
    drop(source_lock);

    let existing = dir.path().join("existing.json");
    std::fs::write(&existing, b"keep").unwrap();
    let error = migrate_legacy_file_store(&input, &existing).unwrap_err();
    assert!(error.message().contains("already exists"));
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep");
    assert_eq!(std::fs::read(&input).unwrap(), valid);

    let blocked_parent = dir.path().join("blocked");
    std::fs::write(&blocked_parent, b"not a directory").unwrap();
    let blocked_output = blocked_parent.join("converted.json");
    let error = migrate_legacy_file_store(&input, &blocked_output).unwrap_err();
    assert!(error.message().contains("output store path"));
    assert_eq!(std::fs::read(&input).unwrap(), valid);
    assert!(!blocked_output.exists());

    let staged_output = dir.path().join("store.json.stage/current.tmp");
    let error = migrate_legacy_file_store(&input, &staged_output).unwrap_err();
    assert!(error.message().contains("reserved staging namespace"));
    assert_eq!(std::fs::read(&input).unwrap(), valid);
    assert!(!staged_output.exists());
}
