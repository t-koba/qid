use super::*;

#[test]
fn legacy_scim_device_record_defaults_active_without_losing_optional_fields() {
    let legacy = fixture("realm")["scim_devices"]["realm-record"].clone();
    let device: ScimDeviceRecord = serde_json::from_value(legacy).unwrap();
    assert!(device.active);
    assert_eq!(device.display_name.as_deref(), Some("test"));
    assert_eq!(device.external_id, None);
    assert_eq!(device.mud_url, None);
    assert_eq!(device.manufacturer, None);
}

#[test]
fn legacy_workload_csr_digest_deserializes_as_public_key_digest() {
    let legacy = fixture("realm")["workload_certificates"]["realm-record"].clone();
    let certificate: qid_core::models::WorkloadCertificate =
        serde_json::from_value(legacy).expect("read legacy workload certificate");
    assert_eq!(certificate.public_key_sha256, "test");
    assert_eq!(certificate.csr_sha256, None);
    let serialized = serde_json::to_value(certificate).expect("write current workload certificate");
    assert_eq!(serialized["public_key_sha256"], "test");
    assert!(serialized.get("csr_sha256").is_none());
}

#[tokio::test]
async fn legacy_workload_digest_survives_file_rewrite_and_reopen() {
    let (file, repo) = TestFile::new().await;
    drop(repo);
    let mut legacy = serde_json::to_value(Store::default()).unwrap();
    merge(&mut legacy, fixture("realm"), false);
    let legacy_path = file.0.with_added_extension("legacy.json");
    std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    migrate_legacy_file_store(&legacy_path, &file.0).unwrap();
    let repo = file.reopen().await;
    let certificates = repo
        .list_workload_certificates(&RealmId::from("realm"), None)
        .await
        .unwrap();
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0].public_key_sha256, "test");
    assert_eq!(certificates[0].csr_sha256, None);
    drop(repo);
    let persisted: Value = serde_json::from_slice(&std::fs::read(&file.0).unwrap()).unwrap();
    let record = &persisted["store"]["workload_certificates"]["realm-record"];
    assert_eq!(record["public_key_sha256"], "test");
    assert!(record.get("csr_sha256").is_none());
    let reopened = file.reopen().await;
    assert_eq!(
        reopened
            .list_workload_certificates(&RealmId::from("realm"), None)
            .await
            .unwrap(),
        certificates
    );
}
