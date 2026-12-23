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
