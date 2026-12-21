use super::*;

#[test]
fn subject_from_user_preserves_realm_display_and_email_identifier() {
    let user = User {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };

    let subject = Subject::from_user(&user);

    assert_eq!(subject.kind, SubjectKind::User);
    assert_eq!(subject.stable_key(), "corp:user:user-1");
    assert_eq!(subject.display.as_deref(), Some("Alice"));
    assert_eq!(
        subject.identifiers.get("email").map(String::as_str),
        Some("alice@example.com")
    );
}

#[test]
fn subject_from_machine_entities_uses_authoritative_identifiers() {
    let service_account = ServiceAccount {
        id: "sa-1".to_string(),
        client_id: "client-1".to_string(),
        realm_id: "corp".to_string(),
        description: Some("Batch processor".to_string()),
        created_at: 100,
    };
    let device = Device {
        id: "device-1".to_string(),
        user_id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        device_name: Some("Laptop".to_string()),
        device_type: "macos".to_string(),
        posture: vec!["disk_encrypted".to_string()],
        registered_at: 100,
        last_seen_at: 120,
    };
    let workload = WorkloadIdentity {
        id: "workload-1".to_string(),
        realm_id: "corp".to_string(),
        spiffe_id: "spiffe://prod.example/ns/default/sa/api".to_string(),
        description: Some("API".to_string()),
        trust_domain: "prod.example".to_string(),
        authorities_json: serde_json::json!({ "bundle": "prod" }),
    };

    let service_subject = Subject::from_service_account(&service_account);
    let device_subject = Subject::from_device(&device);
    let workload_subject = Subject::from_workload(&workload);

    assert_eq!(
        service_subject
            .identifiers
            .get("client_id")
            .map(String::as_str),
        Some("client-1")
    );
    assert_eq!(
        device_subject
            .identifiers
            .get("user_id")
            .map(String::as_str),
        Some("user-1")
    );
    assert_eq!(
        workload_subject
            .identifiers
            .get("spiffe_id")
            .map(String::as_str),
        Some("spiffe://prod.example/ns/default/sa/api")
    );
    assert_eq!(workload_subject.stable_key(), "corp:workload:workload-1");
}
