use super::*;

#[test]
fn aauth_person_server_issuer_is_opt_in_and_origin_only() {
    let mut config = minimal_config();
    // Default absent disables the Person Server surface.
    assert!(
        config.realms[0]
            .protocols
            .aauth
            .person_server_issuer
            .is_none()
    );
    config.validate().unwrap();

    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.validate().unwrap();

    for invalid in [
        "http://ps.example.com",
        "https://ps.example.com/realms/ps",
        "https://ps.example.com?query=1",
        "https://ps.example.com#frag",
        "https://user@ps.example.com",
        "https://ps.example.com:abc",
        "https://PS.example.com",
        "https://ps.example.com:443",
        "https://ps.example.com:8443",
        "https://ps.example.com/",
        "not-a-url",
        "https://",
    ] {
        config.realms[0].protocols.aauth.person_server_issuer = Some(invalid.to_string());
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("protocols.aauth.person_server_issuer"),
            "expected aauth origin error for {invalid}, got: {err}"
        );
    }
}

#[test]
fn aauth_person_server_issuer_rejects_duplicates() {
    let mut config = minimal_config();
    config.realms.push({
        let mut realm = config.realms[0].clone();
        realm.id = "second".to_string();
        realm.issuer = "https://id.example.com/realms/second".to_string();
        realm
    });
    // Single-realm issuer-route rule requires realm-scoped issuers; keep both
    // matching so the duplicate-PS-issuer check is the one under test.
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("duplicate protocols.aauth.person_server_issuer"),
        "duplicate PS issuer must fail, got: {err}"
    );

    // The dedicated Person Server host must differ from the main public
    // host (server.public_base_url in minimal_config is id.example.com).
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://id.example.com".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("server.public_base_url"),
        "PS issuer on the public host must fail, got: {err}"
    );

    // A different host is a different Person Server issuer.
    config.realms[1].protocols.aauth.person_server_issuer =
        Some("https://ps-second.example.com".to_string());
    config.validate().unwrap();
}

#[test]
fn aauth_subject_secret_file_defaults_absent_and_deserializes() {
    let config = minimal_config();
    assert!(
        config.realms[0]
            .protocols
            .aauth
            .subject_secret_file
            .is_none()
    );
    config.validate().unwrap();

    let parsed: ProtocolConfig = serde_json::from_value(serde_json::json!({
        "aauth": {
            "person_server_issuer": "https://ps.example.com",
            "subject_secret_file": "secrets/ps-subject.bin"
        }
    }))
    .unwrap();
    assert_eq!(
        parsed.aauth.subject_secret_file.as_deref(),
        Some("secrets/ps-subject.bin")
    );

    let bare: ProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert!(bare.aauth.subject_secret_file.is_none());
    assert!(bare.aauth.person_server_issuer.is_none());
}

#[test]
fn aauth_subject_secret_file_rejects_blank_and_issuerless_association() {
    let mut config = minimal_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[0].protocols.aauth.subject_secret_file = Some("   ".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("protocols.aauth.subject_secret_file"),
        "blank path must fail, got: {err}"
    );

    let mut config = minimal_config();
    config.realms[0].protocols.aauth.subject_secret_file =
        Some("secrets/ps-subject.bin".to_string());
    let err = config.validate().unwrap_err().to_string();
    assert!(
        err.contains("protocols.aauth.subject_secret_file") && err.contains("person_server_issuer"),
        "issuerless secret file must fail, got: {err}"
    );
}

#[test]
fn aauth_subject_secret_file_accepts_relative_parent_paths_without_reading() {
    let mut config = minimal_config();
    config.realms[0].protocols.aauth.person_server_issuer =
        Some("https://ps.example.com".to_string());
    config.realms[0].protocols.aauth.subject_secret_file =
        Some("../secrets/ps-subject.bin".to_string());
    // Validation never touches the filesystem: a missing file still passes.
    config.validate().unwrap();
    assert!(
        !std::path::Path::new("../secrets/ps-subject.bin").exists() || config.validate().is_ok()
    );
}
