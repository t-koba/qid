use super::*;

#[test]
fn pairwise_subject_secret_requires_32_bytes_and_redacts_debug() {
    let mut config = minimal_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new("too-short"));
    let message = config.validate().unwrap_err().message();
    assert!(
        message.contains("realm corp")
            && message.contains("pairwise_subject_secret")
            && message.contains("32 bytes")
            && !message.contains("too-short"),
        "validation must name the realm and field without the secret: {message}"
    );

    let secret = "0123456789abcdef0123456789abcdef";
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(secret));
    config.validate().expect("32-byte secret is valid");
    let debug = format!("{:?}", config.realms[0]);
    assert!(!debug.contains(secret));
    assert!(debug.contains("redacted"));
}
#[test]
fn pairwise_config_files_accept_explicit_sharing_and_default_to_unset() {
    let secret = "0123456789abcdef0123456789abcdef";
    let path = temp_config_path("pairwise.yaml");
    std::fs::write(
        &path,
        format!(
            r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    pairwise_subject_secret: "{secret}"
    pairwise_sector_memberships:
      cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA: shared.example.com
      cl_01JBBBBBBBBBBBBBBBBBBBBBBBBB: shared.example.com
"#
        ),
    )
    .expect("write config with pairwise secret");
    let parsed = QidConfig::from_file(path.to_str().unwrap()).expect("parse pairwise secret");
    assert_eq!(
        parsed.realms[0]
            .pairwise_subject_secret
            .as_ref()
            .expect("configured secret")
            .as_bytes(),
        secret.as_bytes()
    );

    assert_eq!(
        parsed.realms[0].pairwise_sector_memberships,
        HashMap::from([
            (
                "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                "shared.example.com".into()
            ),
            (
                "cl_01JBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
                "shared.example.com".into()
            ),
        ])
    );

    std::fs::write(
        &path,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write config without pairwise secret");
    let parsed = QidConfig::from_file(path.to_str().unwrap()).expect("parse config without secret");
    assert!(parsed.realms[0].pairwise_subject_secret.is_none());
    assert!(parsed.realms[0].pairwise_sector_memberships.is_empty());
}
#[test]
fn pairwise_sector_memberships_reject_invalid_client_record_ids_and_noncanonical_hosts() {
    let mut config = minimal_config();
    for (record_id, host, diagnostic) in [
        ("", "rp.example.com", "invalid client record ID"),
        (" cl_01JAAAA", "rp.example.com", "invalid client record ID"),
        (
            "cl_01J\u{2003}AAAA",
            "rp.example.com",
            "invalid client record ID",
        ),
        (
            "cl_01J\u{7f}AAAA",
            "rp.example.com",
            "invalid client record ID",
        ),
        ("cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA", "", "canonical host"),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "https://rp.example.com",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rp.example.com/callback",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rp.example.com:443",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "RP.example.com",
            "canonical host",
        ),
        ("cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA", "127.1", "canonical host"),
    ] {
        config.realms[0].pairwise_sector_memberships =
            HashMap::from([(record_id.into(), host.into())]);
        let error = config.validate().unwrap_err();
        assert!(
            matches!(error, QidError::Config { message }
            if message.contains("pairwise_sector_memberships") && message.contains(diagnostic)),
            "expected rejection of {record_id:?} -> {host:?}"
        );
    }
}
#[test]
fn saml_persistent_nameid_samples_have_pairwise_secrets() {
    const PERSISTENT_NAMEID: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let samples = [
        "config/usecases/04-federation-and-sso/saml-idp-service-provider.yaml",
        "config/usecases/04-federation-and-sso/saml-to-oidc-migration.yaml",
        "config/usecases/05-lifecycle-and-provisioning/enterprise-workforce-suite.yaml",
    ];

    for sample in samples {
        let path = root.join(sample);
        let config = QidConfig::from_file(path.to_str().expect("sample path is UTF-8"))
            .unwrap_or_else(|err| panic!("{sample} must load: {err}"));
        let mut realms_checked = 0;
        for realm in &config.realms {
            let persistent = realm.protocols.saml.service_providers.iter().any(|sp| {
                sp.name_id_formats
                    .iter()
                    .any(|format| format == PERSISTENT_NAMEID)
            });
            if !persistent {
                continue;
            }
            realms_checked += 1;
            let secret = realm
                .pairwise_subject_secret
                .as_ref()
                .unwrap_or_else(|| panic!("{sample}: realm {} needs a pairwise secret", realm.id));
            assert!(
                secret.as_bytes().len() >= PAIRWISE_SUBJECT_SECRET_MIN_BYTES,
                "{sample}: realm {} needs a secret of at least {PAIRWISE_SUBJECT_SECRET_MIN_BYTES} bytes",
                realm.id
            );
        }
        assert!(realms_checked > 0, "{sample}: no persistent NameID SP");
    }
}
