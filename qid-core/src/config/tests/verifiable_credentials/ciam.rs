use super::*;

#[test]
fn ciam_attestation_policy_is_exact_and_default_closed() {
    let mut config = minimal_config();
    assert_eq!(
        config.realms[0].protocols.ciam.attestation,
        AttestationPolicy::default()
    );
    for (field, names) in [
        ("trusted_admin_ids", vec!["admin", "admin"]),
        ("release_client_ids", vec!["client", "client"]),
        ("allowed_frameworks", vec![" "]),
        ("allowed_claims", vec!["time"]),
        ("allowed_claims", vec!["name "]),
    ] {
        config.realms[0].protocols.ciam.attestation =
            serde_json::from_value(serde_json::json!({(field): names})).unwrap();
        assert!(config.validate().unwrap_err().to_string().contains(field));
    }
}
