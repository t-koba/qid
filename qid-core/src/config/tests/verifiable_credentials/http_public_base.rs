use super::*;

#[test]
fn http_public_base_preserves_vct_and_gates_verifier_and_keeps_vc_formats() {
    // VCT helper preserves scheme and port, trimming only trailing `/`.
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080/"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("https://id.example.com"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        super::protocol::oid4vci_dc_sd_jwt_vct("https://id.example.com/"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert!(super::protocol::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com"
    ));
    assert!(!super::protocol::oid4vci_dc_sd_jwt_base_is_https(
        "http://id.example.com:8080"
    ));

    // Plain configs without a verifier keep loading on an HTTP base: no
    // whole-config rejection and no loss of other VC behavior.
    let mut plain = minimal_config();
    plain.server.public_base_url = "http://id.example.com:8080".to_string();
    plain.validate().unwrap();

    // An enabled verifier requires an HTTPS public base before its VCT is
    // accepted, even when the VCT matches the HTTP-derived value.
    let mut verifier = verifier_enabled_config();
    verifier.server.public_base_url = "http://id.example.com:8080".to_string();
    verifier.realms[0].protocols.vc.verifier.vct = Some(super::protocol::oid4vci_dc_sd_jwt_vct(
        "http://id.example.com:8080",
    ));
    let err = verifier
        .validate()
        .expect_err("http base must fail verifier");
    assert!(
        err.to_string().contains("server.public_base_url"),
        "verifier failure must name public_base_url, got: {err}"
    );

    // HTTPS behavior is unchanged.
    let valid = verifier_enabled_config();
    valid.validate().unwrap();
}
