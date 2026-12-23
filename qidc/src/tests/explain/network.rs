use super::*;

#[test]
fn captive_portal_oidc_example_validates_without_eap_tls_material() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/09-network-access/captive-portal-oidc-bridge.yaml");
    let config = QidConfig::from_file(path.to_str().expect("UTF-8 config path"))
        .expect("CAPPORT/OIDC example validates without EAP-TLS files");
    assert_eq!(config.profile, DeploymentProfile::Oidc);
    let network_aaa = &config.realms[0].protocols.network_aaa;
    assert!(network_aaa.capport);
    assert!(!network_aaa.radius);
    assert!(!network_aaa.radius_tls);
    assert!(!network_aaa.eap);
    assert!(!network_aaa.eap_tls);
    assert!(!network_aaa.coa);
    assert!(!network_aaa.accounting);
    assert!(!network_aaa.directory_authority);
    assert!(network_aaa.eap_tls_certificate_path.is_none());
    assert!(network_aaa.eap_tls_private_key_path.is_none());
    assert!(network_aaa.eap_tls_client_ca_path.is_none());
    assert!(network_aaa.eap_tls_client_crl_paths.is_empty());
    assert!(network_aaa.eap_tls_server_ocsp_response_path.is_none());
}

#[test]
fn explain_json_reports_network_aaa_obligations_from_core_validation() {
    let config = qid_core::test_helpers::corp_config();
    let explanation = build_explain_json(
        DeploymentProfile::NetworkAaa,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(
        obligations["requires_radius_authentication_transport"],
        true
    );
    assert_eq!(
        obligations["radius_authentication_transports"],
        serde_json::json!({
            "radius": ["radius_authentication_bind"],
            "radius_tls": [
                "radius_tls_bind",
                "radius_tls_certificate_path",
                "radius_tls_private_key_path",
                "radius_tls_client_ca_path",
                "radius_tls_client_fingerprints",
            ],
        }),
    );
    assert_eq!(obligations["requires_eap"], true);
    assert_eq!(obligations["requires_eap_tls"], true);
    assert_eq!(obligations["requires_capport"], true);
    assert_eq!(obligations["requires_coa"], false);
    assert_eq!(obligations["requires_accounting"], true);
    assert_eq!(obligations["requires_directory_authority"], true);
    assert_eq!(obligations["requires_mtls"], true);
    assert_eq!(obligations["requires_shared_secret"], true);
    assert_eq!(obligations["requires_accounting_bind"], true);
    assert_eq!(obligations["requires_coa_bind"], false);
    assert_eq!(obligations["requires_eap_tls_certificate_path"], true);
    assert_eq!(obligations["requires_eap_tls_private_key_path"], true);
    assert_eq!(obligations["requires_eap_tls_client_ca_path"], true);
    assert_eq!(
        obligations["eap_tls_client_revocation_default"],
        "require_crl"
    );
    assert_eq!(obligations["eap_tls_server_ocsp_default"], "required");
    assert_eq!(
        obligations["supports_eap_tls_client_revocation_disabled"],
        true
    );
    assert_eq!(obligations["supports_eap_tls_server_ocsp_optional"], true);
    assert_eq!(
        obligations["requires_eap_tls_client_crl_paths_by_default"],
        true
    );
    assert_eq!(
        obligations["requires_eap_tls_server_ocsp_response_path_by_default"],
        true
    );
    let eap_tls = &explanation["deployment_profile"]["realm_status"]["network_aaa_eap_tls"];
    assert_eq!(eap_tls["enabled"], false);
    assert_eq!(eap_tls["client_revocation_mode"], "require_crl");
    assert_eq!(eap_tls["server_ocsp_mode"], "required");
    assert_eq!(eap_tls["server_ocsp_response_configured"], false);
    assert_eq!(obligations["requires_enabled_directory_authority"], true);
    assert!(obligations.get("requires_radius_dtls").is_none());
    assert!(obligations.get("implemented").is_none());
}
