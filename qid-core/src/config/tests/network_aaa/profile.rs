use super::*;

#[test]
fn network_aaa_profile_requires_only_enabled_authentication_transports() {
    let both: QidConfig = Figment::from(Yaml::string(include_str!(
        "../../../../../config/usecases/09-network-access/radius-eap-tls.yaml"
    )))
    .extract()
    .unwrap();
    both.validate().unwrap();

    let mut radsec_only = both.clone();
    let aaa = &mut radsec_only.realms[0].protocols.network_aaa;
    aaa.radius = false;
    aaa.radius_authentication_bind = None;
    radsec_only.validate().unwrap();
    radsec_only.realms[0].protocols.network_aaa.radius_tls_bind = None;
    assert!(
        radsec_only
            .validate()
            .unwrap_err()
            .message()
            .contains("radius_tls_bind")
    );

    let mut coa_opt_in = both.clone();
    let aaa = &mut coa_opt_in.realms[0].protocols.network_aaa;
    aaa.coa = true;
    aaa.coa_bind = None;
    assert!(
        coa_opt_in
            .validate()
            .unwrap_err()
            .message()
            .contains("coa_bind")
    );

    let mut udp_only = both;
    let aaa = &mut udp_only.realms[0].protocols.network_aaa;
    aaa.radius_tls = false;
    aaa.radius_tls_bind = None;
    aaa.radius_tls_certificate_path = None;
    aaa.radius_tls_private_key_path = None;
    aaa.radius_tls_client_ca_path = None;
    aaa.radius_tls_client_fingerprints.clear();
    udp_only.validate().unwrap();
    udp_only.realms[0]
        .protocols
        .network_aaa
        .radius_authentication_bind = None;
    assert!(
        udp_only
            .validate()
            .unwrap_err()
            .message()
            .contains("radius_authentication_bind")
    );
    udp_only.realms[0].protocols.network_aaa.radius = false;
    assert!(
        udp_only
            .validate()
            .unwrap_err()
            .message()
            .contains("requires at least one RADIUS authentication transport")
    );
}

#[test]
fn network_aaa_profile_still_requires_eap_tls() {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::NetworkAaa;
    let network_aaa = &mut config.realms[0].protocols.network_aaa;
    network_aaa.radius_tls = true;
    network_aaa.radius_tls_client_fingerprints = vec!["ab".repeat(32)];
    network_aaa.eap = true;
    network_aaa.capport = true;
    let error = config
        .validate()
        .expect_err("network-aaa must still require its EAP-TLS capability");
    assert!(
        error
            .message()
            .contains("profile network-aaa requires EAP-TLS"),
        "{error}"
    );
}
