use super::*;

#[test]
fn capport_can_be_enabled_without_radius_or_eap_tls_in_oidc_profile() {
    let mut config = minimal_config();
    let network_aaa = &mut config.realms[0].protocols.network_aaa;
    network_aaa.capport = true;
    assert!(!network_aaa.radius);
    assert!(!network_aaa.radius_tls);
    assert!(!network_aaa.eap);
    assert!(!network_aaa.eap_tls);
    config
        .validate()
        .expect("CAPPORT binding routes do not require RADIUS or EAP-TLS material");

    config.realms[0].protocols.network_aaa = serde_json::from_value(serde_json::json!({
        "capport": true,
        "eap_tls_session_limits": {
            "max_sessions": 0,
            "session_ttl_seconds": u64::MAX,
            "max_tls_input_bytes": 0,
            "max_tls_output_bytes": 0,
        },
    }))
    .expect("disabled EAP-TLS limits parse");
    config
        .validate()
        .expect("CAPPORT in an OIDC realm does not validate disabled EAP-TLS limits");
}
