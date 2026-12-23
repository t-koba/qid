use super::*;

#[test]
fn coa_tls_requires_radius_tls_but_not_udp_coa() {
    let mut config = minimal_config();
    let mut material = eap_tls_network_config();
    material["radius_tls_certificate_path"] = "radsec.pem".into();
    material["radius_tls_private_key_path"] = "radsec-key.pem".into();
    material["radius_tls_client_ca_path"] = "radsec-ca.pem".into();
    material["coa_tls"] = true.into();
    material["radius_tls"] = true.into();
    material["radius_tls_bind"] = "127.0.0.1:2083".into();
    material["radius_tls_client_fingerprints"] =
        serde_json::json!(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
    material["coa"] = false.into();
    material["coa_bind"] = serde_json::Value::Null;
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(material.clone()).expect("network_aaa parses");
    config
        .validate()
        .expect("coa_tls with radius_tls needs no UDP CoA bind");

    material["radius_tls"] = false.into();
    config.realms[0].protocols.network_aaa =
        serde_json::from_value(material).expect("network_aaa parses");
    let error = config
        .validate()
        .expect_err("coa_tls without radius_tls must fail");
    assert!(
        error
            .message()
            .contains("protocols.network_aaa.coa_tls requires radius_tls"),
        "{error}"
    );
}
