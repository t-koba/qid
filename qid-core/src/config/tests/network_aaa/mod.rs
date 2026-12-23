use super::super::*;

use super::minimal_config;

fn eap_tls_network_config() -> serde_json::Value {
    serde_json::json!({
        "eap_tls": true,
        "eap_tls_certificate_path": "eap.pem",
        "eap_tls_private_key_path": "eap-key.pem",
        "eap_tls_client_ca_path": "eap-ca.pem",
        "eap_tls_client_crl_paths": ["eap.crl"],
        "eap_tls_server_ocsp_response_path": "eap.ocsp",
    })
}

mod accounting;
mod capport;
mod coa;
mod eap_tls;
mod profile;
mod radius_udp;
mod radsec;
mod tacacs;
