use super::super::*;

use super::minimal_config;

fn verifier_test_leaf_b64() -> &'static str {
    // Self-signed ES256 leaf with `SAN:DNS:verifier.example.com`.
    "MIIBszCCAVqgAwIBAgIUIm/owUhxriBTeLA3+V8nLArFH+wwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wHhcNMjYxMjExMTczMTAwWhcNMzYxMjA4MTczMTAwWjAfMR0wGwYDVQQDDBR2ZXJpZmllci5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDC+R69CwsSeYyysG+AZx9WZsLUlOHirGt5Rn+sLk/Wfl5NH4AT9eA7inc0g8pcT1qEfIhCgFSNi5TDwWK5kp16jdDByMB0GA1UdDgQWBBTCJzMzmDyquUtIEZ/vPZACBEq+uTAfBgNVHSMEGDAWgBTCJzMzmDyquUtIEZ/vPZACBEq+uTAPBgNVHRMBAf8EBTADAQH/MB8GA1UdEQQYMBaCFHZlcmlmaWVyLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0cAMEQCIFrKqV+HCsl6A5RG4fLGQT8OmwW893AXBceg0+aySPpyAiAGO9R92XXLi+dBa07lRMQ0XaS7mlMsFe8FEoMeG0TIwA=="
}

fn verifier_test_ca_b64() -> &'static str {
    // Second chain entry: valid DER with matching SAN (only the leaf SAN is bound).
    "MIIBdDCCASagAwIBAgIUSvX7Tf61YFx62hN25n+6nd2jN5YwBQYDK2VwMB8xHTAbBgNVBAMMFHZlcmlmaWVyLmV4YW1wbGUuY29tMB4XDTI2MTIxMTE3MzEwMVoXDTM2MTIwODE3MzEwMVowHzEdMBsGA1UEAwwUdmVyaWZpZXIuZXhhbXBsZS5jb20wKjAFBgMrZXADIQD/+eSOmxZBfSzmrqpyCcqxtaBCV5Rz0svui5nBmxzTAKN0MHIwHQYDVR0OBBYEFO2JGWY8H2k6neYYK7y6FiuHw2gqMB8GA1UdIwQYMBaAFO2JGWY8H2k6neYYK7y6FiuHw2gqMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0RBBgwFoIUdmVyaWZpZXIuZXhhbXBsZS5jb20wBQYDK2VwA0EAxtwOfKAEF8yyeIMpkJBhbO7eRBF4/0fIPa+TYtAiGhe1nO3JJ6JwKcCdFO0axuKviSnWZuNEvr4wHgjYHm+yBA=="
}

fn verifier_test_x5c() -> Vec<String> {
    vec![
        verifier_test_leaf_b64().to_string(),
        verifier_test_ca_b64().to_string(),
    ]
}

fn verifier_enabled_config() -> QidConfig {
    use super::protocol::VcVerifierConfig;
    let mut config = minimal_config();
    config.realms.push(RealmConfig {
        client_callback_destinations: Default::default(),
        pairwise_subject_secret: None,
        pairwise_sector_memberships: Default::default(),
        id: "issuer".to_string(),
        issuer: "https://id.example.com/realms/issuer".to_string(),
        display_name: None,
        tenant_id: None,
        clients: Vec::new(),
        protocols: ProtocolConfig::default(),
        authentication: AuthenticationConfig::default(),
        sessions: SessionConfig::default(),
        pep_registrations: PepRegistrationsConfig::default(),
        policy: PolicyConfig::default(),
    });
    config.realms[1].protocols.vc.issuer_key_ref = Some("vc-issuer".to_string());
    config.realms[0].protocols.vc.verifier = VcVerifierConfig {
        enabled: true,
        client_id: Some("x509_san_dns:verifier.example.com".to_string()),
        verifier_key_ref: Some("vc-verifier".to_string()),
        x5c: verifier_test_x5c(),
        issuer_realm_id: Some("issuer".to_string()),
        vct: Some("https://id.example.com/vc/v1/types/qid_identity/v1".to_string()),
        requested_claims: vec!["email".to_string()],
        client_metadata: Some(serde_json::json!({
            "vp_formats_supported": {
                "dc+sd-jwt": {
                    "sd-jwt_alg_values": ["ES256"],
                    "kb-jwt_alg_values": ["ES256"],
                }
            }
        })),
        request_uri_base: Some("https://id.example.com/vc/v1/verifier/request".to_string()),
        response_uri: Some("https://verifier.example.com/direct_post".to_string()),
        session_ttl_seconds: Some(600),
        request_audience: Some("api://qid/vc-verifier-request".to_string()),
        max_presentation_bytes: Some(65_536),
        key_binding_max_age_seconds: Some(300),
        clock_skew_seconds: Some(60),
    };
    config.crypto.keyrings = vec![
        KeyringConfig {
            name: "oidc-primary".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        KeyringConfig {
            name: "vc-verifier".into(),
            realm_id: Some("corp".into()),
            purposes: vec!["other:vc_verifier".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        KeyringConfig {
            name: "vc-issuer".into(),
            realm_id: Some("issuer".into()),
            purposes: vec!["other:vc_issuer".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
    ];
    config
}

mod aauth;
mod ciam;
mod http_public_base;
mod vc;
mod verifier;
