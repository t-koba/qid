use super::*;

#[test]
fn inbound_oidc_provider_conversion_carries_trusted_audiences() {
    let config: qid_core::config::InboundProviderConfig =
        serde_json::from_value(serde_json::json!({
            "id": "partner-oidc",
            "kind": "oidc",
            "issuer": "https://login.partner.example",
            "client_id": "qid-partner-broker",
            "trusted_audiences": ["partner-legacy-audience"]
        }))
        .unwrap();

    // Both OIDC and social callbacks build the verifier's provider through this
    // conversion before passing it to verify_inbound_idp_token.
    let providers = providers_from_config(&[config]);
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].trusted_audiences, ["partner-legacy-audience"]);
}

#[test]
fn inbound_provider_runtime_rejects_audience_trust_for_non_oidc_provider() {
    let mut provider = inbound_providers()
        .into_iter()
        .find(|provider| provider.kind == InboundProviderKind::Saml)
        .expect("test providers include a SAML provider");
    provider.trusted_audiences = vec!["unconsumed-audience".into()];
    let request = HomeRealmDiscoveryRequest {
        idp_hint: Some(provider.id.clone()),
        ..Default::default()
    };
    let error = route_inbound_provider(&[provider], &request).unwrap_err();
    assert_eq!(
        federation_error_code(&error),
        "unsupported_trusted_audiences"
    );
}

#[test]
fn inbound_provider_kind_mapping_matches_config_validation() {
    let known = [
        "oidc",
        "saml",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
        "ldap_ad_bind",
        "ldap",
        "social",
        "kerberos",
        "kerberos_spnego",
    ];
    for kind in known {
        assert!(
            InboundProviderKind::from_kind_str(kind).is_some(),
            "runtime mapping lost known kind {kind}"
        );
        assert!(
            qid_core::config::is_known_inbound_provider_kind(kind),
            "config validation lost known kind {kind}"
        );
    }
    for kind in ["bogus", "", "OIDC"] {
        assert!(
            InboundProviderKind::from_kind_str(kind).is_none(),
            "runtime mapping gained unknown kind {kind}"
        );
        assert!(
            !qid_core::config::is_known_inbound_provider_kind(kind),
            "config validation gained unknown kind {kind}"
        );
    }
}

#[test]
fn inbound_kerberos_provider_conversion_carries_keytab_reference() {
    let config: qid_core::config::InboundProviderConfig =
        serde_json::from_value(serde_json::json!({
            "id": "corp-kerberos",
            "kind": "kerberos_spnego",
            "issuer": "https://idp.example.com",
            "enabled": true,
            "kerberos_spnego": {
                "realm": "CORP.EXAMPLE",
                "service_principal": "HTTP/id.example.com@CORP.EXAMPLE",
                "keytab_path": "/etc/qid/corp.keytab",
                "keytab_max_bytes": 2097152
            }
        }))
        .expect("kerberos provider config must deserialize");

    let providers = providers_from_config(&[config]);
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].kind, InboundProviderKind::KerberosSpnego);
    let kerberos = providers[0]
        .kerberos_spnego
        .as_ref()
        .expect("kerberos settings must survive config conversion");
    assert_eq!(kerberos.realm, "CORP.EXAMPLE");
    assert_eq!(
        kerberos.service_principal,
        "HTTP/id.example.com@CORP.EXAMPLE"
    );
    assert_eq!(kerberos.keytab_path, "/etc/qid/corp.keytab");
    assert_eq!(kerberos.keytab_max_bytes, 2_097_152);
}
