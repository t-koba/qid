use super::*;

fn config_with_kerberos_provider(kind: &str, kerberos: Option<KerberosSpnegoConfig>) -> QidConfig {
    let mut config = config_with_provider_kind(kind);
    let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
    provider.enabled = true;
    provider.kerberos_spnego = kerberos;
    config
}

fn kerberos_spnego_config() -> KerberosSpnegoConfig {
    serde_json::from_value(serde_json::json!({
        "realm": "CORP.EXAMPLE",
        "service_principal": "HTTP/id.example.com@CORP.EXAMPLE",
        "keytab_path": "/etc/qid/corp.keytab"
    }))
    .unwrap()
}

#[test]
fn kerberos_byte_limits_accept_any_positive_value() {
    let mut settings = kerberos_spnego_config();
    assert_eq!(settings.keytab_max_bytes, 1_048_576);
    assert_eq!(settings.negotiate_token_max_bytes, 1_048_576);
    settings.keytab_max_bytes = u64::MAX;
    settings.negotiate_token_max_bytes = u64::MAX;
    config_with_kerberos_provider("kerberos", Some(settings))
        .validate()
        .unwrap();
}
#[test]
fn inbound_kerberos_provider_accepts_keytab_path_reference() {
    for kind in ["kerberos_spnego", "kerberos"] {
        config_with_kerberos_provider(kind, Some(kerberos_spnego_config()))
            .validate()
            .unwrap_or_else(|err| {
                panic!(
                    "enabled inbound Kerberos provider must be accepted: {}",
                    err.message()
                )
            });
    }
}

#[test]
fn inbound_kerberos_provider_rejects_missing_or_blank_settings_at_config_load() {
    let cases = [
        (None, "requires kerberos_spnego configuration"),
        (
            Some(KerberosSpnegoConfig {
                realm: " ".to_string(),
                ..kerberos_spnego_config()
            }),
            "requires a non-empty realm",
        ),
        (
            Some(KerberosSpnegoConfig {
                service_principal: "\t".to_string(),
                ..kerberos_spnego_config()
            }),
            "requires a non-empty service principal",
        ),
        (
            Some(KerberosSpnegoConfig {
                keytab_path: String::new(),
                ..kerberos_spnego_config()
            }),
            "requires a non-empty keytab_path",
        ),
        (
            Some(KerberosSpnegoConfig {
                keytab_max_bytes: 0,
                ..kerberos_spnego_config()
            }),
            "keytab_max_bytes must be positive",
        ),
        (
            Some(KerberosSpnegoConfig {
                negotiate_token_max_bytes: 0,
                ..kerberos_spnego_config()
            }),
            "negotiate_token_max_bytes must be positive",
        ),
    ];
    for (kerberos, expected) in cases {
        let err = config_with_kerberos_provider("kerberos_spnego", kerberos)
            .validate()
            .unwrap_err();
        assert!(
            err.message().contains("inbound Kerberos provider") && err.message().contains(expected),
            "unexpected validation result: {}",
            err.message()
        );
    }
}

#[test]
fn inbound_kerberos_provider_rejects_trusted_audiences() {
    let mut config =
        config_with_kerberos_provider("kerberos_spnego", Some(kerberos_spnego_config()));
    config.realms[0].protocols.federation.inbound_providers[0].trusted_audiences =
        vec!["legacy-audience".to_string()];
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("trusted_audiences only for OIDC ID-token providers"),
        "unexpected validation result: {}",
        err.message()
    );
}

#[test]
fn inbound_kerberos_provider_rejects_inline_key_material() {
    for key_field in ["service_key", "service_key_b64"] {
        let mut kerberos = serde_json::json!({
            "realm": "CORP.EXAMPLE",
            "service_principal": "HTTP/id.example.com@CORP.EXAMPLE",
            "keytab_path": "/etc/qid/corp.keytab",
        });
        kerberos
            .as_object_mut()
            .unwrap()
            .insert(key_field.to_string(), serde_json::json!("placeholder"));
        let result: Result<InboundProviderConfig, _> = serde_json::from_value(serde_json::json!({
            "id": "corp-kerberos",
            "kind": "kerberos_spnego",
            "issuer": "https://idp.example.com",
            "kerberos_spnego": kerberos,
        }));
        assert!(
            result.is_err(),
            "inline key field {key_field} must be rejected by the keytab-reference config"
        );
    }
}
