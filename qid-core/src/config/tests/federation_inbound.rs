use super::super::*;
use super::{minimal_config, temp_config_path};

#[test]
fn federation_transaction_ttl_defaults_to_a_positive_policy() {
    let config = minimal_config();
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .transaction_ttl_seconds,
        DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS
    );
    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.transaction_ttl_seconds,
        DEFAULT_FEDERATION_TRANSACTION_TTL_SECONDS
    );

    let mut invalid = config;
    invalid.realms[0]
        .protocols
        .federation
        .transaction_ttl_seconds = 0;
    assert!(invalid.validate().is_err());
}

#[test]
fn federation_jwks_fetch_defaults_match_documented_policy() {
    let config = minimal_config();
    let fetch = &config.realms[0].protocols.federation.jwks_fetch;
    assert_eq!(
        fetch.timeout_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_TIMEOUT_SECONDS
    );
    assert_eq!(
        fetch.timeout_seconds, 30,
        "documented jwks_fetch timeout default is 30 seconds"
    );
    assert_eq!(
        fetch.max_response_bytes,
        DEFAULT_FEDERATION_JWKS_FETCH_MAX_RESPONSE_BYTES
    );
    assert_eq!(
        fetch.max_response_bytes, 1_048_576,
        "documented jwks_fetch response bound is 1 MiB"
    );
    assert_eq!(
        fetch.cache_ttl_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_CACHE_TTL_SECONDS
    );
    assert_eq!(
        fetch.cache_ttl_seconds, 300,
        "documented jwks_fetch cache TTL default is 300 seconds"
    );
    assert_eq!(
        fetch.refresh_cooldown_seconds,
        DEFAULT_FEDERATION_JWKS_FETCH_REFRESH_COOLDOWN_SECONDS
    );
    assert_eq!(
        fetch.refresh_cooldown_seconds, 30,
        "documented jwks_fetch refresh cooldown default is 30 seconds"
    );

    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(parsed.jwks_fetch, FederationJwksFetchConfig::default());
}

#[test]
fn federation_jwks_fetch_rejects_invalid_values() {
    for (mutate, expected) in [
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.timeout_seconds = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "timeout_seconds must be positive",
        ),
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.max_response_bytes = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "max_response_bytes must be positive",
        ),
        (
            (Box::new(|fetch: &mut FederationJwksFetchConfig| fetch.refresh_cooldown_seconds = 0)
                as Box<dyn Fn(&mut FederationJwksFetchConfig)>),
            "refresh_cooldown_seconds must be greater than zero",
        ),
    ] {
        let mut config = minimal_config();
        mutate(&mut config.realms[0].protocols.federation.jwks_fetch);
        let message = config.validate().unwrap_err().message().to_string();
        assert!(
            message.contains(expected),
            "unexpected validation result: {message}"
        );
    }

    // Zero TTL disables caching and stays valid; boundary values stay valid.
    let mut valid = minimal_config();
    valid.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .cache_ttl_seconds = 0;
    valid.validate().expect("zero cache TTL disables caching");
    let mut boundary = minimal_config();
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .timeout_seconds = 61;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .max_response_bytes = 16 * 1024 * 1024 + 1;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .cache_ttl_seconds = 86401;
    boundary.realms[0]
        .protocols
        .federation
        .jwks_fetch
        .refresh_cooldown_seconds = 600;
    boundary
        .validate()
        .expect("operator-selected cooldowns longer than five minutes are accepted");

    // Unknown keys stay rejected.
    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"jwks_fetch": {"unknown_key": true}})
        )
        .is_err()
    );
}

#[test]
fn federation_trust_chain_depth_accepts_any_positive_bound() {
    let mut config = minimal_config();
    assert_eq!(config.server.trust_chain_max_depth, 5);
    let err = serde_json::from_str::<FederationProtocolConfig>(r#"{"trust_chain_max_depth":2}"#)
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("unknown field `trust_chain_max_depth`")
    );
    let parsed: ServerConfig = serde_json::from_str(
        r#"{"listen":"127.0.0.1:8080","public_base_url":"https://id.example.com"}"#,
    )
    .unwrap();
    assert_eq!(parsed.trust_chain_max_depth, 5);
    config.validate().unwrap();
    config.server.trust_chain_max_depth = 0;
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("trust_chain_max_depth must be positive")
    );
    config.server.trust_chain_max_depth = u64::MAX;
    config.validate().unwrap();
}

#[test]
fn federation_provider_response_max_bytes_defaults_and_rejects_invalid_values() {
    let config = minimal_config();
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
        DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES
    );
    assert_eq!(
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes,
        1_048_576,
        "documented federation provider response bound is 1 MiB"
    );
    let parsed: FederationProtocolConfig = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.provider_response_max_bytes,
        DEFAULT_FEDERATION_PROVIDER_RESPONSE_MAX_BYTES
    );

    let mut invalid = minimal_config();
    invalid.realms[0]
        .protocols
        .federation
        .provider_response_max_bytes = 0;
    let message = invalid.validate().unwrap_err().message().to_string();
    assert!(
        message.contains("provider_response_max_bytes must be positive"),
        "unexpected validation result: {message}"
    );

    // Any positive bound is operator policy: the streaming reader enforces
    // exactly what is configured, so values above the old 16 MiB ceiling
    // stay valid.
    for valid in [16 * 1024 * 1024, 64 * 1024 * 1024, u64::MAX] {
        let mut config = minimal_config();
        config.realms[0]
            .protocols
            .federation
            .provider_response_max_bytes = valid;
        config
            .validate()
            .expect("operator-selected provider response bounds stay valid");
    }

    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"provider_response_max_bytes": "large"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<FederationProtocolConfig>(
            serde_json::json!({"unknown_key": true})
        )
        .is_err()
    );
}

#[test]
fn inbound_provider_authorization_response_iss_parameter_defaults_false_and_deserializes_true() {
    let defaults: InboundProviderConfig = serde_json::from_value(serde_json::json!({
        "id": "default-oidc",
        "kind": "oidc",
        "issuer": "https://login.partner.example"
    }))
    .unwrap();
    assert!(!defaults.authorization_response_iss_parameter_supported);

    let supporting: InboundProviderConfig = serde_json::from_value(serde_json::json!({
        "id": "rfc9207-oidc",
        "kind": "oidc",
        "issuer": "https://login.partner.example",
        "authorization_response_iss_parameter_supported": true
    }))
    .unwrap();
    assert!(supporting.authorization_response_iss_parameter_supported);
}

#[test]
fn inbound_oidc_trusted_audiences_are_defaulted_and_validated() {
    let mut config = minimal_config();
    config.realms[0].protocols.federation.enabled = true;
    let defaults: InboundProviderConfig = serde_json::from_value(serde_json::json!({
        "id": "default-oidc",
        "kind": "oidc",
        "issuer": "https://login.partner.example"
    }))
    .unwrap();
    assert!(defaults.trusted_audiences.is_empty());

    let provider: InboundProviderConfig = serde_json::from_value(serde_json::json!({
        "id": "partner-oidc",
        "kind": "oidc",
        "issuer": "https://login.partner.example",
        "enabled": true,
        "client_id": "qid-partner-broker",
        "trusted_audiences": ["partner-legacy-audience"]
    }))
    .unwrap();
    assert_eq!(
        provider.trusted_audiences,
        vec!["partner-legacy-audience".to_string()]
    );
    config.realms[0]
        .protocols
        .federation
        .inbound_providers
        .push(provider);
    config.validate().unwrap();

    let mut omitted = config.clone();
    omitted.realms[0].protocols.federation.inbound_providers[0]
        .trusted_audiences
        .clear();
    assert!(omitted.validate().is_ok());

    let mut empty = config.clone();
    empty.realms[0].protocols.federation.inbound_providers[0].trusted_audiences = vec!["  ".into()];
    assert!(empty.validate().is_err());

    let mut duplicate = config.clone();
    duplicate.realms[0].protocols.federation.inbound_providers[0].trusted_audiences =
        vec!["legacy".into(), "legacy".into()];
    assert!(duplicate.validate().is_err());

    let mut unsupported = config;
    unsupported.realms[0].protocols.federation.inbound_providers[0].kind = "saml".into();
    unsupported.realms[0].protocols.federation.inbound_providers[0].enabled = false;
    assert!(unsupported.validate().is_err());
}

pub(super) fn config_with_provider_kind(kind: &str) -> QidConfig {
    let mut config = minimal_config();
    config.realms[0].protocols.federation.inbound_providers = vec![InboundProviderConfig {
        id: "provider".to_string(),
        kind: kind.to_string(),
        issuer: "https://idp.example.com".to_string(),
        authorization_response_iss_parameter_supported: false,
        enabled: false,
        domains: Vec::new(),
        social_provider: None,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jit_provisioning: false,
        account_linking: false,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }];
    config
}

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
fn inbound_provider_unknown_kind_is_rejected_at_config_load() {
    for kind in [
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
    ] {
        config_with_provider_kind(kind)
            .validate()
            .unwrap_or_else(|err| {
                panic!(
                    "known inbound provider kind {kind} must be accepted: {}",
                    err.message()
                )
            });
    }

    for kind in ["bogus", ""] {
        let err = config_with_provider_kind(kind).validate().unwrap_err();
        assert!(
            err.message().contains("unknown kind"),
            "unexpected validation result for kind {kind}: {}",
            err.message()
        );
    }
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

#[test]
fn inbound_provider_issuer_uniqueness_matches_kinds_case_insensitively() {
    let config = config_with_two_inbound_providers("OIDC", "Social");
    let providers = &config.realms[0].protocols.federation.inbound_providers;
    validate_inbound_provider_issuer_uniqueness("corp", providers)
        .unwrap_or_else(|err| panic!("unconfigured endpoints must match: {}", err.message()));

    let mut conflict = providers.clone();
    conflict[1].token_url = Some("https://other.example.com/token".to_string());
    let message = validate_inbound_provider_issuer_uniqueness("corp", &conflict)
        .unwrap_err()
        .message()
        .to_string();
    assert!(
        message.contains("registration-a") && message.contains("registration-b"),
        "case-insensitive kinds must still be checked: {message}"
    );
}

fn config_with_two_inbound_providers(first_kind: &str, second_kind: &str) -> QidConfig {
    let mut config = config_with_provider_kind(first_kind);
    let providers = &mut config.realms[0].protocols.federation.inbound_providers;
    providers[0].id = "registration-a".to_string();
    providers[0].enabled = true;
    let mut second = providers[0].clone();
    second.id = "registration-b".to_string();
    second.kind = second_kind.to_string();
    providers.push(second);
    config
}

#[test]
fn inbound_providers_sharing_issuer_with_different_upstream_endpoints_are_rejected() {
    for (first_kind, second_kind) in [
        ("oidc", "oidc"),
        ("oidc", "social"),
        ("social", "oidc"),
        ("oidc", "entra_id"),
        ("google_workspace", "okta"),
        ("entra_id", "entra"),
        ("entra_id", "azure_ad"),
        ("entra_id", "google"),
        ("google_workspace", "google"),
    ] {
        let mut config = config_with_two_inbound_providers(first_kind, second_kind);
        for provider in &mut config.realms[0].protocols.federation.inbound_providers {
            provider.token_url = Some("https://idp.example.com/token".to_string());
            provider.userinfo_url = Some("https://idp.example.com/userinfo".to_string());
            provider.jwks_uri = Some("https://idp.example.com/jwks".to_string());
            provider.jwks = Some(serde_json::json!({"keys": [{"kty": "RSA"}]}));
        }
        for case in 0..5 {
            let mut conflict = config.clone();
            let second = &mut conflict.realms[0].protocols.federation.inbound_providers[1];
            match case {
                0 => second.token_url = Some("https://idp.example.com/token-v2".to_string()),
                1 => second.userinfo_url = Some("https://idp.example.com/userinfo-v2".to_string()),
                2 => second.jwks_uri = Some("https://idp.example.com/jwks-v2".to_string()),
                3 => second.jwks_uri = None,
                4 => second.token_url = None,
                _ => unreachable!(),
            }
            let message = conflict.validate().unwrap_err().message().to_string();
            assert!(
                message.contains("realm corp")
                    && message.contains("registration-a")
                    && message.contains("registration-b")
                    && message.contains("https://idp.example.com")
                    && message.contains("different upstream endpoints"),
                "unexpected validation result for {first_kind}/{second_kind} case {case}: {message}"
            );
        }
    }
}

#[test]
fn inbound_providers_sharing_issuer_and_upstream_endpoints_allow_multiple_registrations() {
    for kind in [
        "oidc",
        "social",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
    ] {
        let mut config = config_with_two_inbound_providers(kind, kind);
        let providers = &mut config.realms[0].protocols.federation.inbound_providers;
        for (index, provider) in providers.iter_mut().enumerate() {
            provider.client_id = Some(format!("client-{index}"));
            provider.client_secret = Some(format!("secret-{index}"));
            provider.domains = vec![format!("app{index}.example.com")];
            provider.token_url = Some("https://idp.example.com/token".to_string());
            provider.userinfo_url = Some("https://idp.example.com/userinfo".to_string());
            provider.jwks_uri = Some("https://idp.example.com/jwks".to_string());
        }
        let first_keys = serde_json::json!({
            "keys": [
                {"kty": "RSA", "kid": "key-a"},
                {"kty": "EC", "kid": "key-b"}
            ]
        });
        let reordered_keys = serde_json::json!({
            "keys": [
                {"kid": "key-b", "kty": "EC"},
                {"kid": "key-a", "kty": "RSA"}
            ]
        });
        providers[0].jwks = Some(first_keys);
        providers[1].jwks = Some(reordered_keys);
        providers[1].social_provider = Some("google".to_string());
        config.validate().unwrap_or_else(|err| {
            panic!(
                "multiple registrations at one upstream must be accepted: {}",
                err.message()
            )
        });
    }
}

#[test]
fn disabled_inbound_provider_is_exempt_from_issuer_endpoint_uniqueness() {
    let mut config = config_with_two_inbound_providers("oidc", "social");
    let providers = &mut config.realms[0].protocols.federation.inbound_providers;
    providers[0].token_url = Some("https://idp.example.com/token".to_string());
    providers[1].enabled = false;
    providers[1].token_url = Some("https://other.example.com/token".to_string());
    config
        .validate()
        .unwrap_or_else(|err| panic!("disabled provider must not conflict: {}", err.message()));

    config.realms[0].protocols.federation.inbound_providers[1].enabled = true;
    let message = config.validate().unwrap_err().message().to_string();
    assert!(
        message.contains("different upstream endpoints"),
        "enabled provider must conflict: {message}"
    );
}

#[test]
fn enabled_social_providers_allow_shared_aliases() {
    for (first_alias, second_alias) in [("Google", "google"), ("google", "google")] {
        let mut config = config_with_two_inbound_providers("social", "social");
        let providers = &mut config.realms[0].protocols.federation.inbound_providers;
        providers[0].social_provider = Some(first_alias.to_string());
        providers[1].social_provider = Some(second_alias.to_string());
        config.validate().unwrap_or_else(|err| {
            panic!(
                "aliases {first_alias}/{second_alias} may share a callback path: {}",
                err.message()
            )
        });
    }
}

#[test]
fn inbound_provider_issuer_uniqueness_ignores_non_front_channel_kinds() {
    for kind in ["saml", "ldap"] {
        let mut config = config_with_two_inbound_providers(kind, kind);
        for provider in &mut config.realms[0].protocols.federation.inbound_providers {
            provider.saml_signing_certificates = vec!["dummy-certificate".to_string()];
            provider.token_url = Some("https://idp.example.com/token".to_string());
        }
        config.realms[0].protocols.federation.inbound_providers[1].token_url =
            Some("https://idp.example.com/token-v2".to_string());
        config.validate().unwrap_or_else(|err| {
            panic!(
                "{kind} providers are outside RFC 9207 front-channel validation: {}",
                err.message()
            )
        });
    }
}

#[test]
fn front_channel_inbound_provider_accepts_https_issuer_with_path() {
    for kind in [
        "oidc",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
        "social",
    ] {
        let mut config = config_with_provider_kind(kind);
        let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
        provider.enabled = true;
        provider.issuer = "https://login.example.com/realms/partner".to_string();
        config.validate().unwrap_or_else(|err| {
            panic!(
                "front-channel provider {kind} must accept an HTTPS issuer with a path: {}",
                err.message()
            )
        });
    }
}

#[test]
fn front_channel_inbound_provider_accepts_uppercase_https_scheme() {
    let mut config = config_with_provider_kind("oidc");
    let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
    provider.enabled = true;
    provider.issuer = "HTTPS://login.example.com/realms/partner".to_string();
    config
        .validate()
        .unwrap_or_else(|err| panic!("scheme names are case-insensitive: {}", err.message()));
}

#[test]
fn front_channel_inbound_provider_rejects_unsafe_issuer_syntax() {
    for issuer in [
        "http://login.example.com/realms/partner",
        "not-a-valid-url",
        "https://:443/path",
        "https://login.example.com/realms/partner?tenant=corp",
        "https://login.example.com/realms/partner#section",
        "https://user@login.example.com/realms/partner",
        "https://user:password@login.example.com/realms/partner",
        "https://login.example.com/realms/part ner",
        "https://login.example.com/realms/part\tner",
        "https:login.example.com/realms/partner",
        "https://login.example.com/realms/part<ner>",
        "https://@login.example.com/realms/partner",
        "https://:@login.example.com/realms/partner",
        "https://login.example.com:/realms/partner",
        "https://login.example.com/a/../issuer",
        "https://login.example.com/realms/partner/%2e%2e/x",
        "https://login.example.com/realms/partner%",
        "https://login.example.com/realms/partner%2",
        "https://login.example.com/realms/part%2Gner",
    ] {
        let mut config = config_with_provider_kind("oidc");
        let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
        provider.enabled = true;
        provider.issuer = issuer.to_string();
        let message = config.validate().unwrap_err().message().to_string();
        assert!(
            message.contains("realm corp inbound provider provider")
                && message.contains("issuer must be an exact ASCII HTTPS URL")
                && message.contains("well-formed percent escapes")
                && message.contains("no dot-path segments"),
            "issuer {issuer} must be rejected with a realm/provider-specific message: {message}"
        );
    }
}

#[test]
fn front_channel_inbound_provider_accepts_valid_percent_escapes() {
    let mut config = config_with_provider_kind("oidc");
    let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
    provider.enabled = true;
    provider.issuer = "https://login.example.com/realms/part%20ner".to_string();
    config
        .validate()
        .unwrap_or_else(|err| panic!("valid percent escape must be preserved: {}", err.message()));
}

#[test]
fn disabled_and_non_front_channel_providers_are_exempt_from_issuer_syntax() {
    let mut config = config_with_provider_kind("oidc");
    config.realms[0].protocols.federation.inbound_providers[0].issuer =
        "not-a-valid-url".to_string();
    config
        .validate()
        .unwrap_or_else(|err| panic!("disabled provider must be exempt: {}", err.message()));

    let mut config = config_with_provider_kind("saml");
    let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
    provider.enabled = true;
    provider.issuer = "not-a-valid-url".to_string();
    provider.saml_signing_certificates = vec!["dummy-certificate".to_string()];
    config
        .validate()
        .unwrap_or_else(|err| panic!("SAML provider must be exempt: {}", err.message()));
}

#[test]
fn inbound_provider_ids_must_be_exact_and_callback_safe() {
    for id in ["", " partner", "partner ", ".", "..", "%2e", "%2E%2e"] {
        let mut config = config_with_provider_kind("oidc");
        config.realms[0].protocols.federation.inbound_providers[0].id = id.to_string();
        let message = config.validate().unwrap_err().message().to_string();
        assert!(
            message.contains("realm corp inbound provider")
                && message.contains("canonical provider ids must be exact and callback-safe"),
            "id {id:?} must be rejected with a realm/provider-specific message: {message}"
        );
    }

    for id in ["partner.v2", "partner-1"] {
        let mut config = config_with_provider_kind("oidc");
        config.realms[0].protocols.federation.inbound_providers[0].id = id.to_string();
        config
            .validate()
            .unwrap_or_else(|err| panic!("canonical id {id} must be accepted: {}", err.message()));
    }
}

#[test]
fn enabled_social_provider_aliases_must_be_exact_and_callback_safe() {
    for alias in ["", " google", "google ", ".", "..", "%2e"] {
        let mut config = config_with_provider_kind("social");
        let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
        provider.enabled = true;
        provider.social_provider = Some(alias.to_string());
        let message = config.validate().unwrap_err().message();
        assert!(
            message.contains("realm corp inbound provider provider")
                && message.contains("social_provider alias must be exact and callback-safe"),
            "alias {alias:?} must be rejected with a realm/provider-specific message: {message}"
        );
    }

    let mut config = config_with_provider_kind("social");
    let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
    provider.enabled = true;
    provider.social_provider = Some("Google".to_string());
    config
        .validate()
        .unwrap_or_else(|err| panic!("mixed-case alias must be accepted: {}", err.message()));

    for (kind, enabled) in [("social", false), ("oidc", true)] {
        let mut config = config_with_provider_kind(kind);
        let provider = &mut config.realms[0].protocols.federation.inbound_providers[0];
        provider.enabled = enabled;
        provider.social_provider = Some("..".to_string());
        config.validate().unwrap_or_else(|err| {
            panic!(
                "{kind} provider with enabled={enabled} is exempt: {}",
                err.message()
            )
        });
    }
}

#[test]
fn pairwise_subject_secret_requires_32_bytes_and_redacts_debug() {
    let mut config = minimal_config();
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new("too-short"));
    let message = config.validate().unwrap_err().message();
    assert!(
        message.contains("realm corp")
            && message.contains("pairwise_subject_secret")
            && message.contains("32 bytes")
            && !message.contains("too-short"),
        "validation must name the realm and field without the secret: {message}"
    );

    let secret = "0123456789abcdef0123456789abcdef";
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(secret));
    config.validate().expect("32-byte secret is valid");
    let debug = format!("{:?}", config.realms[0]);
    assert!(!debug.contains(secret));
    assert!(debug.contains("redacted"));
}

#[test]
fn pairwise_config_files_accept_explicit_sharing_and_default_to_unset() {
    let secret = "0123456789abcdef0123456789abcdef";
    let path = temp_config_path("pairwise.yaml");
    std::fs::write(
        &path,
        format!(
            r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
    pairwise_subject_secret: "{secret}"
    pairwise_sector_memberships:
      cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA: shared.example.com
      cl_01JBBBBBBBBBBBBBBBBBBBBBBBBB: shared.example.com
"#
        ),
    )
    .expect("write config with pairwise secret");
    let parsed = QidConfig::from_file(path.to_str().unwrap()).expect("parse pairwise secret");
    assert_eq!(
        parsed.realms[0]
            .pairwise_subject_secret
            .as_ref()
            .expect("configured secret")
            .as_bytes(),
        secret.as_bytes()
    );

    assert_eq!(
        parsed.realms[0].pairwise_sector_memberships,
        HashMap::from([
            (
                "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                "shared.example.com".into()
            ),
            (
                "cl_01JBBBBBBBBBBBBBBBBBBBBBBBBB".into(),
                "shared.example.com".into()
            ),
        ])
    );

    std::fs::write(
        &path,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#,
    )
    .expect("write config without pairwise secret");
    let parsed = QidConfig::from_file(path.to_str().unwrap()).expect("parse config without secret");
    assert!(parsed.realms[0].pairwise_subject_secret.is_none());
    assert!(parsed.realms[0].pairwise_sector_memberships.is_empty());
}

#[test]
fn pairwise_sector_memberships_reject_invalid_client_record_ids_and_noncanonical_hosts() {
    let mut config = minimal_config();
    for (record_id, host, diagnostic) in [
        ("", "rp.example.com", "invalid client record ID"),
        (" cl_01JAAAA", "rp.example.com", "invalid client record ID"),
        (
            "cl_01J\u{2003}AAAA",
            "rp.example.com",
            "invalid client record ID",
        ),
        (
            "cl_01J\u{7f}AAAA",
            "rp.example.com",
            "invalid client record ID",
        ),
        ("cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA", "", "canonical host"),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "https://rp.example.com",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rp.example.com/callback",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "rp.example.com:443",
            "canonical host",
        ),
        (
            "cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA",
            "RP.example.com",
            "canonical host",
        ),
        ("cl_01JAAAAAAAAAAAAAAAAAAAAAAAAA", "127.1", "canonical host"),
    ] {
        config.realms[0].pairwise_sector_memberships =
            HashMap::from([(record_id.into(), host.into())]);
        let error = config.validate().unwrap_err();
        assert!(
            matches!(error, QidError::Config { message }
            if message.contains("pairwise_sector_memberships") && message.contains(diagnostic)),
            "expected rejection of {record_id:?} -> {host:?}"
        );
    }
}

#[test]
fn saml_persistent_nameid_samples_have_pairwise_secrets() {
    const PERSISTENT_NAMEID: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let samples = [
        "config/usecases/04-federation-and-sso/saml-idp-service-provider.yaml",
        "config/usecases/04-federation-and-sso/saml-to-oidc-migration.yaml",
        "config/usecases/05-lifecycle-and-provisioning/enterprise-workforce-suite.yaml",
    ];

    for sample in samples {
        let path = root.join(sample);
        let config = QidConfig::from_file(path.to_str().expect("sample path is UTF-8"))
            .unwrap_or_else(|err| panic!("{sample} must load: {err}"));
        let mut realms_checked = 0;
        for realm in &config.realms {
            let persistent = realm.protocols.saml.service_providers.iter().any(|sp| {
                sp.name_id_formats
                    .iter()
                    .any(|format| format == PERSISTENT_NAMEID)
            });
            if !persistent {
                continue;
            }
            realms_checked += 1;
            let secret = realm
                .pairwise_subject_secret
                .as_ref()
                .unwrap_or_else(|| panic!("{sample}: realm {} needs a pairwise secret", realm.id));
            assert!(
                secret.as_bytes().len() >= PAIRWISE_SUBJECT_SECRET_MIN_BYTES,
                "{sample}: realm {} needs a secret of at least {PAIRWISE_SUBJECT_SECRET_MIN_BYTES} bytes",
                realm.id
            );
        }
        assert!(realms_checked > 0, "{sample}: no persistent NameID SP");
    }
}
