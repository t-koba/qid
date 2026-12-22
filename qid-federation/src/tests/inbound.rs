use super::*;

#[test]
fn inbound_jwks_ignores_unknown_kty_and_still_verifies_classical_key() {
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("classical").expect("generate ES256");
    let mut classical = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    classical["alg"] = serde_json::json!("ES256");
    let mixed = serde_json::json!({
        "keys": [
            classical,
            {"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq", "pub": "dGVzdA"},
        ],
    });
    // Strict whole-set parse must fail on the AKP entry (documents the break).
    assert!(
        serde_json::from_value::<jsonwebtoken::jwk::JwkSet>(mixed.clone()).is_err(),
        "strict JWKS parse should reject mixed AKP set",
    );

    let now = qid_core::util::now_seconds() as usize;
    let claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
        "email": "user@corp.example",
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("classical".to_string());
    let key = jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign classical token");

    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(mixed),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let verified = verify_inbound_idp_token(
        &token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("classical token verifies despite AKP entry");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Unknown kid still fails closed instead of selecting the AKP entry.
    let mut bad_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    bad_header.kid = Some("pq".to_string());
    let bad_token =
        jsonwebtoken::encode(&bad_header, &claims, &key).expect("sign with unknown kid");
    assert!(
        verify_inbound_idp_token(
            &bad_token,
            &provider,
            "https://login.corp.example",
            "corp-client",
        )
        .is_err(),
        "unknown kid must fail closed",
    );
}

#[test]
fn inbound_idp_token_rejects_hmac_alg_fail_closed() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    let now = qid_core::util::now_seconds() as usize;
    let claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let header = Header::new(Algorithm::HS256);
    let key = EncodingKey::from_secret(b"corp-client-secret-that-must-never-verify");
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign HS token");
    // Provider carries both a code-exchange secret and a JWKS: the header
    // must not be able to reroute verification onto the secret.
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: Some("corp-client-secret-that-must-never-verify".to_string()),
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({"keys": []})),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let err = verify_inbound_idp_token(
        &token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "symmetric_alg_not_allowed");
}

#[test]
fn inbound_idp_token_enforces_explicit_audience_trust() {
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("aud-trust").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let jwks = serde_json::json!({ "keys": [public] });
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");

    fn provider_with_trust(
        jwks: serde_json::Value,
        trusted: Vec<String>,
    ) -> InboundIdentityProvider {
        InboundIdentityProvider {
            id: "corp-oidc".to_string(),
            kind: InboundProviderKind::Oidc,
            issuer: "https://login.corp.example".to_string(),
            enabled: true,
            domains: vec!["corp.example".to_string()],
            social_provider: None,
            jit_provisioning: true,
            account_linking: true,
            client_id: Some("corp-client".to_string()),
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: Some(jwks),
            saml_signing_certificates: Vec::new(),
            trusted_audiences: trusted,
            kerberos_spnego: None,
            claim_mappings: Vec::new(),
        }
    }

    fn sign(aud: serde_json::Value, key: &jsonwebtoken::EncodingKey) -> String {
        let now = qid_core::util::now_seconds() as usize;
        let claims = serde_json::json!({
            "iss": "https://login.corp.example",
            "aud": aud,
            "exp": now + 600,
            "sub": "user-1",
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("aud-trust".to_string());
        jsonwebtoken::encode(&header, &claims, key).expect("sign token")
    }

    // String `aud` equal to the configured client_id verifies.
    let strict = provider_with_trust(jwks.clone(), Vec::new());
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!("corp-client"), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("string client_id audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // One-element array holding only the client_id verifies.
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("single-element client_id array verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Array without the client_id is rejected even though every entry is a string.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["other-app"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "audience_mismatch"
        ),
        "array missing client_id must be rejected, got {}",
        federation_error_code(&err)
    );

    // Array pairing the client_id with an untrusted extra audience is rejected:
    // the expected audience is present, so only the explicit trust policy fails it.
    let err = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_audience");

    // The same array verifies once the extra audience is explicitly trusted.
    let trusting = provider_with_trust(jwks.clone(), vec!["untrusted-extra".to_string()]);
    let verified = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("explicitly trusted extra audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Malformed non-string `aud` members fail closed: jsonwebtoken rejects
    // the token during decoding, or the explicit trust check does.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client", 42]), &encoding),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "invalid_audience"
        ),
        "malformed aud must fail closed, got {}",
        federation_error_code(&err)
    );
}

#[test]
fn inbound_idp_token_rejects_duplicate_payload_members() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("payload-dup").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({ "keys": [public] })),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");
    let now = qid_core::util::now_seconds() as usize;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("payload-dup".to_string());
    let valid_claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let valid_token =
        jsonwebtoken::encode(&header, &valid_claims, &encoding).expect("sign valid token");
    let verified = verify_inbound_idp_token(
        &valid_token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("valid token verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Sign raw payload bytes so the configured key produces a genuinely valid
    // signature over a claims object with duplicate member names.
    let header_segment = valid_token.split('.').next().expect("JWT has a header");
    let sign_payload = |payload: &str| {
        let message = format!(
            "{header_segment}.{}",
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let signature = jsonwebtoken::crypto::sign(
            message.as_bytes(),
            &encoding,
            jsonwebtoken::Algorithm::ES256,
        )
        .expect("sign crafted token");
        format!("{message}.{signature}")
    };

    // jsonwebtoken would keep the last `sub` while another reader of the same
    // bytes could see the first; neither value may authorize the token.
    let duplicate_sub = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","sub":"attacker"}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &duplicate_sub,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");

    let nested_duplicate = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","claims":{{"acr":"loa-1","acr":"loa-3"}}}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &nested_duplicate,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");
}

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

#[test]
fn inbound_broker_rejects_unstable_social_aliases_and_keeps_case_insensitive_routes() {
    for alias in ["", " google", "google ", ".", "..", "%2e"] {
        let mut providers = inbound_providers();
        providers[2].social_provider = Some(alias.to_string());
        let err = route_inbound_provider(
            &providers,
            &HomeRealmDiscoveryRequest {
                idp_hint: Some("partner-saml".to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            federation_error_code(&err),
            "invalid_social_provider",
            "alias {alias:?} must be rejected: {}",
            err.message()
        );
    }

    let mut providers = inbound_providers();
    providers[2].social_provider = None;
    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("partner-saml".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        federation_error_code(&err) == "invalid_social_provider"
            && err.message().contains("requires social_provider"),
        "missing alias must keep its own error: {}",
        err.message()
    );

    let mut providers = inbound_providers();
    providers[2].social_provider = Some("GoOgLe".to_string());
    let route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("gOoGlE".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(route.provider_id, "google-social");
    assert_eq!(route.reason, "social_provider");
}

#[test]
fn inbound_broker_routes_by_signal_or_rejects_invalid_input() {
    use InboundProviderKind::{EntraId, Oidc, Saml, Social};

    fn idp_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            idp_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }
    fn social_hint(provider: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            social_provider: Some(provider.to_string()),
            ..Default::default()
        }
    }
    fn login_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            login_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }

    type Providers = Vec<InboundIdentityProvider>;
    type Setup = fn(&mut Providers);
    fn unchanged(_: &mut Providers) {}
    fn duplicate_domain(providers: &mut Providers) {
        let base = providers[0].clone();
        providers.push(InboundIdentityProvider {
            id: "corp-entra".to_string(),
            kind: EntraId,
            issuer: "https://login.microsoftonline.com/corp/v2.0".to_string(),
            domains: vec!["corp.example".to_string()],
            ..base
        });
    }
    fn second_social(providers: &mut Providers) {
        let mut second = providers[2].clone();
        second.id = "google-social-2".to_string();
        second.social_provider = Some("GOOGLE".to_string());
        providers.push(second);
    }
    fn unstable_id(providers: &mut Providers) {
        providers[0].id = "%2E%2e".to_string();
    }

    type Expected = Result<(&'static str, InboundProviderKind, &'static str), &'static str>;
    #[rustfmt::skip]
    let cases: [(Setup, HomeRealmDiscoveryRequest, Expected); 10] = [
        // idp hint selects the exact provider
        (unchanged, idp_hint("partner-saml"), Ok(("partner-saml", Saml, "idp_hint"))),
        // idp hint keeps exact selection beside a case-insensitive social alias
        (second_social, idp_hint("google-social-2"), Ok(("google-social-2", Social, "idp_hint"))),
        // idp hint is byte-exact: surrounding whitespace is not trimmed
        (unchanged, idp_hint(" partner-saml"), Err("unknown_idp_hint")),
        (unchanged, idp_hint("partner-saml "), Err("unknown_idp_hint")),
        // social hints match case-insensitively and must be unique
        (unchanged, social_hint("Google"), Ok(("google-social", Social, "social_provider"))),
        (unchanged, social_hint("github"), Err("unknown_social_provider")),
        (second_social, social_hint("Google"), Err("ambiguous_social_provider")),
        // login hints route by domain, which must be unambiguous
        (unchanged, login_hint("alice@corp.example"), Ok(("corp-oidc", Oidc, "domain_discovery"))),
        (duplicate_domain, login_hint("alice@corp.example"), Err("duplicate_domain")),
        // provider ids must be canonical and callback-safe
        (unstable_id, idp_hint("partner-saml"), Err("invalid_provider")),
    ];

    for (index, (setup, request, expected)) in cases.into_iter().enumerate() {
        let mut providers = inbound_providers();
        setup(&mut providers);
        let actual = route_inbound_provider(&providers, &request)
            .map(|route| (route.provider_id, route.provider_kind, route.reason))
            .map_err(|error| federation_error_code(&error).to_string());
        let expected = expected
            .map(|(id, kind, reason)| (id.to_string(), kind, reason.to_string()))
            .map_err(str::to_string);
        assert_eq!(actual, expected, "case {index}");
    }
}

#[test]
fn inbound_login_plan_normalizes_claims_and_uses_jit_or_account_linking() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            (
                "groups".to_string(),
                serde_json::json!(["engineering", "admins"]),
            ),
        ]),
    };

    let plan = plan_inbound_login(
        &providers,
        &HomeRealmDiscoveryRequest {
            domain: Some("corp.example".to_string()),
            ..Default::default()
        },
        &external,
        &[],
    )
    .unwrap();

    assert_eq!(plan.route.provider_id, "corp-oidc");
    assert!(plan.create_subject);
    assert_eq!(plan.linked_subject, None);
    assert_eq!(
        plan.normalized_claims["email"],
        serde_json::Value::String("alice@corp.example".to_string())
    );
    assert_eq!(plan.normalized_claims["provider_id"], "corp-oidc");
}

#[test]
fn inbound_login_plan_requires_existing_link_when_jit_is_disabled() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://idp.partner.example/metadata".to_string(),
        subject: "partner-bob".to_string(),
        claims: BTreeMap::from([(
            "NameID".to_string(),
            serde_json::Value::String("partner-bob".to_string()),
        )]),
    };
    let request = HomeRealmDiscoveryRequest {
        domain: Some("partner.example".to_string()),
        ..Default::default()
    };

    let err = plan_inbound_login(&providers, &request, &external, &[]).unwrap_err();
    assert_eq!(federation_error_code(&err), "jit_disabled");

    let plan = plan_inbound_login(
        &providers,
        &request,
        &external,
        &[BrokerAccountLink {
            provider_id: "partner-saml".to_string(),
            external_subject: "partner-bob".to_string(),
            local_subject: "user-bob".to_string(),
        }],
    )
    .unwrap();

    assert!(!plan.create_subject);
    assert_eq!(plan.linked_subject.as_deref(), Some("user-bob"));
    assert_eq!(plan.normalized_claims["name_id"], "partner-bob");
}

#[test]
fn inbound_login_plan_fails_closed_on_issuer_or_required_claim_mismatch() {
    let providers = inbound_providers();
    let request = HomeRealmDiscoveryRequest {
        domain: Some("corp.example".to_string()),
        ..Default::default()
    };
    let external = |issuer: &str| ExternalIdentityClaims {
        issuer: issuer.to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::new(),
    };
    for (issuer, expected) in [
        ("https://evil.example", "issuer_mismatch"),
        ("https://login.corp.example", "required_claim_missing"),
    ] {
        let err = plan_inbound_login(&providers, &request, &external(issuer), &[]).unwrap_err();
        assert_eq!(federation_error_code(&err), expected);
    }
}
