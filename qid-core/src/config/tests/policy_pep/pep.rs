use super::super::*;
use super::pep_capability;

#[test]
fn pep_registration_requires_explicit_audience() {
    let mut config = minimal_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: None,
        capabilities: Vec::new(),
        assertion: ProxyAssertionConfig::default(),
        decision: PepDecisionConfig::default(),
        auth: PepRegistrationAuthConfig::default(),
    }];

    let err = config.validate().unwrap_err();
    assert!(err.message().contains("must declare audience"));
}

#[test]
fn a_realm_that_disables_its_pep_registrations_serves_none_of_them() {
    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: Vec::new(),
        assertion: ProxyAssertionConfig::default(),
        decision: PepDecisionConfig::default(),
        auth: PepRegistrationAuthConfig::default(),
    }];

    assert!(
        config.realms[0].pep_registrations.served().is_empty(),
        "a realm that disables its registrations serves none of them"
    );

    config.realms[0].pep_registrations.enabled = true;
    assert_eq!(config.realms[0].pep_registrations.served().len(), 1);
}

#[test]
fn deployment_profiles_enforce_required_capabilities() {
    assert_eq!(
        serde_json::from_value::<DeploymentProfile>(serde_json::json!("edge-pep")).unwrap(),
        DeploymentProfile::EdgePep
    );
    let mut pep_config = minimal_config();
    pep_config.profile = DeploymentProfile::EdgePep;
    pep_config.server.http_message_signatures.enabled = true;
    pep_config.server.http_message_signatures.shared_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    let err = pep_config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("requires at least one PEP registration")
    );
    pep_config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: Vec::new(),
        assertion: ProxyAssertionConfig::default(),
        decision: PepDecisionConfig::default(),
        auth: PepRegistrationAuthConfig::default(),
    }];
    let err = pep_config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("requires at least one PEP registration")
    );

    pep_config.realms[0].pep_registrations.enabled = true;
    pep_config.realms[0].protocols.oauth.mtls = ProtocolFeatureConfig::enabled();
    pep_config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
        capabilities: vec![
            pep_capability("challenge"),
            pep_capability("inject_headers"),
            pep_capability("local_response"),
            pep_capability("override_upstream"),
            pep_capability("cache_bypass"),
            pep_capability("mirror_upstreams"),
            pep_capability("force_inspect"),
            pep_capability("force_tunnel"),
            pep_capability("rate_limit"),
            pep_capability("rate_limit_profile"),
            pep_capability("policy_tags"),
        ],
        assertion: ProxyAssertionConfig::default(),
        decision: PepDecisionConfig::default(),
        auth: PepRegistrationAuthConfig::default(),
    }];
    pep_config.validate().unwrap();

    pep_config.realms[0].pep_registrations.registrations[0]
        .decision
        .fail_policy = "allow".to_string();
    let err = pep_config.validate().unwrap_err();
    assert!(
        err.message().contains("requires fail_policy=deny"),
        "edge-pep stays deny-only: {}",
        err.message()
    );

    let mut fapi_config = minimal_config();
    fapi_config.profile = DeploymentProfile::Fapi;
    let err = fapi_config.validate().unwrap_err();
    assert!(err.message().contains("HTTP Message Signatures"));

    fapi_config.server.http_message_signatures.enabled = true;
    fapi_config.server.http_message_signatures.shared_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    assert!(fapi_config.validate().is_err());

    let oauth = &mut fapi_config.realms[0].protocols.oauth;
    oauth.par.enabled = true;
    oauth.require_pushed_authorization_requests = true;
    oauth.rar = ProtocolFeatureConfig::enabled();
    oauth.dpop.enabled = true;
    oauth.mtls = ProtocolFeatureConfig::enabled();
    oauth.private_key_jwt = ProtocolFeatureConfig::enabled();
    oauth.jarm = ProtocolFeatureConfig::enabled();
    oauth.introspection.jwt_response = true;
    oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://payments".to_string(),
        resources: vec!["https://api.example.com/payments".to_string()],
        scopes: vec!["payments".to_string()],
        introspection_client_ids: vec!["payments-gateway".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: true,
        high_risk: true,
    }];
    fapi_config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object = true;
    fapi_config.validate().unwrap();

    let mut ciam_config = minimal_config();
    ciam_config.profile = DeploymentProfile::Ciam;
    ciam_config.realms[0].authentication.passkeys.enabled = true;
    ciam_config.realms[0].protocols.fedcm.enabled = true;
    ciam_config.realms[0].protocols.ciam.consent = true;
    ciam_config.realms[0].protocols.ciam.progressive_profile = true;
    ciam_config.realms[0].protocols.ciam.identity_proofing = true;
    ciam_config.realms[0].protocols.ciam.privacy_dashboard = true;
    ciam_config.realms[0].protocols.federation.enabled = true;
    ciam_config.realms[0].protocols.federation.inbound_providers = vec![InboundProviderConfig {
        id: "google".to_string(),
        kind: "social".to_string(),
        issuer: "https://accounts.google.com".to_string(),
        authorization_response_iss_parameter_supported: false,
        enabled: true,
        domains: vec!["shop.example.com".to_string()],
        social_provider: Some("google".to_string()),
        client_id: Some("google-client-id".to_string()),
        client_secret: Some("secret://qid/social/google".to_string()),
        token_url: Some("https://oauth2.googleapis.com/token".to_string()),
        userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo".to_string()),
        jit_provisioning: true,
        account_linking: true,
        claim_mappings: Vec::new(),
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
    }];
    assert!(ciam_config.realms[0].has_ciam_compatible_inbound_provider());
    let mut incomplete_ciam_realm = ciam_config.realms[0].clone();
    incomplete_ciam_realm.protocols.federation.inbound_providers[0].client_secret = None;
    assert!(!incomplete_ciam_realm.has_ciam_compatible_inbound_provider());
    let mut missing_social_provider = ciam_config.realms[0].clone();
    missing_social_provider
        .protocols
        .federation
        .inbound_providers[0]
        .social_provider = None;
    assert!(!missing_social_provider.has_ciam_compatible_inbound_provider());
    let mut oidc_provider = ciam_config.realms[0].clone();
    oidc_provider.protocols.federation.inbound_providers[0].kind = "oidc".to_string();
    oidc_provider.protocols.federation.inbound_providers[0].social_provider = None;
    assert!(oidc_provider.has_ciam_compatible_inbound_provider());
    ciam_config.validate().unwrap();
    assert!(!ciam_config.realms[0].protocols.scim.enabled);
    assert!(!ciam_config.realms[0].protocols.saml.enabled);

    let mut ha_config = fapi_config.clone();
    ha_config.profile = DeploymentProfile::HighAssurance;
    ha_config.admin.security.require_approval = true;
    ha_config.admin.security.require_step_up = true;
    ha_config.ops.backup.enabled = true;
    ha_config.ops.backup.object_store_uri = Some("s3://qid-test-backups/ha".to_string());
    ha_config.ops.backup.migration_version = Some("20250628000002".to_string());
    ha_config.realms[0].authentication.passkeys.enabled = true;
    ha_config.realms[0].authentication.passwordless_only = true;
    let err = ha_config.validate().unwrap_err();
    assert!(
        err.message().contains("remote KMS/HSM/PKCS#11 keyrings"),
        "{}",
        err.message()
    );

    ha_config.crypto.keyrings = vec![KeyringConfig {
        name: "ha-local".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "local".to_string(),
            uri: None,
            public_jwk: None,
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    }];
    let err = ha_config.validate().unwrap_err();
    assert!(
        err.message().contains("remote KMS/HSM/PKCS#11 keyrings"),
        "{}",
        err.message()
    );

    ha_config.crypto.keyrings[0] = KeyringConfig {
        name: "ha-kms".to_string(),
        realm_id: Some("corp".to_string()),
        purposes: vec!["oidc_token".to_string()],
        signer: SignerConfig {
            r#type: "kms".to_string(),
            uri: Some("aws-kms://alias/qid-ha".to_string()),
            public_jwk: Some(es256_public_jwk("ha-kms")),
            timeout_ms: None,
        },
        rotation: RotationConfig::default(),
    };
    ha_config.validate().unwrap();
}

#[test]
fn the_removed_pep_registration_keys_are_rejected() {
    // The capability mode and phase describe the enforcement point, which qid
    // never consults; the assertion header and algorithm name a delivery and
    // a signing choice the product does not make - the assertion is returned
    // in the response body and signed with the realm's pep_assertion
    // keyring; and the per-registration decision endpoint duplicates the
    // server path that owns it. A configuration that still sets them is a
    // configuration error, not a silently ignored key.
    for (key, value) in [("mode", "\"enforce\""), ("phase", "\"steady\"")] {
        let err = serde_json::from_str::<PepCapabilityConfig>(&format!(
            r#"{{"{key}":{value},"effect":"authzen"}}"#
        ))
        .expect_err("the removed key is rejected");
        assert!(
            err.to_string().contains(key),
            "the error names the removed key: {err}"
        );
    }

    let err = serde_json::from_str::<ProxyAssertionConfig>(r#"{"header":"x-qid-assertion"}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("header"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<ProxyAssertionConfig>(r#"{"alg":"ES256"}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("alg"),
        "the error names the removed key: {err}"
    );

    let err =
        serde_json::from_str::<PepDecisionConfig>(r#"{"endpoint":"/pep/decision/v1/evaluate"}"#)
            .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("endpoint"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_removed_pep_credential_keys_are_rejected() {
    // `key_rotation` named a rotation policy for the PEP credential that
    // nothing applied, and the message-signature settings belonged to a
    // method the product does not implement - `auth.active_method` accepts
    // only `bearer_jwt` - so they were unreachable as well as unread. A
    // configuration that still sets them is a configuration error, not a
    // silently ignored key.
    let err = serde_json::from_str::<PepRegistrationAuthConfig>(r#"{"key_rotation":"off"}"#)
        .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("key_rotation"),
        "the error names the removed key: {err}"
    );

    let err = serde_json::from_str::<PepRegistrationAuthConfig>(
        r#"{"http_message_signatures":{"content_digest_required":false}}"#,
    )
    .expect_err("the removed key is rejected");
    assert!(
        err.to_string().contains("http_message_signatures"),
        "the error names the removed key: {err}"
    );
}

#[test]
fn the_decision_cache_lifetime_follows_the_class_of_the_decision() {
    let config = PepDecisionCacheConfig {
        positive_ttl_seconds: 7,
        negative_ttl_seconds: 2,
    };
    assert_eq!(config.ttl_ms(DecisionCacheClass::Positive), 7_000);
    assert_eq!(config.ttl_ms(DecisionCacheClass::Negative), 2_000);
    let default = PepDecisionCacheConfig::default();
    assert_eq!(default.ttl_ms(DecisionCacheClass::Positive), 30_000);
    assert_eq!(default.ttl_ms(DecisionCacheClass::Negative), 5_000);
}

#[test]
fn pep_decision_fail_policy_defaults_to_deny_and_accepts_only_deny_or_allow() {
    let mut config = minimal_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].pep_registrations.registrations = vec![PepRegistrationConfig {
        name: "egress-main".to_string(),
        audience: Some("urn:qid:pep:corp/egress-main".to_string()),
        capabilities: vec![pep_capability("local_response")],
        assertion: ProxyAssertionConfig::default(),
        decision: PepDecisionConfig::default(),
        auth: PepRegistrationAuthConfig::default(),
    }];
    assert_eq!(
        config.realms[0].pep_registrations.registrations[0]
            .decision
            .fail_policy,
        "deny"
    );
    config.validate().unwrap();

    config.realms[0].pep_registrations.registrations[0]
        .decision
        .fail_policy = "allow".to_string();
    config.validate().unwrap();

    for rejected in ["sometimes", "", "ALLOW", "deny,allow"] {
        config.realms[0].pep_registrations.registrations[0]
            .decision
            .fail_policy = rejected.to_string();
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains("must be deny or allow"),
            "fail_policy={rejected:?} must be rejected: {}",
            err.message()
        );
    }
}
