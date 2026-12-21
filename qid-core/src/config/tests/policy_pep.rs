use super::super::*;
use super::{es256_public_jwk, minimal_config, temp_config_path};

fn pep_capability(effect: &str) -> PepCapabilityConfig {
    PepCapabilityConfig {
        effect: effect.to_string(),
    }
}

fn cimd_config() -> QidConfig {
    let mut config = minimal_config();
    config.realms[0].protocols.oauth = serde_json::from_value(serde_json::json!({
        "resource_servers":[{"audience":"api://payments","resources":["https://api.example/pay"],"scopes":["read","write"]}],
        "cimd_clients":[{"client_id":"https://rp.example/client?version=1","address":"1.1.1.1",
            "timeout_seconds":2,"max_bytes":4096,"resource":"https://api.example/pay","allowed_scopes":["read"]}]
    })).unwrap();
    config
}

#[test]
fn cimd_exact_lookup_and_request_limits() {
    assert!(OAuthProtocolConfig::default().cimd_clients.is_empty());
    assert!(
        OAuthProtocolConfig::default()
            .oauth2_1_code_redemption_client_ids
            .is_empty()
    );
    let parsed: OAuthProtocolConfig = serde_json::from_value(serde_json::json!({
        "oauth2_1_code_redemption_client_ids": ["draft-client"]
    }))
    .unwrap();
    assert_eq!(parsed.oauth2_1_code_redemption_client_ids, ["draft-client"]);
    let config = cimd_config();
    config.validate().unwrap();
    let oauth = &config.realms[0].protocols.oauth;
    assert!(oauth.cimd_client("https://rp.example/client").is_none());
    let policy = oauth
        .cimd_client("https://rp.example/client?version=1")
        .unwrap();
    let resources = [policy.resource.clone()];
    let read = ["read".to_string()];
    assert!(policy.allows(&resources, &read));
    assert!(!policy.allows(&[], &read));
    assert!(!policy.allows(&["api://payments".into()], &read));
    assert!(!policy.allows(&[policy.resource.clone(), policy.resource.clone()], &read));
    assert!(!policy.allows(&resources, &[]));
    assert!(!policy.allows(&resources, &["read".into(), "write".into()]));
}

#[test]
fn cimd_rejects_invalid_sources_and_targets() {
    let reject = |change: fn(&mut CimdClientConfig)| {
        let mut config = cimd_config();
        change(&mut config.realms[0].protocols.oauth.cimd_clients[0]);
        assert!(
            config
                .validate()
                .unwrap_err()
                .message()
                .contains("cimd_clients")
        );
    };
    reject(|p| p.client_id = "https://RP.example/client".into());
    reject(|p| p.client_id = "https://1.1.1.1/client".into());
    reject(|p| p.address = "::1".parse().unwrap());
    reject(|p| p.timeout_seconds = 0);
    reject(|p| p.max_bytes = 0);
    reject(|p| p.resource = "api://payments".into());
    reject(|p| p.allowed_scopes.push("other".into()));
    reject(|p| p.allowed_scopes.clear());
    let mut config = cimd_config();
    config.realms[0].protocols.oauth.resource_servers[0]
        .scopes
        .clear();
    config.validate().unwrap();
    for scope in [
        "",
        "read",
        "read write",
        "réad",
        "a\\b",
        "a\"b",
        "openid",
        "offline_access",
    ] {
        config.realms[0].protocols.oauth.cimd_clients[0].allowed_scopes =
            vec!["read".into(), scope.into()];
        assert!(config.validate().is_err(), "{scope}");
    }
}

#[test]
fn cimd_id_is_reserved_across_realms() {
    let mut config = cimd_config();
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://id.example.com/realms/other".into();
    config.realms.push(other);
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("duplicate CIMD")
    );
    let policy = config.realms[1].protocols.oauth.cimd_clients.pop().unwrap();
    config.realms[1].clients.push(
        serde_json::from_value(serde_json::json!({
            "client_id":policy.client_id,"redirect_uris":["https://rp.example/cb"]
        }))
        .unwrap(),
    );
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("static client_id collision")
    );
    config.realms.reverse();
    assert!(
        config
            .validate()
            .unwrap_err()
            .message()
            .contains("static client_id collision")
    );
}

fn cimd_boundary_config() -> QidConfig {
    let mut config = cimd_config();
    config.realms[0].protocols.oauth.cimd_boundary = Some(
        serde_json::from_value(serde_json::json!({
            "allowed_host_suffixes": ["example.com"],
            "timeout_seconds": 2,
            "max_bytes": 4096,
            "resource": "https://api.example/pay",
            "allowed_scopes": ["read"]
        }))
        .unwrap(),
    );
    config
}

#[test]
fn cimd_boundary_validates_and_admits() {
    let config = cimd_boundary_config();
    config.validate().unwrap();
    let oauth = &config.realms[0].protocols.oauth;
    assert!(oauth.cimd_boundary.is_some());
    // Exact entry wins over the boundary on an exact ID match.
    let exact_id = "https://rp.example/client?version=1";
    let admission = oauth.cimd_admission(exact_id).unwrap();
    assert!(matches!(admission, CimdAdmission::Exact(_)));
    assert!(!admission.is_boundary());
    // Boundary exact-host and subdomain matches.
    for id in [
        "https://example.com/client",
        "https://sub.example.com/client",
        "https://deep.sub.example.com/client?x=1",
    ] {
        let admission = oauth.cimd_admission(id).unwrap();
        assert!(admission.is_boundary(), "{id}");
        let resource = ["https://api.example/pay".to_string()];
        let scopes = ["read".to_string()];
        assert!(admission.allows(&resource, &scopes));
        assert!(!admission.allows(&[], &scopes));
        assert!(!admission.allows(&resource, &[]));
    }
    // Lookalikes and IP hosts never match.
    for id in [
        "https://evil-example.com/client",
        "https://example.com.evil.com/client",
        "https://1.1.1.1/client",
        "https://other.example/client",
        "http://example.com/client",
        "https://example.com",
    ] {
        assert!(oauth.cimd_admission(id).is_none(), "{id}");
    }
    // allows() mirrors exact scope/resource rules.
    let admission = oauth
        .cimd_admission("https://sub.example.com/client")
        .unwrap();
    assert_eq!(admission.timeout(), std::time::Duration::from_secs(2));
    assert_eq!(admission.max_bytes(), 4096);
    assert_eq!(admission.resource(), "https://api.example/pay");
    assert_eq!(admission.allowed_scopes(), &["read".to_string()]);
    let resource = ["https://api.example/pay".to_string()];
    assert!(admission.allows(&resource, &["read".to_string()]));
    assert!(!admission.allows(&resource, &["write".to_string()]));
    assert!(!admission.allows(
        &["https://api.example/other".to_string()],
        &["read".to_string()]
    ));
}

#[test]
fn cimd_boundary_rejects_invalid() {
    fn check(config: QidConfig) {
        let err = config.validate().unwrap_err();
        assert!(
            err.message().contains("protocols.oauth.cimd_boundary"),
            "{}",
            err.message()
        );
    }
    fn mutate(change: fn(&mut crate::config::CimdBoundaryConfig)) -> QidConfig {
        let mut config = cimd_boundary_config();
        change(
            config.realms[0]
                .protocols
                .oauth
                .cimd_boundary
                .as_mut()
                .unwrap(),
        );
        config
    }
    check(mutate(|b| b.allowed_host_suffixes.clear()));
    check(mutate(|b| {
        b.allowed_host_suffixes = vec!["example.com".into(), "example.com".into()];
    }));
    for suffix in [
        "example",
        "Example.com",
        "example..com",
        ".example.com",
        "example.com.",
        "-example.com",
        "example-.com",
        "ex_ample.com",
        "1.1.1.1",
        "::1",
    ] {
        let mut config = cimd_boundary_config();
        config.realms[0]
            .protocols
            .oauth
            .cimd_boundary
            .as_mut()
            .unwrap()
            .allowed_host_suffixes = vec![suffix.into()];
        check(config);
    }
    check(mutate(|b| b.timeout_seconds = 0));
    check(mutate(|b| b.max_bytes = 0));
    check(mutate(|b| b.resource = "api://payments".into()));
    check(mutate(|b| {
        b.resource = "https://api.example/unknown".into()
    }));
    check(mutate(|b| b.allowed_scopes.clear()));
    check(mutate(|b| {
        b.allowed_scopes = vec!["read".into(), "read".into()];
    }));
    for scope in ["openid", "offline_access"] {
        let mut config = cimd_boundary_config();
        config.realms[0]
            .protocols
            .oauth
            .cimd_boundary
            .as_mut()
            .unwrap()
            .allowed_scopes = vec![scope.into()];
        check(config);
    }
    check(mutate(|b| b.allowed_scopes = vec!["other".into()]));
    let mut config = cimd_boundary_config();
    config.realms[0].protocols.oauth.resource_servers[0]
        .scopes
        .clear();
    config.validate().unwrap();
}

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

#[test]
fn vc_issuer_reference_is_exact_dedicated_and_realm_owned() {
    let mut config = minimal_config();
    let realm = config.realms[0].id.clone();
    config.realms[0].protocols.vc.issuer_key_ref = Some("vc-key".into());
    let key = KeyringConfig {
        name: "vc-key".into(),
        realm_id: Some(realm),
        purposes: vec!["other:vc_issuer".into()],
        signer: Default::default(),
        rotation: Default::default(),
    };
    let primary = KeyringConfig {
        name: "oidc-primary".into(),
        realm_id: None,
        purposes: vec!["oidc_token".into()],
        signer: Default::default(),
        rotation: Default::default(),
    };
    config.crypto.keyrings = vec![key.clone(), primary];
    config.validate().unwrap();
    for issuer in [
        "http://id.example.com/realms/corp",
        "https://user@id.example.com/realms/corp",
        "https://id.example.com/realms/corp?query",
        "https://id.example.com/realms/corp#fragment",
    ] {
        let mut invalid = config.clone();
        invalid.realms[0].issuer = issuer.into();
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .message()
                .contains("HTTPS URL")
        );
    }
    let mut no_primary = config.clone();
    no_primary
        .crypto
        .keyrings
        .retain(|key| key.name != "oidc-primary");
    assert!(
        no_primary
            .validate()
            .unwrap_err()
            .message()
            .contains("deployment-level oidc_token keyring")
    );
    let mut realm_scoped_primary = config.clone();
    realm_scoped_primary.crypto.keyrings[1].realm_id = Some("corp".into());
    assert!(
        realm_scoped_primary
            .validate()
            .unwrap_err()
            .message()
            .contains("deployment-level oidc_token keyring")
    );
    for reference in ["", " vc-key", "vc-key ", "missing"] {
        let mut invalid = config.clone();
        invalid.realms[0].protocols.vc.issuer_key_ref = Some(reference.into());
        assert!(invalid.validate().is_err(), "{reference}");
    }
    for realm_id in [None, Some("other".into())] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[0].realm_id = realm_id;
        assert!(invalid.validate().is_err());
    }
    for purposes in [
        vec![],
        vec!["oidc_token".into()],
        vec!["other:vc_issuer".into(), "oidc_token".into()],
    ] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[0].purposes = purposes;
        assert!(invalid.validate().is_err());
    }
    let mut invalid = config.clone();
    invalid.crypto.keyrings.push(key);
    assert!(invalid.validate_vc_issuer_keys().is_err());
    let mut invalid = config.clone();
    invalid.realms.push(config.realms[0].clone());
    invalid.realms[1].id = "other".into();
    invalid.realms[1].protocols.vc.issuer_key_ref = None;
    assert!(
        invalid.validate().is_err(),
        "issuer must identify only one realm"
    );
}

#[test]
fn vc_profile_requires_issuer_key_reference_without_capability_switches() {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::Vc;
    config.server.http_message_signatures.enabled = true;
    config.realms[0]
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object = true;
    let oauth = &mut config.realms[0].protocols.oauth;
    oauth.par.enabled = true;
    oauth.rar.enabled = true;
    oauth.dpop.enabled = true;
    oauth.mtls.enabled = true;
    oauth.private_key_jwt.enabled = true;
    oauth.jarm.enabled = true;
    oauth.require_pushed_authorization_requests = true;
    oauth.introspection.jwt_response = true;
    oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://qid/vc".into(),
        resources: vec!["https://id.example.com/vc/v1".into()],
        scopes: vec!["qid_identity".into()],
        introspection_client_ids: Vec::new(),
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: true,
        high_risk: false,
    }];
    config.realms[0].protocols.vc.issuer_key_ref = None;
    assert!(
        validate_vc_profile(&config)
            .unwrap_err()
            .message()
            .contains("issuer_key_ref")
    );
    config.realms[0].protocols.vc.issuer_key_ref = Some("vc-key".into());
    validate_vc_profile(&config).unwrap();
}

#[test]
fn push_policy_is_disabled_positive_and_strict() {
    let defaults: AuthenticationConfig = serde_json::from_str("{}").unwrap();
    assert!(!defaults.mfa.push.enabled);
    assert_eq!(defaults.mfa.push.retention_seconds, None);
    assert_eq!(defaults.mfa.push.resend_cooldown_seconds, 30);
    assert_eq!(defaults.mfa.push, PushConfig::default());
    let policy: PushConfig = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
    assert!(policy.validate().is_ok());
    for proof_bytes in [1, 128, 256, 100_000] {
        assert!(
            PushConfig {
                max_proof_bytes: proof_bytes,
                ..PushConfig::default()
            }
            .validate()
            .is_ok(),
            "max_proof_bytes={proof_bytes}"
        );
    }
    for key in [
        "ttl_seconds",
        "max_attempts",
        "max_issuances_per_window",
        "issuance_window_seconds",
        "retention_seconds",
        "resend_cooldown_seconds",
        "recent_reauth_seconds",
        "max_destination_bytes",
        "max_proof_bytes",
    ] {
        let candidate = serde_json::json!({key: 0});
        let policy: PushConfig = serde_json::from_value(candidate).unwrap();
        assert!(policy.validate().is_err(), "{key}=0");
        // Any positive deployment policy loads, including values above the
        // previously documented ceilings.
        let candidate = serde_json::json!({key: 100_000});
        let policy: PushConfig = serde_json::from_value(candidate).unwrap();
        assert!(policy.validate().is_ok(), "{key}=100000");
    }
    assert!(serde_json::from_str::<MfaConfig>(r#"{"push":{"algorithm":"none"}}"#).is_err());
    assert!(serde_json::from_str::<MfaConfig>(r#"{"require_step_up":true}"#).is_err());
}

#[test]
fn rebac_budgets_config_defaults_and_validation() {
    let base = r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
"#;
    for section in ["", "iga: {}", "iga: {rebac: {}}"] {
        let config: QidConfig = Figment::from(Yaml::string(&format!("{base}\n{section}")))
            .extract()
            .unwrap();
        assert_eq!(config.iga.rebac.expand_max_response_bytes.get(), 2_097_152);
        assert_eq!(config.iga.rebac.expand_max_tuples.get(), 10_000);
    }
    for key in ["expand_max_response_bytes", "expand_max_tuples"] {
        for (value, valid) in [
            ("1", true),
            ("12345", true),
            ("0", false),
            ("-1", false),
            ("1.5", false),
            ("18446744073709551616", false),
        ] {
            let result = Figment::from(Yaml::string(&format!(
                "{base}\niga:\n  rebac:\n    {key}: {value}\n"
            )))
            .extract::<QidConfig>();
            assert_eq!(result.is_ok(), valid);
            if let Ok(config) = result {
                assert_eq!(
                    if key == "expand_max_tuples" {
                        config.iga.rebac.expand_max_tuples.get()
                    } else {
                        config.iga.rebac.expand_max_response_bytes.get()
                    },
                    value.parse::<usize>().unwrap()
                );
            }
        }
    }
}

#[test]
fn rebac_budgets_environment_override() {
    // Re-execute in a child rather than mutate the parallel test process's env.
    // Keep its libtest output out of the parent Cargo timing stream.
    if std::env::var_os("REBAC_BUDGET_ENV_CHILD").is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "config::tests::rebac_budgets_environment_override",
            ])
            .env("REBAC_BUDGET_ENV_CHILD", "1")
            .env("QID_IGA__REBAC__EXPAND_MAX_RESPONSE_BYTES", "37")
            .env("QID_IGA__REBAC__EXPAND_MAX_TUPLES", "19")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated config test process exited with {}",
            output.status
        );
        return;
    }
    let path = temp_config_path("rebac-env.yaml");
    std::fs::write(
        &path,
        r#"
server:
  listen: "127.0.0.1:8443"
  public_base_url: "https://id.example.com"
realms:
  - id: corp
    issuer: "https://id.example.com/realms/corp"
iga:
  rebac:
    expand_max_response_bytes: 2097152
"#,
    )
    .unwrap();
    let config = QidConfig::from_file(path.to_str().unwrap()).unwrap();
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    assert_eq!(config.iga.rebac.expand_max_response_bytes.get(), 37);
    assert_eq!(config.iga.rebac.expand_max_tuples.get(), 19);
}

#[test]
fn iga_access_request_audience_requires_a_registered_realm_permission() {
    let mut config = minimal_config();
    assert!(
        config.realms[0]
            .protocols
            .iga
            .access_request_audience
            .is_none()
    );
    config.validate().unwrap();
    let protocols: ProtocolConfig = serde_json::from_value(serde_json::json!({
        "iga": {"access_request_audience": "api://iga"},
        "oauth": {"resource_servers": [{"audience": "api://iga", "scopes": ["qid_iga_access_request"]}]}
    })).unwrap();
    config.realms[0].protocols = protocols;
    config.validate().unwrap();
    let plan = crate::plan::RuntimePlan::from_config(&config).unwrap();
    assert_eq!(
        plan.realms[0].iga_access_request_audience.as_deref(),
        Some("api://iga")
    );

    for target in [
        "",
        " ",
        "api://iga ",
        "api://iga\n",
        "api://iga\u{0000}",
        "api://unknown",
    ] {
        let mut invalid = config.clone();
        invalid.realms[0].protocols.iga.access_request_audience = Some(target.into());
        assert!(
            invalid
                .validate()
                .unwrap_err()
                .message()
                .contains("IGA access_request_audience"),
            "{target:?}"
        );
        assert!(crate::plan::RuntimePlan::from_config(&invalid).is_err());
    }
    // A registration in a different realm cannot authorize the target realm.
    let mut other_realm = config.realms[0].clone();
    other_realm.id = "other".into();
    config.realms.push(other_realm);
    config.realms[0].protocols.oauth.resource_servers.clear();
    assert!(config.validate().is_err());
    assert!(crate::plan::RuntimePlan::from_config(&config).is_err());
    config.realms[0].protocols.oauth.resource_servers =
        config.realms[1].protocols.oauth.resource_servers.clone();
    for scopes in [
        vec![],
        vec!["qid_identity".into()],
        vec!["qid_iga_access_request_extra".into()],
    ] {
        config.realms[0].protocols.oauth.resource_servers[0].scopes = scopes;
        assert!(config.validate().is_err());
        assert!(crate::plan::RuntimePlan::from_config(&config).is_err());
    }
}

#[test]
fn workload_ca_references_are_exact_local_dedicated_and_realm_owned() {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::Workload;
    config.realms[0].protocols.workload.workload_ca_key_ref = Some("ca".into());
    config.crypto.keyrings = vec![
        KeyringConfig {
            name: "ca".into(),
            realm_id: Some(config.realms[0].id.clone()),
            purposes: vec!["other:workload_ca".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
        KeyringConfig {
            name: "jwt".into(),
            realm_id: None,
            purposes: vec!["oidc_token".into()],
            signer: Default::default(),
            rotation: Default::default(),
        },
    ];
    config.validate_workload_ca_keys().unwrap();
    for reference in [
        None,
        Some(""),
        Some("CA"),
        Some(" ca"),
        Some("ca "),
        Some("missing"),
    ] {
        let mut invalid = config.clone();
        invalid.realms[0].protocols.workload.workload_ca_key_ref = reference.map(str::to_string);
        assert!(
            invalid.validate_workload_ca_keys().is_err(),
            "{reference:?}"
        );
    }
    for owner in [None, Some("foreign")] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[0].realm_id = owner.map(str::to_string);
        assert!(invalid.validate_workload_ca_keys().is_err());
    }
    for purposes in [
        vec![],
        vec!["oidc_token".into()],
        vec!["other:workload_ca".into(), "oidc_token".into()],
    ] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[0].purposes = purposes;
        assert!(invalid.validate_workload_ca_keys().is_err());
    }
    for signer in ["kms", "hsm", "pkcs11"] {
        let mut invalid = config.clone();
        invalid.crypto.keyrings[0].signer.r#type = signer.into();
        assert!(invalid.validate_workload_ca_keys().is_err());
    }
    let mut invalid = config.clone();
    invalid.crypto.default_alg = "EdDSA".into();
    assert!(invalid.validate_workload_ca_keys().is_err());
    let mut invalid = config.clone();
    invalid
        .crypto
        .keyrings
        .push(config.crypto.keyrings[0].clone());
    assert!(invalid.validate_workload_ca_keys().is_err());
    let mut invalid = config.clone();
    invalid.realms.push(config.realms[0].clone());
    invalid.realms[1].id = "foreign".into();
    assert!(invalid.validate_workload_ca_keys().is_err());
    let mut invalid = config.clone();
    invalid.crypto.keyrings.pop();
    assert!(invalid.validate_workload_ca_keys().is_err());
    let mut invalid = config.clone();
    invalid.crypto.keyrings[1].realm_id = Some(config.realms[0].id.clone());
    assert!(invalid.validate_workload_ca_keys().is_err());
    let mut orphan = config.clone();
    orphan.crypto.keyrings.push(KeyringConfig {
        name: "unused-ca".into(),
        realm_id: Some(config.realms[0].id.clone()),
        purposes: vec!["other:workload_ca".into()],
        signer: Default::default(),
        rotation: Default::default(),
    });
    assert!(orphan.validate_workload_ca_keys().is_err());
    let mut dormant = minimal_config();
    dormant.crypto.keyrings.push(KeyringConfig {
        name: "unused-ca".into(),
        realm_id: Some(dormant.realms[0].id.clone()),
        purposes: vec!["other:workload_ca".into()],
        signer: Default::default(),
        rotation: Default::default(),
    });
    assert!(dormant.validate_workload_ca_keys().is_err());
    config.realms.push(config.realms[0].clone());
    config.realms[1].id = "second".into();
    config.realms[1].protocols.workload.workload_ca_key_ref = Some("second-ca".into());
    let mut ca = config.crypto.keyrings[0].clone();
    ca.name = "second-ca".into();
    ca.realm_id = Some("second".into());
    config.crypto.keyrings.push(ca);
    config.validate_workload_ca_keys().unwrap();
}

#[test]
fn workload_csr_limit_defaults_and_overrides() {
    let default = WorkloadProtocolConfig::default();
    assert_eq!(default.max_csr_bytes, 16_384);
    let omitted: WorkloadProtocolConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(omitted, default);
    assert_eq!(ProtocolConfig::default().workload.max_csr_bytes, 16_384);
    for limit in [0, 473, 32_768] {
        let parsed: WorkloadProtocolConfig =
            serde_json::from_value(serde_json::json!({"max_csr_bytes": limit})).unwrap();
        assert_eq!(parsed.max_csr_bytes, limit);
    }
    assert!(serde_json::from_str::<WorkloadProtocolConfig>(r#"{"max_csr_bytes":-1}"#).is_err());
}

#[test]
fn config_rejects_multiple_enforcing_policy_bundles() {
    let mut config = minimal_config();
    config.realms[0].policy.bundles = vec![
        PolicyBundleConfig {
            name: "enforced".into(),
            source: "file://policies/enforced.json".into(),
            mode: "enforce".into(),
        },
        PolicyBundleConfig {
            name: "observed".into(),
            source: "file://policies/observed.json".into(),
            mode: "monitor".into(),
        },
    ];
    config
        .validate()
        .expect("one enforcing bundle and a non-enforcing bundle are unambiguous");

    config.realms[0].policy.bundles[1].mode = "enforce".into();
    assert!(matches!(
        config.validate(),
        Err(QidError::Config { message })
            if message.contains("corp") && message.contains("multiple enforcing policy bundles")
    ));
}

#[test]
fn workload_lifetime_defaults_and_partial_overrides() {
    let defaults = WorkloadProtocolConfig::default();
    assert_eq!(
        serde_json::from_str::<WorkloadProtocolConfig>("{}").unwrap(),
        defaults
    );
    assert_eq!(
        (
            defaults.jwt_svid_default_ttl_seconds,
            defaults.jwt_svid_min_ttl_seconds,
            defaults.jwt_svid_max_ttl_seconds
        ),
        (3600, 0, 86_400)
    );
    assert_eq!(
        (
            defaults.x509_default_ttl_seconds,
            defaults.x509_min_ttl_seconds,
            defaults.x509_max_ttl_seconds
        ),
        (3600, 60, 3600)
    );
    for (field, value) in [
        ("jwt_svid_default_ttl_seconds", 7200),
        ("jwt_svid_min_ttl_seconds", 1),
        ("jwt_svid_max_ttl_seconds", u64::MAX),
        ("x509_default_ttl_seconds", 120),
        ("x509_min_ttl_seconds", 1),
        ("x509_max_ttl_seconds", 86_401),
    ] {
        let mut config = minimal_config();
        let policy: WorkloadProtocolConfig =
            serde_json::from_value(serde_json::json!({field: value})).unwrap();
        let mut expected = defaults.clone();
        match field {
            "jwt_svid_default_ttl_seconds" => expected.jwt_svid_default_ttl_seconds = value,
            "jwt_svid_min_ttl_seconds" => expected.jwt_svid_min_ttl_seconds = value,
            "jwt_svid_max_ttl_seconds" => expected.jwt_svid_max_ttl_seconds = value,
            "x509_default_ttl_seconds" => expected.x509_default_ttl_seconds = value,
            "x509_min_ttl_seconds" => expected.x509_min_ttl_seconds = value,
            _ => expected.x509_max_ttl_seconds = value,
        }
        assert_eq!(policy, expected);
        config.realms[0].protocols.workload = policy;
        config.validate().unwrap();
    }
}

#[test]
fn workload_lifetime_invalid_bounds_rejected_at_config_validation() {
    for kind in ["jwt_svid", "x509"] {
        for (default, min, max) in [(0, 0, 1), (10, 11, 20), (10, 1, 9), (10, 20, 1), (1, 0, 0)] {
            let mut config = minimal_config();
            config.realms[0].protocols.workload = serde_json::from_value(serde_json::json!({
                format!("{kind}_default_ttl_seconds"): default,
                format!("{kind}_min_ttl_seconds"): min,
                format!("{kind}_max_ttl_seconds"): max,
            }))
            .unwrap();
            assert!(
                matches!(config.validate(), Err(QidError::Config { message }) if message.contains(kind) && message.contains("corp"))
            );
        }
    }
    let mut config = minimal_config();
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 0;
    assert!(config.validate().is_err());
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 60;
    config.realms[0].protocols.workload.x509_max_ttl_seconds = 86_401;
    config.validate().unwrap();
    config.realms[0].protocols.workload.x509_max_ttl_seconds = 86_400;
    config.validate().unwrap();
    config.realms[0].protocols.workload.x509_min_ttl_seconds = 3600;
    config.realms[0].protocols.workload.jwt_svid_min_ttl_seconds = 3600;
    config.realms[0].protocols.workload.jwt_svid_max_ttl_seconds = 3600;
    config.validate().unwrap();
}

#[test]
fn workload_est_is_opt_in_and_requires_existing_capabilities() {
    let defaults: WorkloadProtocolConfig = serde_json::from_str("{}").unwrap();
    assert!(!defaults.est);
    assert!(!ProtocolConfig::default().workload.est);
    let enabled: WorkloadProtocolConfig = serde_json::from_value(serde_json::json!({
        "est": true, "jwt_svid": true, "x509_svid": true, "workload_ca_key_ref": "ca"
    }))
    .unwrap();
    assert!(enabled.est);
    enabled.validate("test").unwrap();
    for missing in ["jwt", "x509", "ca", "blank"] {
        let mut invalid = enabled.clone();
        match missing {
            "jwt" => invalid.jwt_svid = false,
            "x509" => invalid.x509_svid = false,
            "ca" => invalid.workload_ca_key_ref = None,
            _ => invalid.workload_ca_key_ref = Some(" ".into()),
        }
        assert!(invalid.validate("test").is_err());
    }
    assert!(serde_json::from_str::<WorkloadProtocolConfig>(r#"{"est":"true"}"#).is_err());
}

#[test]
fn callback_destinations_are_validated_when_loading_config() {
    let path = temp_config_path("callbacks.yaml");
    let base = "server:\n  listen: '127.0.0.1:8443'\n  public_base_url: 'https://id.example.com'\nrealms:\n  - id: corp\n    issuer: 'https://id.example.com'\n";
    std::fs::write(&path, base).unwrap();
    let config = QidConfig::from_file(path.to_str().unwrap()).unwrap();
    assert!(
        config.realms[0]
            .client_callback_destinations
            .backchannel_logout
            .authorize("https://id.example.com")
            .is_err()
    );
    for policy in [
        "      unknown: {}\n",
        "      backchannel_logout:\n        unknown: []\n",
        "      backchannel_logout:\n        allowed_origins: ['https://example.com/path']\n",
        "      ciba_notification:\n        allowed_origins: ['https://*.example.com']\n",
    ] {
        std::fs::write(
            &path,
            format!("{base}    client_callback_destinations:\n{policy}"),
        )
        .unwrap();
        assert!(matches!(
            QidConfig::from_file(path.to_str().unwrap()),
            Err(QidError::Config { .. })
        ));
    }
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn pep_registration_auth_and_assertion_ttls_must_be_positive() {
    fn registration() -> PepRegistrationConfig {
        PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: Some("urn:qid:pep:qpx:corp/egress-main".to_string()),
            capabilities: Vec::new(),
            assertion: ProxyAssertionConfig::default(),
            decision: PepDecisionConfig::default(),
            auth: PepRegistrationAuthConfig::default(),
        }
    }
    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.validate().expect("defaults are valid");
    // Zero clock skew stays allowed: it means strict, no future tolerance.
    config.realms[0].pep_registrations.registrations[0]
        .auth
        .clock_skew_seconds = 0;
    config
        .validate()
        .expect("zero clock skew is strict, not an error");

    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .auth
        .token_max_age_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("auth.token_max_age_seconds"),
        "{}",
        err.message()
    );

    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .assertion
        .ttl_seconds = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message().contains("assertion ttl_seconds"),
        "{}",
        err.message()
    );

    // Above any former ceiling is operator policy, not a product limit.
    let mut config = minimal_config();
    config.realms[0].pep_registrations.registrations = vec![registration()];
    config.realms[0].pep_registrations.registrations[0]
        .assertion
        .ttl_seconds = 301;
    config
        .validate()
        .expect("ttl above the former ceiling is valid");
}
