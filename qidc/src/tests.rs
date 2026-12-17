use super::*;
use qid_core::config::{
    AdminConfig, AuthenticationConfig, CorsConfig, CryptoConfig, DEFAULT_MAX_DCR_REQUEST_BYTES,
    DeploymentProfile, KeyringConfig, OAuthResourceServerConfig, ObservabilityConfig, OpsConfig,
    PepDecisionCacheConfig, PepDecisionConfig, PepRegistrationAuthConfig, PepRegistrationConfig,
    PepRegistrationsConfig, PolicyConfig, ProtocolConfig, ProxyAssertionConfig, RealmConfig,
    RotationConfig, ServerConfig, ServerPaths, SignerConfig, StorageConfig,
};
use qid_ops::KeyPurpose;
use qid_policy::{Decision, DecisionDetails, PolicyContext};
use std::collections::HashMap;
use std::path::Path;

fn minimal_config() -> QidConfig {
    QidConfig {
        include: Vec::new(),
        profile: DeploymentProfile::Oidc,
        server: ServerConfig {
            listen: "127.0.0.1:8443".to_string(),
            public_base_url: "https://id.example.com".to_string(),
            tls: None,
            http_message_signatures: Default::default(),
            cors: CorsConfig::default(),
            paths: ServerPaths::default(),
            hsts: Default::default(),
            notification: None,
            quic: Default::default(),
            max_dcr_request_bytes: DEFAULT_MAX_DCR_REQUEST_BYTES,
            dcr_registration_access_token_ttl_seconds:
                qid_core::config::DEFAULT_DCR_REGISTRATION_ACCESS_TOKEN_TTL_SECONDS,
            trust_chain_max_depth: qid_core::config::DEFAULT_FEDERATION_TRUST_CHAIN_MAX_DEPTH,
        },
        admin: AdminConfig::default(),
        storage: StorageConfig::default(),
        crypto: CryptoConfig {
            default_alg: "ES256".to_string(),
            key_passphrase_file: None,
            keyrings: vec![KeyringConfig {
                name: "corp-main".to_string(),
                realm_id: Some("corp".to_string()),
                purposes: vec!["oidc_token".to_string()],
                signer: SignerConfig::default(),
                rotation: RotationConfig::default(),
            }],
        },
        realms: vec![RealmConfig {
            client_callback_destinations: Default::default(),
            pairwise_subject_secret: None,
            pairwise_sector_memberships: Default::default(),

            id: "corp".to_string(),
            issuer: "https://id.example.com/realms/corp".to_string(),
            display_name: None,
            tenant_id: None,
            clients: Vec::new(),
            protocols: ProtocolConfig::default(),
            authentication: AuthenticationConfig::default(),
            sessions: Default::default(),
            pep_registrations: PepRegistrationsConfig::default(),
            policy: PolicyConfig {
                bundles: Vec::new(),
                default_decision: "deny".to_string(),
            },
        }],
        observability: ObservabilityConfig::default(),
        iga: Default::default(),
        ops: OpsConfig::default(),
    }
}

#[test]
fn key_rotation_plan_parses_cli_inventory_and_rejects_shared_local_pep_keyring() {
    let inventory = vec![
        parse_keyring_inventory_record(
            "corp,corp-shared,shared-1,pep_assertion,local,100,100,10000",
        )
        .expect("PEP inventory"),
        parse_keyring_inventory_record("corp,corp-shared,shared-2,oidc_token,local,100,100,10000")
            .expect("oidc inventory"),
    ];
    let requirement = parse_key_rotation_requirement("corp,pep_assertion,90,14,true,true")
        .expect("rotation requirement");

    let plans = plan_key_rotation(&inventory, &[requirement], 1_000);
    let plan = plans.first().expect("key rotation plan");

    assert_eq!(plan.status, qid_ops::KeyRotationPlanStatus::Rejected);
    assert_eq!(plan.realm_id, "corp");
    assert_eq!(plan.purpose, KeyPurpose::PepAssertion);
    assert!(
        plan.reasons
            .contains(&"dedicated_keyring_required:corp-shared".to_string())
    );
    assert!(
        plan.reasons
            .contains(&"remote_signer_required:corp-shared".to_string())
    );
}

#[test]
fn key_rotation_plan_parser_rejects_ambiguous_fields() {
    let err = parse_keyring_inventory_record("corp,corp-main,kid-1,pep_assertion,local,100,100")
        .expect_err("short inventory should fail");
    assert!(err.to_string().contains("8 or 9 fields"));

    let requirement = parse_key_rotation_requirement("corp,pep_assertion,90,91,true,true")
        .expect("requirement parsing");
    let plan = plan_key_rotation(&[], &[requirement], 1_000);

    assert_eq!(plan[0].status, qid_ops::KeyRotationPlanStatus::Rejected);
    assert!(
        plan[0]
            .reasons
            .contains(&"invalid_overlap_exceeds_max_age".to_string())
    );
}

#[test]
fn keys_encrypt_default_output_path_appends_enc() {
    assert_eq!(
        encrypted_key_path(Path::new("/tmp/signing-key.pem")),
        Path::new("/tmp/signing-key.pem.enc")
    );
}

#[test]
fn keys_passphrase_file_trims_trailing_newlines_only() {
    let dir = std::env::temp_dir().join(format!("qidc-passphrase-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("passphrase");
    std::fs::write(&path, "secret passphrase\n\n").expect("write passphrase");

    let passphrase = read_key_passphrase(Some(&path)).expect("read passphrase");

    assert_eq!(passphrase, b"secret passphrase");
    std::fs::remove_dir_all(&dir).expect("remove temp dir");
}

#[test]
fn keys_rotate_paths_are_sanitized() {
    let (encrypted, public, jwk) =
        rotation_key_paths(Path::new("/tmp/keys"), "corp/main", "EdDSA", "kid:1");

    assert_eq!(
        encrypted,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.pem.enc")
    );
    assert_eq!(
        public,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.pub.pem")
    );
    assert_eq!(
        jwk,
        Path::new("/tmp/keys/signing-key-corp_main-EdDSA-kid_1.jwk.json")
    );
}

#[test]
fn keys_rotate_rejects_unsupported_local_algorithm() {
    let err = match generate_local_signing_key("kid-1", "RS256") {
        Ok(_) => panic!("unsupported local key alg"),
        Err(err) => err,
    };

    assert!(
        err.to_string()
            .contains("local key rotation algorithm RS256 is not supported")
    );
}

#[test]
fn siem_delivery_status_parser_accepts_dlq_states() {
    assert_eq!(
        parse_siem_delivery_status("pending").unwrap(),
        SiemDeliveryStatus::Pending
    );
    assert_eq!(
        parse_siem_delivery_status("delivered").unwrap(),
        SiemDeliveryStatus::Delivered
    );
    assert_eq!(
        parse_siem_delivery_status("dead").unwrap(),
        SiemDeliveryStatus::Dead
    );
    assert!(parse_siem_delivery_status("unknown").is_err());
}

#[test]
fn explain_json_includes_client_token_pep_claim_and_audit_fields() {
    let mut config = minimal_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://corp/payments".to_string(),
        resources: vec!["https://api.example.com/payments".to_string()],
        scopes: vec!["payments".to_string()],
        introspection_client_ids: vec!["payments-gateway".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: true,
        high_risk: true,
    }];
    let ctx = PolicyContext {
        subject_id: Some("user-1".to_string()),
        groups: vec!["engineering".to_string()],
        roles: vec!["admin".to_string()],
        entitlements: vec!["proxy.connect".to_string()],
        device_id: Some("device-1".to_string()),
        posture: vec!["trusted".to_string()],
        acr: Some("urn:qid:acr:phishing-resistant".to_string()),
        auth_age_seconds: Some(42),
        risk_score: Some(7),
        resource_host: Some("api.example.com".to_string()),
        resource_action: Some("connect".to_string()),
        pep_registration: Some("egress-main".to_string()),
    };
    let result = DecisionDetails {
        obligations: Vec::new(),
        context: None,
        decision: Decision::Allow,
        policy_id: "allow-admin".to_string(),
        rate_limit_profile: Some("standard".to_string()),
        policy_tags: vec!["qid:allow:allow-admin".to_string()],
        inject_headers: Some(HashMap::from([(
            "x-qid-subject".to_string(),
            "user-1".to_string(),
        )])),
        pep: qid_policy::PepPolicyActions {
            override_upstream: Some("https://upstream.example.com".to_string()),
            timeout_override_ms: Some(2_500),
            mirror_upstreams: vec!["https://mirror.example.com".to_string()],
            force_inspect: Some(true),
            force_tunnel: Some(false),
            cache_bypass: Some(true),
        },
        matched_rules: vec!["allow-admin".to_string()],
        trace: vec!["Rule allow-admin: MATCH (allow)".to_string()],
    };

    let explanation = build_explain_json(
        config.profile,
        Some(&config.realms[0]),
        &ctx,
        &result,
        Some("authenticated-read"),
        None,
    )
    .unwrap();

    assert_eq!(
        explanation["deployment_profile"]["name"],
        config.profile.as_str()
    );
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_par"],
        false
    );
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_pep_registration"],
        false
    );
    assert_eq!(
        explanation["effective_client_policy"]["pkce_required"],
        true
    );
    assert_eq!(
        explanation["effective_token_policy"]["access_token_ttl_seconds"],
        3600
    );
    assert_eq!(
        explanation["effective_token_policy"]["resource_servers"][0]["audience"],
        "api://corp/payments"
    );
    assert_eq!(
        explanation["effective_token_policy"]["resource_servers"][0]["sender_constraint_required"],
        true
    );
    assert_eq!(
        explanation["effective_token_policy"]["resource_servers"][0]["introspection_client_ids"],
        serde_json::json!(["payments-gateway"])
    );
    assert_eq!(explanation["pep_actions"]["decision"], "allow");
    assert_eq!(explanation["pep_actions"]["ttl_ms"], 30000);
    assert_eq!(
        explanation["pep_actions"]["request_add"]["x-qid-decision-id"][0],
        "allow-admin"
    );
    assert_eq!(explanation["pep_actions"]["force_inspect"], true);
    assert_eq!(explanation["pep_actions"]["force_tunnel"], false);
    assert_eq!(explanation["pep_actions"]["cache_bypass"], true);
    assert_eq!(
        explanation["pep_actions"]["mirror_upstreams"][0],
        "https://mirror.example.com"
    );
    assert_eq!(
        explanation["pep_actions"]["override_upstream"],
        "https://upstream.example.com"
    );
    assert_eq!(explanation["pep_actions"]["timeout_override_ms"], 2500);
    assert!(
        explanation["claim_release_plan"]["released_claims"]
            .as_array()
            .expect("released claims")
            .iter()
            .any(|claim| claim == "groups")
    );
    assert_eq!(
        explanation["audit_fields"]["active_policy_bundle"],
        "authenticated-read"
    );
    assert_eq!(
        explanation["audit_fields"]["pep_registration"],
        "egress-main"
    );
    assert_eq!(explanation["audit_fields"]["decision"], "allow");
}

#[test]
fn explain_json_maps_step_up_to_pep_challenge() {
    let ctx = PolicyContext {
        subject_id: Some("user-1".to_string()),
        resource_action: Some("connect".to_string()),
        ..PolicyContext::default()
    };
    let result = DecisionDetails {
        obligations: Vec::new(),
        context: None,
        decision: Decision::StepUp,
        policy_id: "step-up-risk".to_string(),
        policy_tags: vec!["qid:step-up:step-up-risk".to_string()],
        matched_rules: vec!["step-up-risk".to_string()],
        ..DecisionDetails::default()
    };

    let explanation =
        build_explain_json(DeploymentProfile::Oidc, None, &ctx, &result, None, None).unwrap();

    assert_eq!(explanation["pep_actions"]["decision"], "challenge");
    assert_eq!(explanation["pep_actions"]["status"], 302);
    assert_eq!(explanation["required_auth"]["step_up_required"], true);
    assert_eq!(explanation["required_auth"]["amr"][0], "webauthn");
}

#[test]
fn explain_json_maps_deny_to_local_response() {
    let ctx = PolicyContext {
        subject_id: Some("user-1".to_string()),
        resource_action: Some("connect".to_string()),
        ..PolicyContext::default()
    };
    let result = DecisionDetails {
        obligations: Vec::new(),
        context: None,
        decision: Decision::Deny,
        policy_id: "authenticated-read".to_string(),
        policy_tags: vec!["qid:default-deny".to_string()],
        ..DecisionDetails::default()
    };

    let explanation =
        build_explain_json(DeploymentProfile::Oidc, None, &ctx, &result, None, None).unwrap();

    assert_eq!(explanation["pep_actions"]["decision"], "deny");
    assert_eq!(explanation["pep_actions"]["status"], 403);
    assert_eq!(
        explanation["pep_actions"]["local_response"]["body"]["error"],
        "access_denied"
    );
    assert_eq!(explanation["required_auth"]["step_up_required"], false);
}

#[test]
fn explain_json_reports_fapi_profile_obligations_and_realm_status() {
    let mut config = minimal_config();
    config.profile = DeploymentProfile::Fapi;
    config.server.http_message_signatures.enabled = true;
    config.server.http_message_signatures.shared_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.oauth.par.enabled = true;
    config.realms[0].protocols.oauth.rar.enabled = true;
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.mtls.enabled = true;
    config.realms[0].protocols.oauth.private_key_jwt.enabled = true;
    config.realms[0].protocols.oauth.introspection.jwt_response = true;
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://payments".to_string(),
        resources: vec!["https://api.example.com/payments".to_string()],
        scopes: vec!["payments".to_string()],
        introspection_client_ids: vec!["payments-gateway".to_string()],
        token_exchange_requester_client_ids: Vec::new(),
        require_sender_constraint: true,
        high_risk: true,
    }];
    let ctx = PolicyContext::default();
    let result = DecisionDetails::default();

    let explanation = build_explain_json(
        config.profile,
        Some(&config.realms[0]),
        &ctx,
        &result,
        None,
        None,
    )
    .unwrap();

    assert_eq!(explanation["deployment_profile"]["name"], "fapi");
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_par"],
        true
    );
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_http_message_signatures"],
        true
    );
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_signed_request_object"],
        true
    );
    assert_eq!(
        explanation["deployment_profile"]["obligations"]["requires_sender_constrained_resource_servers"],
        true
    );
    assert_eq!(
        explanation["deployment_profile"]["realm_status"]["pep_registrations"],
        0
    );
    assert_eq!(
        explanation["deployment_profile"]["realm_status"]["jwt_introspection_enabled"],
        true
    );
    assert_eq!(
        explanation["deployment_profile"]["realm_status"]["sender_constrained_resource_servers"],
        true
    );
}

#[test]
fn explain_json_reports_vc_profile_as_fapi_with_issuer_key() {
    let config = minimal_config();
    let explanation = build_explain_json(
        DeploymentProfile::Vc,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(obligations["requires_http_message_signatures"], true);
    assert_eq!(obligations["requires_par"], true);
    assert_eq!(obligations["requires_rar"], true);
    assert_eq!(obligations["requires_dpop"], true);
    assert_eq!(obligations["requires_mtls"], true);
    assert_eq!(obligations["requires_private_key_jwt"], true);
    assert_eq!(obligations["requires_jarm"], true);
    assert_eq!(obligations["requires_signed_request_object"], true);
    assert_eq!(obligations["requires_jwt_introspection"], true);
    assert_eq!(
        obligations["requires_sender_constrained_resource_servers"],
        true
    );
    assert_eq!(obligations["requires_vc_issuer_key_ref"], true);
}

#[test]
fn explain_json_reports_edge_pep_profile_obligations_from_core_validation() {
    let config = minimal_config();
    let explanation = build_explain_json(
        DeploymentProfile::EdgePep,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(obligations["requires_http_message_signatures"], true);
    assert_eq!(obligations["requires_pep_registration"], true);
    assert_eq!(obligations["requires_fail_closed_pep_decision"], true);
    assert_eq!(obligations["requires_mtls"], true);
    assert!(
        obligations["requires_capability_effects"]
            .as_array()
            .expect("capability effects")
            .iter()
            .any(|effect| effect == "mirror_upstreams")
    );
}

#[test]
fn explain_json_reports_ciam_profile_obligations_separately_from_enterprise() {
    let config = minimal_config();
    let explanation = build_explain_json(
        DeploymentProfile::Ciam,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(obligations["requires_scim"], false);
    assert_eq!(obligations["requires_oidc_discovery"], true);
    assert_eq!(obligations["requires_oidc_userinfo"], true);
    assert_eq!(obligations["requires_oidc_authorization_code"], true);
    assert_eq!(obligations["requires_pkce"], true);
    assert_eq!(obligations["requires_fedcm"], true);
    assert_eq!(obligations["requires_ciam_consent"], true);
    assert_eq!(obligations["requires_ciam_progressive_profile"], true);
    assert_eq!(obligations["requires_ciam_identity_proofing"], true);
    assert_eq!(obligations["requires_ciam_privacy_dashboard"], true);
    assert_eq!(obligations["requires_inbound_federation"], true);
    assert_eq!(
        obligations["requires_inbound_oidc_or_social_provider"],
        true
    );
}

#[test]
fn explain_json_reports_high_assurance_specific_obligations() {
    let config = minimal_config();
    let explanation = build_explain_json(
        DeploymentProfile::HighAssurance,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(obligations["requires_http_message_signatures"], true);
    assert_eq!(obligations["requires_par"], true);
    assert_eq!(obligations["requires_rar"], true);
    assert_eq!(obligations["requires_dpop"], true);
    assert_eq!(obligations["requires_mtls"], true);
    assert_eq!(obligations["requires_private_key_jwt"], true);
    assert_eq!(obligations["requires_jarm"], true);
    assert_eq!(obligations["requires_signed_request_object"], true);
    assert_eq!(obligations["requires_jwt_introspection"], true);
    assert_eq!(
        obligations["requires_sender_constrained_resource_servers"],
        true
    );
    assert_eq!(
        obligations["requires_remote_kms_hsm_or_pkcs11_keyrings"],
        true
    );
    assert_eq!(obligations["requires_admin_approval"], true);
    assert_eq!(obligations["requires_admin_step_up"], true);
    assert_eq!(obligations["requires_backup"], true);
    assert_eq!(obligations["requires_passkeys"], true);
    assert_eq!(obligations["requires_passwordless_only"], true);
}

#[test]
fn captive_portal_oidc_example_validates_without_eap_tls_material() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../config/usecases/09-network-access/captive-portal-oidc-bridge.yaml");
    let config = QidConfig::from_file(path.to_str().expect("UTF-8 config path"))
        .expect("CAPPORT/OIDC example validates without EAP-TLS files");
    assert_eq!(config.profile, DeploymentProfile::Oidc);
    let network_aaa = &config.realms[0].protocols.network_aaa;
    assert!(network_aaa.capport);
    assert!(!network_aaa.radius);
    assert!(!network_aaa.radius_tls);
    assert!(!network_aaa.eap);
    assert!(!network_aaa.eap_tls);
    assert!(!network_aaa.coa);
    assert!(!network_aaa.accounting);
    assert!(!network_aaa.directory_authority);
    assert!(network_aaa.eap_tls_certificate_path.is_none());
    assert!(network_aaa.eap_tls_private_key_path.is_none());
    assert!(network_aaa.eap_tls_client_ca_path.is_none());
    assert!(network_aaa.eap_tls_client_crl_paths.is_empty());
    assert!(network_aaa.eap_tls_server_ocsp_response_path.is_none());
}

#[test]
fn explain_json_reports_network_aaa_obligations_from_core_validation() {
    let config = minimal_config();
    let explanation = build_explain_json(
        DeploymentProfile::NetworkAaa,
        Some(&config.realms[0]),
        &PolicyContext::default(),
        &DecisionDetails::default(),
        None,
        None,
    )
    .unwrap();

    let obligations = &explanation["deployment_profile"]["obligations"];
    assert_eq!(
        obligations["requires_radius_authentication_transport"],
        true
    );
    assert_eq!(
        obligations["radius_authentication_transports"],
        serde_json::json!({
            "radius": ["radius_authentication_bind"],
            "radius_tls": [
                "radius_tls_bind",
                "radius_tls_certificate_path",
                "radius_tls_private_key_path",
                "radius_tls_client_ca_path",
                "radius_tls_client_fingerprints",
            ],
        }),
    );
    assert_eq!(obligations["requires_eap"], true);
    assert_eq!(obligations["requires_eap_tls"], true);
    assert_eq!(obligations["requires_capport"], true);
    assert_eq!(obligations["requires_coa"], false);
    assert_eq!(obligations["requires_accounting"], true);
    assert_eq!(obligations["requires_directory_authority"], true);
    assert_eq!(obligations["requires_mtls"], true);
    assert_eq!(obligations["requires_shared_secret"], true);
    assert_eq!(obligations["requires_accounting_bind"], true);
    assert_eq!(obligations["requires_coa_bind"], false);
    assert_eq!(obligations["requires_eap_tls_certificate_path"], true);
    assert_eq!(obligations["requires_eap_tls_private_key_path"], true);
    assert_eq!(obligations["requires_eap_tls_client_ca_path"], true);
    assert_eq!(
        obligations["eap_tls_client_revocation_default"],
        "require_crl"
    );
    assert_eq!(obligations["eap_tls_server_ocsp_default"], "required");
    assert_eq!(
        obligations["supports_eap_tls_client_revocation_disabled"],
        true
    );
    assert_eq!(obligations["supports_eap_tls_server_ocsp_optional"], true);
    assert_eq!(
        obligations["requires_eap_tls_client_crl_paths_by_default"],
        true
    );
    assert_eq!(
        obligations["requires_eap_tls_server_ocsp_response_path_by_default"],
        true
    );
    let eap_tls = &explanation["deployment_profile"]["realm_status"]["network_aaa_eap_tls"];
    assert_eq!(eap_tls["enabled"], false);
    assert_eq!(eap_tls["client_revocation_mode"], "require_crl");
    assert_eq!(eap_tls["server_ocsp_mode"], "required");
    assert_eq!(eap_tls["server_ocsp_response_configured"], false);
    assert_eq!(obligations["requires_enabled_directory_authority"], true);
    assert!(obligations.get("requires_radius_dtls").is_none());
    assert!(obligations.get("implemented").is_none());
}

#[test]
fn explain_json_merges_risk_evaluation_into_required_auth_pep_and_audit() {
    let ctx = PolicyContext {
        subject_id: Some("user-1".to_string()),
        resource_action: Some("connect".to_string()),
        resource_host: Some("download.example.test".to_string()),
        pep_registration: Some("egress-main".to_string()),
        risk_score: Some(70),
        ..PolicyContext::default()
    };
    let result = DecisionDetails {
        obligations: Vec::new(),
        context: None,
        decision: Decision::Allow,
        policy_id: "allow-egress".to_string(),
        policy_tags: vec!["qid:allow:allow-egress".to_string()],
        ..DecisionDetails::default()
    };
    let risk = evaluate_risk(&RiskInput {
        subject: Some("user-1".to_string()),
        device_trust: DeviceTrustState::Managed,
        destination_reputation: DestinationReputation::KnownGood,
        pep: Some(PepSignal {
            edge_name: Some("egress-main".to_string()),
            host: Some("download.example.test".to_string()),
            destination_category: Some("newly-registered-domain".to_string()),
            destination_reputation: Some(DestinationReputation::Suspicious),
            ..PepSignal::default()
        }),
        token: Some(TokenSignal {
            sender_constrained: true,
            acr: Some("urn:qid:acr:phishing-resistant".to_string()),
            amr: vec!["webauthn".to_string()],
            ..TokenSignal::default()
        }),
        ..RiskInput::default()
    });

    let explanation = build_explain_json(
        DeploymentProfile::Oidc,
        None,
        &ctx,
        &result,
        None,
        Some(&risk),
    )
    .unwrap();

    assert_eq!(explanation["risk_evaluation"]["outcome"], "force_inspect");
    assert_eq!(explanation["pep_actions"]["force_inspect"], true);
    assert_eq!(explanation["pep_actions"]["cache_bypass"], true);
    assert!(
        explanation["pep_actions"]["policy_tags"]
            .as_array()
            .expect("policy tags")
            .iter()
            .any(|tag| tag == "risk:pep-suspicious-destination")
    );
    assert_eq!(explanation["audit_fields"]["risk_score"], risk.score);
    assert_eq!(explanation["audit_fields"]["risk_outcome"], "force_inspect");
    assert_eq!(explanation["audit_fields"]["audit_level"], "high");

    let step_up_risk = evaluate_risk(&RiskInput {
        device_trust: DeviceTrustState::Unknown,
        destination_reputation: DestinationReputation::Suspicious,
        ..RiskInput::default()
    });
    let explanation = build_explain_json(
        DeploymentProfile::Oidc,
        None,
        &ctx,
        &result,
        None,
        Some(&step_up_risk),
    )
    .unwrap();
    assert_eq!(explanation["required_auth"]["step_up_required"], true);
    assert_eq!(explanation["required_auth"]["acr"], "phr");
    assert_eq!(explanation["required_auth"]["amr"][0], "webauthn");
}

#[test]
fn totp_enrolment_refuses_a_realm_that_does_not_offer_the_factor() {
    let disabled =
        qid_core::plan::RuntimePlan::from_config(&minimal_config()).expect("runtime plan");
    assert!(ensure_totp_offered(&disabled, "corp").is_err());
    assert!(ensure_totp_offered(&disabled, "unknown-realm").is_err());

    let mut config = minimal_config();
    config.realms[0].authentication.mfa.totp.enabled = true;
    let enabled = qid_core::plan::RuntimePlan::from_config(&config).expect("runtime plan");
    assert!(ensure_totp_offered(&enabled, "corp").is_ok());
}

#[test]
fn explain_reports_the_registrations_the_realm_serves() {
    let mut config = minimal_config();
    config.realms[0]
        .pep_registrations
        .registrations
        .push(PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: None,
            capabilities: Vec::new(),
            assertion: ProxyAssertionConfig::default(),
            decision: PepDecisionConfig {
                fail_policy: "deny".to_string(),
                cache: PepDecisionCacheConfig {
                    positive_ttl_seconds: 7,
                    negative_ttl_seconds: 2,
                },
            },
            auth: PepRegistrationAuthConfig::default(),
        });
    let ctx = PolicyContext {
        pep_registration: Some("egress-main".to_string()),
        ..PolicyContext::default()
    };
    let result = DecisionDetails {
        decision: Decision::Deny,
        ..DecisionDetails::default()
    };

    let explanation = build_explain_json(
        DeploymentProfile::EdgePep,
        Some(&config.realms[0]),
        &ctx,
        &result,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        explanation["deployment_profile"]["realm_status"]["pep_registrations"], 0,
        "a realm that disables its registrations serves none of them"
    );

    config.realms[0].pep_registrations.enabled = true;
    let explanation = build_explain_json(
        DeploymentProfile::EdgePep,
        Some(&config.realms[0]),
        &ctx,
        &result,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        explanation["deployment_profile"]["realm_status"]["pep_registrations"],
        1
    );
}

#[test]
fn explain_reports_the_registration_decision_cache_lifetime() {
    let mut config = minimal_config();
    config.realms[0].pep_registrations.enabled = true;
    config.realms[0]
        .pep_registrations
        .registrations
        .push(PepRegistrationConfig {
            name: "egress-main".to_string(),
            audience: None,
            capabilities: Vec::new(),
            assertion: ProxyAssertionConfig::default(),
            decision: PepDecisionConfig {
                fail_policy: "deny".to_string(),
                cache: PepDecisionCacheConfig {
                    positive_ttl_seconds: 7,
                    negative_ttl_seconds: 2,
                },
            },
            auth: PepRegistrationAuthConfig::default(),
        });
    let ctx = PolicyContext {
        pep_registration: Some("egress-main".to_string()),
        ..PolicyContext::default()
    };
    let result = DecisionDetails {
        decision: Decision::Deny,
        ..DecisionDetails::default()
    };
    let explanation = build_explain_json(
        DeploymentProfile::EdgePep,
        Some(&config.realms[0]),
        &ctx,
        &result,
        None,
        None,
    )
    .unwrap();
    assert_eq!(explanation["pep_actions"]["ttl_ms"], 2000);
    assert_eq!(explanation["cacheability"]["negative_ttl_seconds"], 2);
    assert_eq!(explanation["cacheability"]["positive_ttl_seconds"], 7);

    let result = DecisionDetails {
        decision: Decision::Allow,
        ..DecisionDetails::default()
    };
    let explanation = build_explain_json(
        DeploymentProfile::EdgePep,
        Some(&config.realms[0]),
        &ctx,
        &result,
        None,
        None,
    )
    .unwrap();
    assert_eq!(explanation["pep_actions"]["ttl_ms"], 7000);
}

#[test]
fn the_user_credential_calibration_comes_from_the_declared_realm() {
    let mut config = minimal_config();
    config.realms[0].authentication.password.argon2id.memory_kib = 32_768;
    config.realms[0].authentication.password.argon2id.time_cost = 3;
    let context = realm_password_context(&config, "corp").expect("the declared realm");
    let hash = context.hash("test password").unwrap();
    assert!(hash.contains("m=32768,t=3,p=1"));
}

#[test]
fn a_realm_the_configuration_does_not_declare_names_the_requirement() {
    let config = minimal_config();
    let error = realm_password_context(&config, "other")
        .err()
        .expect("an undeclared realm");
    let message = error.to_string();
    assert!(
        message.contains("not declared in the configuration"),
        "{message}"
    );
    assert!(message.contains("configuration file"), "{message}");
}

#[test]
fn a_declared_realm_refuses_an_issuer_the_configuration_does_not_name() {
    let config = minimal_config();
    assert!(realm_issuer_conflict(&config, "corp", "https://id.example.com/realms/corp").is_none());
    let message = realm_issuer_conflict(&config, "corp", "https://id.example.com/realms/corp2")
        .expect("a different issuer must be refused");
    assert!(
        message.contains("declared in the configuration"),
        "{message}"
    );
    assert!(
        message.contains("https://id.example.com/realms/corp"),
        "{message}"
    );
    // A realm the configuration does not declare keeps the issuer the
    // operator named.
    assert!(
        realm_issuer_conflict(&config, "other", "https://id.example.com/realms/other").is_none()
    );
}

#[test]
fn a_declared_client_id_refuses_a_cli_client() {
    let mut config = minimal_config();
    config.realms[0].clients = vec![qid_core::config::StaticClientConfig {
        client_id: "web-app".to_string(),
        id: None,
        client_type: qid_core::models::ClientType::Confidential,
        token_endpoint_auth_method: "client_secret_basic".to_string(),
        client_secret: Some("secret".to_string()),
        client_secret_hash: None,
        mtls_certificate_thumbprints: Vec::new(),
        jwks: qid_core::models::default_client_jwks(),
        redirect_uris: vec!["https://app.example.com/cb".to_string()],
        grant_types: vec!["authorization_code".to_string()],
    }];
    let message = configured_client_conflict(&config, "corp", "web-app")
        .expect("a declared client id must be refused");
    assert!(
        message.contains("declared in the configuration"),
        "{message}"
    );
    assert!(
        configured_client_conflict(&config, "corp", "other-client").is_none(),
        "a client id the configuration does not declare is the CLI's"
    );
    assert!(
        configured_client_conflict(&config, "other-realm", "web-app").is_none(),
        "a client id in another realm is the CLI's"
    );
}

#[test]
fn a_repository_only_realm_is_named_as_needing_a_configuration_declaration() {
    let config = minimal_config();
    assert!(realm_declaration_note(&config, "corp").is_none());
    let note = realm_declaration_note(&config, "other").expect("a repository-only realm");
    assert!(note.contains("stored in the repository only"), "{note}");
    assert!(note.contains("configuration file"), "{note}");
}

#[tokio::test]
async fn tenant_binding_configured_realm_helper_preserves_authority() {
    for sql in [false, true] {
        for configured in [Some("tenant-corp"), None] {
            let dir = std::env::temp_dir().join(format!("qidc-tenant-{}", ulid::Ulid::new()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("store.json");
            let url = if sql {
                format!("sqlite:{}?mode=rwc", dir.join("store.db").display())
            } else {
                path.to_str().unwrap().to_owned()
            };
            let repo = AnyRepository::connect(&url).await.unwrap();
            let mut config = minimal_config();
            config.realms[0].tenant_id = configured.map(str::to_owned);
            let realm = RealmId::from("corp");
            let expected = configured.unwrap_or("default");
            for _ in 0..2 {
                ensure_realm_row(&repo, &config, "corp").await.unwrap();
                assert_eq!(
                    repo.get_realm_tenant(&realm).await.unwrap().as_deref(),
                    Some(expected)
                );
            }
            config.realms[0].tenant_id = None;
            ensure_realm_row(&repo, &config, "corp").await.unwrap();
            assert_eq!(
                repo.get_realm_tenant(&realm).await.unwrap().as_deref(),
                Some(expected)
            );
            let before = if sql {
                None
            } else {
                Some(std::fs::read(&path).unwrap())
            };
            config.realms[0].tenant_id = Some("foreign-tenant".into());
            let error = ensure_realm_row(&repo, &config, "corp").await.unwrap_err();
            assert!(error.to_string().contains("tenant mismatch"), "{error:#}");
            assert_eq!(
                repo.get_realm_tenant(&realm).await.unwrap().as_deref(),
                Some(expected)
            );
            config.realms[0].tenant_id = Some(expected.into());
            config.realms[0].issuer.push_str("/different");
            let error = ensure_realm_row(&repo, &config, "corp").await.unwrap_err();
            assert!(
                error.to_string().contains("stored with issuer"),
                "{error:#}"
            );
            assert_eq!(
                repo.get_realm_issuer(&realm).await.unwrap().as_deref(),
                Some("https://id.example.com/realms/corp")
            );
            if let Some(before) = before {
                // All persisted collections, including audit/membership, remain unchanged.
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            match repo {
                AnyRepository::Sql(repo) => repo.close().await,
                AnyRepository::File(repo) => drop(repo),
            }
            // Release the FileRepository's Windows-exclusive process-lock handle
            // before removing the fixture directory.
            std::fs::remove_dir_all(&dir).unwrap_or_else(|error| {
                panic!("failed to remove {dir:?} (sql={sql}, configured={configured:?}): {error}");
            });
        }
    }
}

#[tokio::test]
async fn tenant_binding_missing_and_unknown_realms_fail_closed() {
    let dir = std::env::temp_dir().join(format!("qidc-tenant-missing-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let url = path.to_str().unwrap();
    let repo = AnyRepository::connect(url).await.unwrap();
    let mut config = minimal_config();
    config.realms[0].tenant_id = Some("tenant-corp".into());
    ensure_realm_row(&repo, &config, "corp").await.unwrap();
    drop(repo);
    let mut stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    stored["store"]["realm_tenants"]
        .as_object_mut()
        .unwrap()
        .remove("corp");
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    let repo = AnyRepository::connect(url).await.unwrap();
    let before = std::fs::read(&path).unwrap();
    for configured in [Some("tenant-corp"), None] {
        config.realms[0].tenant_id = configured.map(str::to_owned);
        let error = ensure_realm_row(&repo, &config, "corp").await.unwrap_err();
        assert!(
            error.to_string().contains("no stored tenant binding"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    config.realms.clear();
    let error = ensure_realm_row(&repo, &config, "corp").await.unwrap_err();
    assert!(
        error.to_string().contains("no stored tenant binding"),
        "{error:#}"
    );
    let error = ensure_realm_row(&repo, &config, "unknown")
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("not in the repository"),
        "{error:#}"
    );
    assert!(
        repo.get_realm_tenant(&RealmId::from("corp"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_realm_issuer(&RealmId::from("unknown"))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}

fn local_grant_args() -> GrantAdmin {
    GrantAdmin {
        realm: "corp".into(),
        subject: "local-user".into(),
        roles: vec!["realm.admin".into(), "auditor".into()],
        reason: "approved local provisioning".into(),
    }
}

#[test]
fn admin_grant_cli_requires_explicit_inputs_and_accepts_no_authentication_evidence() {
    let base = [
        "qidc",
        "admin",
        "grant",
        "--realm",
        "corp",
        "--subject",
        "local-user",
        "--roles",
        "realm.admin,auditor",
        "--reason",
        "approved provisioning",
    ];
    let parsed = CliArgs::try_parse_from(base).unwrap();
    let Command::Admin {
        command: AdminCommand::Grant(args),
    } = parsed.command
    else {
        panic!("expected local Admin grant");
    };
    assert_eq!(args.roles, ["realm.admin", "auditor"]);
    for offset in [3, 5, 7, 9] {
        let mut missing = base.to_vec();
        missing.drain(offset..offset + 2);
        assert!(CliArgs::try_parse_from(missing).is_err());
    }
    for flag in ["--acr", "--amr", "--session-id", "--elevation-expires-at"] {
        let mut forbidden = base.to_vec();
        forbidden.extend([flag, "untrusted"]);
        assert!(CliArgs::try_parse_from(forbidden).is_err());
    }
}

#[tokio::test]
async fn admin_grant_file_and_sqlite_contract() {
    for sql in [false, true] {
        let dir = std::env::temp_dir().join(format!("qidc-grant-{}", ulid::Ulid::new()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let url = if sql {
            format!("sqlite:{}?mode=rwc", dir.join("store.db").display())
        } else {
            path.to_str().unwrap().to_owned()
        };
        let repo = AnyRepository::connect(&url).await.unwrap();
        let mut config = minimal_config();
        config.realms[0].tenant_id = Some("tenant-corp".into());
        ensure_realm_row(&repo, &config, "corp").await.unwrap();
        repo.create_realm(
            &TenantId::from("tenant-foreign"),
            &RealmId::from("foreign"),
            "https://foreign.example.com",
            None,
        )
        .await
        .unwrap();
        for (id, realm) in [("local-user", "corp"), ("foreign-user", "foreign")] {
            repo.create_user(&User {
                id: id.into(),
                realm_id: realm.into(),
                email: None,
                email_verified: false,
                display_name: None,
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            })
            .await
            .unwrap();
        }
        let mut args = local_grant_args();
        for refusal in [
            "unknown-subject",
            "foreign-subject",
            "unknown-realm",
            "unconfigured-realm",
            "missing-realm",
            "tenant-mismatch",
            "issuer-mismatch",
            "invalid-role",
            "empty-roles",
            "blank-role",
            "blank-reason",
        ] {
            let mut rejected = local_grant_args();
            let mut rejected_config = config.clone();
            match refusal {
                "unknown-subject" => rejected.subject = "unknown".into(),
                "foreign-subject" => rejected.subject = "foreign-user".into(),
                "unknown-realm" => rejected.realm = "unknown".into(),
                "unconfigured-realm" => rejected.realm = "foreign".into(),
                "missing-realm" => {
                    rejected.realm = "missing".into();
                    rejected_config.realms[0].id = "missing".into();
                }
                "tenant-mismatch" => {
                    rejected_config.realms[0].tenant_id = Some("tenant-foreign".into())
                }
                "issuer-mismatch" => {
                    rejected_config.realms[0].issuer = "https://wrong.example.com".into()
                }
                "invalid-role" => rejected.roles = vec!["super_admin".into()],
                "empty-roles" => rejected.roles.clear(),
                "blank-role" => rejected.roles = vec![" ".into()],
                "blank-reason" => rejected.reason = " \n\t".into(),
                _ => unreachable!(),
            }
            let before = (!sql).then(|| std::fs::read(&path).unwrap());
            assert!(
                grant_admin(&repo, &rejected_config, &rejected, &new_id())
                    .await
                    .is_err(),
                "{refusal}, sql={sql}"
            );
            for tenant in ["tenant-corp", "tenant-foreign"] {
                for subject in ["local-user", "foreign-user", "unknown"] {
                    assert!(repo.get_admin(tenant, subject).await.unwrap().is_none());
                }
            }
            assert!(repo.list_audit_events(None, 100).await.unwrap().is_empty());
            assert!(
                repo.get_realm_issuer(&RealmId::from("missing"))
                    .await
                    .unwrap()
                    .is_none()
            );
            if let Some(before) = before {
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
        }
        // A real append-only audit-ID conflict forces both backends' required audit to fail.
        let marker = AuditEvent {
            id: "occupied-audit".into(),
            realm_id: Some("corp".into()),
            actor: "test".into(),
            action: "test.marker".into(),
            target_type: "test".into(),
            target_id: "marker".into(),
            reason: "force duplicate audit failure".into(),
            metadata_json: serde_json::json!({}),
            created_at: 1,
            previous_hash: None,
            event_hash: None,
        };
        repo.append_audit_event(&marker).await.unwrap();
        let error = grant_admin(&repo, &config, &args, &marker.id)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("required grant audit failed"),
            "{error:#}"
        );
        assert!(
            repo.get_admin("tenant-corp", "local-user")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(repo.list_audit_events(None, 100).await.unwrap().len(), 1);

        let first = grant_admin(&repo, &config, &args, "first-grant")
            .await
            .unwrap();
        assert_eq!(first.tenant_id, "tenant-corp");
        assert_eq!(first.subject, "local-user");
        assert_eq!(first.roles, args.roles);
        assert!(first.created_at > 0);
        args.roles = vec!["directory.admin".into()];
        config.realms[0].tenant_id = None; // absence is not an explicit conflict
        let updated = grant_admin(&repo, &config, &args, "updated-grant")
            .await
            .unwrap();
        assert_eq!(updated.id, first.id);
        assert_eq!(updated.created_at, first.created_at);
        assert_eq!(updated.roles, args.roles);
        args.roles = vec!["security.admin".into()];
        assert!(
            grant_admin(&repo, &config, &args, &marker.id)
                .await
                .is_err()
        );
        let unchanged = repo
            .get_admin("tenant-corp", "local-user")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.roles, updated.roles);
        assert_eq!(unchanged.id, first.id);
        assert_eq!(unchanged.created_at, first.created_at);
        let events = repo.list_audit_events(None, 100).await.unwrap();
        assert_eq!(events.len(), 3);
        for (id, roles) in [
            ("first-grant", first.roles),
            ("updated-grant", updated.roles),
        ] {
            let event = events.iter().find(|event| event.id == id).unwrap();
            assert_eq!(event.action, "admin.grant.intent");
            assert_eq!(event.actor, "qidc:local-operator");
            assert_eq!(event.realm_id.as_deref(), Some("corp"));
            assert_eq!(event.target_id, first.id);
            assert_eq!(event.reason, args.reason);
            assert_eq!(
                event.metadata_json,
                serde_json::json!({"tenant_id": "tenant-corp", "subject": "local-user", "roles": roles})
            );
        }
        assert!(
            repo.verify_audit_chain(Some(&RealmId::from("corp")))
                .await
                .unwrap()
                .valid
        );
        assert!(repo.list_sessions("corp", None).await.unwrap().is_empty());
        assert!(
            repo.list_sessions("foreign", None)
                .await
                .unwrap()
                .is_empty()
        );
        repo.create_user(&User {
            id: "incumbent-user".into(),
            realm_id: "corp".into(),
            email: None,
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await
        .unwrap();
        let incumbent = Admin {
            id: "incumbent-admin".into(),
            tenant_id: "tenant-corp".into(),
            subject: "incumbent-user".into(),
            roles: vec!["auditor".into()],
            created_at: 7,
        };
        repo.upsert_admin(&incumbent).await.unwrap();
        let mut incumbent_args = local_grant_args();
        incumbent_args.subject = incumbent.subject.clone();
        let replaced = grant_admin(&repo, &config, &incumbent_args, "incumbent-grant")
            .await
            .unwrap();
        assert_eq!(replaced.id, incumbent.id);
        assert_eq!(replaced.created_at, 7);
        assert_eq!(replaced.roles, incumbent_args.roles);
        if sql {
            let pool = sqlx::AnyPool::connect(&url).await.unwrap();
            let counts: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT COUNT(*) FROM admins), (SELECT COUNT(*) FROM sessions), (SELECT COUNT(*) FROM admin_elevations)")
                .fetch_one(&pool).await.unwrap();
            assert_eq!(counts, (2, 0, 0));
            // A stored intent is not a success claim: force only the subsequent upsert to fail.
            sqlx::query("CREATE TRIGGER refuse_admin_update BEFORE UPDATE ON admins BEGIN SELECT RAISE(ABORT, 'forced membership failure'); END")
                .execute(&pool).await.unwrap();
            let error = grant_admin(&repo, &config, &args, "failed-upsert")
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("after intent audit was stored"),
                "{error:#}"
            );
            assert_eq!(repo.list_audit_events(None, 100).await.unwrap().len(), 5);
            assert_eq!(
                repo.get_admin("tenant-corp", "local-user")
                    .await
                    .unwrap()
                    .unwrap()
                    .roles,
                unchanged.roles
            );
            pool.close().await;
        } else {
            let stored: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(stored["store"]["admins"].as_object().unwrap().len(), 2);
            assert!(stored["store"]["sessions"].as_object().unwrap().is_empty());
            assert!(
                stored["store"]["admin_elevations"]
                    .as_object()
                    .unwrap()
                    .is_empty()
            );
        }
        match repo {
            AnyRepository::Sql(repo) => repo.close().await,
            AnyRepository::File(repo) => drop(repo),
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[tokio::test]
async fn admin_grant_missing_file_binding_and_audit_persistence_failure_do_not_grant() {
    let dir = std::env::temp_dir().join(format!("qidc-grant-failure-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.json");
    let url = path.to_str().unwrap();
    let repo = AnyRepository::connect(url).await.unwrap();
    let config = minimal_config();
    ensure_realm_row(&repo, &config, "corp").await.unwrap();
    repo.create_user(&User {
        id: "local-user".into(),
        realm_id: "corp".into(),
        email: None,
        email_verified: false,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .unwrap();
    drop(repo);
    let original = std::fs::read(&path).unwrap();
    let mut stored: serde_json::Value = serde_json::from_slice(&original).unwrap();
    stored["store"]["realm_tenants"]
        .as_object_mut()
        .unwrap()
        .remove("corp");
    std::fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    let repo = AnyRepository::connect(url).await.unwrap();
    let before = std::fs::read(&path).unwrap();
    let error = grant_admin(&repo, &config, &local_grant_args(), "missing-binding")
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("no stored tenant binding"),
        "{error:#}"
    );
    assert!(
        repo.get_admin("default", "local-user")
            .await
            .unwrap()
            .is_none()
    );
    assert!(repo.list_audit_events(None, 100).await.unwrap().is_empty());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(repo);
    std::fs::write(&path, &original).unwrap();
    let repo = AnyRepository::connect(url).await.unwrap();
    // Block the owned stage artifact without relying on OS permission behavior.
    let stage_dir = path.with_added_extension("stage");
    std::fs::create_dir_all(&stage_dir).unwrap();
    std::fs::create_dir(stage_dir.join("current.tmp")).unwrap();
    let error = grant_admin(&repo, &config, &local_grant_args(), "failed-persistence")
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("required grant audit failed"),
        "{error:#}"
    );
    assert!(
        repo.get_admin("default", "local-user")
            .await
            .unwrap()
            .is_none()
    );
    let events = repo.list_audit_events(None, 100).await.unwrap();
    assert_eq!(events.len(), 1); // File append mutates memory before its failed save.
    assert_eq!(events[0].id, "failed-persistence");
    assert_eq!(std::fs::read(&path).unwrap(), original); // disk has neither audit nor grant
    drop(repo);
    let reopened = AnyRepository::connect(url).await.unwrap();
    assert!(
        reopened
            .list_audit_events(None, 100)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        reopened
            .get_admin("default", "local-user")
            .await
            .unwrap()
            .is_none()
    );
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ops_readiness_descriptions_state_no_runtime_guarantee() {
    let readiness = ops_readiness_descriptions();
    let emergency = readiness["emergency_read_only"]
        .as_str()
        .expect("emergency string");
    assert!(
        emergency.contains("restore/orchestration interlock"),
        "{readiness}"
    );
    assert!(emergency.contains("not daemon-enforced"), "{readiness}");
    let backup = readiness["backup"].as_str().expect("backup string");
    assert!(backup.contains("external backup target"), "{readiness}");
    assert!(backup.contains("not evidence a backup ran"), "{readiness}");
    let cluster = readiness["cluster"].as_str().expect("cluster string");
    assert!(cluster.contains("declared topology label"), "{readiness}");
    assert!(
        cluster.contains("not validated active-active HA"),
        "{readiness}"
    );
}

#[test]
fn authoritative_qidc_reports_fail_the_command() {
    for status in ["error", "rejected", "failed"] {
        assert!(
            crate::report_failed(&serde_json::json!({ "status": status })),
            "status {status} must fail"
        );
    }
    for status in ["ok", "warning", "ready", "restored", "dry_run_verified"] {
        assert!(
            !crate::report_failed(&serde_json::json!({ "status": status })),
            "status {status} must pass"
        );
    }
    assert!(!crate::report_failed(&serde_json::json!({ "count": 0 })));
}
