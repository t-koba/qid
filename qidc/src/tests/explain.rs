use super::*;

#[test]
fn explain_json_includes_client_token_pep_claim_and_audit_fields() {
    let mut config = qid_core::test_helpers::corp_config();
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
    let mut config = qid_core::test_helpers::corp_config();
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
    let config = qid_core::test_helpers::corp_config();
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
    let config = qid_core::test_helpers::corp_config();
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
    let config = qid_core::test_helpers::corp_config();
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
    let config = qid_core::test_helpers::corp_config();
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
    let config = qid_core::test_helpers::corp_config();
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
