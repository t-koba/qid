use super::*;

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
