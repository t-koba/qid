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
