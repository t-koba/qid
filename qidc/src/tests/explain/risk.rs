use super::*;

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
