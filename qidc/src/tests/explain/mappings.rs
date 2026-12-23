use super::*;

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
