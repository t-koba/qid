use super::super::super::*;
use super::super::*;

#[tokio::test]
async fn test_allow_decision() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![make_allow_rule("test-allow")],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    };
    let result = engine.decide(&ctx).await;
    assert_eq!(result.decision, Decision::Allow);
    assert_eq!(result.policy_id, "test-allow");
}

#[tokio::test]
async fn wildcard_rules_require_present_action_and_constrained_host() {
    let mut rule = make_allow_rule("wildcard-all");
    rule.resource_host = Some("*".to_string());
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![rule],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    let missing_action = PolicyContext {
        resource_host: Some("api.example.com".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(
        engine.decide(&missing_action).await.decision,
        Decision::Deny
    );

    let missing_host = PolicyContext {
        resource_action: Some("document.read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&missing_host).await.decision, Decision::Deny);

    let present_inputs = PolicyContext {
        resource_action: Some("document.read".to_string()),
        resource_host: Some("api.example.com".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(
        engine.decide(&present_inputs).await.decision,
        Decision::Allow
    );
}

#[tokio::test]
async fn test_default_deny() {
    let engine = NativePolicyEngine::new();
    let ctx = PolicyContext::default();
    let result = engine.decide(&ctx).await;
    assert_eq!(result.decision, Decision::Deny);
}

#[tokio::test]
async fn test_forbid_overrides_allow() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![make_allow_rule("allow-all"), make_forbid_rule("forbid-all")],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    };
    let result = engine.decide(&ctx).await;
    assert_eq!(result.decision, Decision::Deny);
    assert_eq!(result.policy_id, "forbid-all");
}

#[tokio::test]
async fn test_action_specific_rule() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "read-only".to_string(),
            rule_type: RuleType::Allow,
            action: "read".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: None,
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx_read = PolicyContext {
        resource_action: Some("read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&ctx_read).await.decision, Decision::Allow);
    let ctx_write = PolicyContext {
        resource_action: Some("write".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&ctx_write).await.decision, Decision::Deny);
}
