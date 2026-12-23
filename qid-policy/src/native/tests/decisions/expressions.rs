use super::super::super::*;
use super::super::*;

#[tokio::test]
async fn test_expression_and_operator() {
    let mut engine = NativePolicyEngine::new();
    let expr = Expression::And {
        and: vec![
            Expression::Condition(Condition {
                field: "group".to_string(),
                op: "equals".to_string(),
                value: Value::String("admin".to_string()),
            }),
            Expression::Condition(Condition {
                field: "acr".to_string(),
                op: "equals".to_string(),
                value: Value::String("2".to_string()),
            }),
        ],
    };
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "admin-high-acr".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(expr),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let matching = PolicyContext {
        groups: vec!["admin".to_string()],
        acr: Some("2".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&matching).await.decision, Decision::Allow);

    let not_matching = PolicyContext {
        groups: vec!["admin".to_string()],
        acr: Some("1".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&not_matching).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_expression_or_operator() {
    let expr = Expression::Or {
        or: vec![
            Expression::Condition(Condition {
                field: "group".to_string(),
                op: "equals".to_string(),
                value: Value::String("admin".to_string()),
            }),
            Expression::Condition(Condition {
                field: "group".to_string(),
                op: "equals".to_string(),
                value: Value::String("superadmin".to_string()),
            }),
        ],
    };
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "admin-or-superadmin".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(expr),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    let mut engine = NativePolicyEngine::new();
    engine.load(bundle, "test".to_string());

    let matching = PolicyContext {
        groups: vec!["superadmin".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&matching).await.decision, Decision::Allow);

    let not_matching = PolicyContext {
        groups: vec!["user".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&not_matching).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_expression_not_operator() {
    let expr = Expression::Not {
        not: Box::new(Expression::Condition(Condition {
            field: "group".to_string(),
            op: "equals".to_string(),
            value: Value::String("blocked".to_string()),
        })),
    };
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "not-blocked".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(expr),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    let mut engine = NativePolicyEngine::new();
    engine.load(bundle, "test".to_string());

    let matching = PolicyContext {
        groups: vec!["admin".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&matching).await.decision, Decision::Allow);

    let blocked = PolicyContext {
        groups: vec!["blocked".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&blocked).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_expression_conditions_fallback() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "legacy-rule".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![Condition {
                field: "group".to_string(),
                op: "equals".to_string(),
                value: Value::String("legacy".to_string()),
            }],
            expression: None,
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let matching = PolicyContext {
        groups: vec!["legacy".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&matching).await.decision, Decision::Allow);

    let not_matching = PolicyContext {
        groups: vec!["other".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&not_matching).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_field_path_resolves_dotted_context_path() {
    let ctx = PolicyContext {
        groups: vec!["finance".to_string()],
        entitlements: vec!["app:erp:read".to_string()],
        posture: vec!["managed".to_string()],
        acr: Some("phishing-resistant".to_string()),
        risk_score: Some(30),
        resource_host: Some("api.finance.example.com".to_string()),
        resource_action: Some("egress.connect".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(
        ctx.resolve_field_path("group"),
        Some(vec![Value::String("finance".to_string())])
    );
    assert_eq!(
        ctx.resolve_field_path("device.posture"),
        Some(vec![Value::String("managed".to_string())])
    );
    assert_eq!(
        ctx.resolve_field_path("entitlements"),
        Some(vec![Value::String("app:erp:read".to_string())])
    );
    assert_eq!(
        ctx.resolve_field_path("auth.acr"),
        Some(vec![Value::String("phishing-resistant".to_string())])
    );
    assert_eq!(
        ctx.resolve_field_path("risk.score"),
        Some(vec![Value::Number(30.into())])
    );
    assert_eq!(
        ctx.resolve_field_path("resource.host"),
        Some(vec![Value::String("api.finance.example.com".to_string())])
    );
    // Absent inputs resolve to absence, never to favorable stand-ins.
    let empty = PolicyContext::default();
    assert_eq!(empty.resolve_field_path("risk.score"), None);
    assert_eq!(empty.resolve_field_path("auth.age_seconds"), None);
    assert_eq!(empty.resolve_field_path("subject"), None);
    assert_eq!(empty.resolve_field_path("group"), Some(vec![]));
    assert_eq!(empty.resolve_field_path("no.such.field"), None);
    assert!(ctx.in_group("finance"));
    assert!(!ctx.in_group("engineering"));
    assert!(ctx.action_matches("egress.connect"));
    assert!(!ctx.action_matches("app.read"));
    assert!(ctx.host_matches("*.finance.example.com"));
    assert!(!ctx.host_matches("*.engineering.example.com"));
}

#[tokio::test]
async fn test_expression_in_group_shortcut() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "group-rule".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::InGroup {
                in_group: "finance".to_string(),
            }),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        groups: vec!["finance".to_string()],
        resource_action: Some("document.read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Allow);
    let not_member = PolicyContext {
        groups: vec!["engineering".to_string()],
        resource_action: Some("document.read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&not_member).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_expression_action_shortcut() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "action-rule".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::MatchAction {
                action: "egress.connect".to_string(),
            }),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        resource_action: Some("egress.connect".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Allow);
    let wrong_action = PolicyContext {
        resource_action: Some("app.read".to_string()),
        ..PolicyContext::default()
    };
    assert_eq!(engine.decide(&wrong_action).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_expression_field_path_with_like_operator() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "host-rule".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::Condition(Condition {
                field: "resource.host".to_string(),
                op: "like".to_string(),
                value: Value::String("*.finance.example.com".to_string()),
            })),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        resource_host: Some("api.finance.example.com".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Allow);
    let wrong_host = PolicyContext {
        resource_host: Some("evil.example.com".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&wrong_host).await.decision, Decision::Deny);
}

// --- ReBAC integration tests ---
