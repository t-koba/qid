use super::super::super::*;
use super::super::*;

#[tokio::test]
async fn test_condition_group_match() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "admin-access".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![Condition {
                field: "group".to_string(),
                op: "equals".to_string(),
                value: Value::String("admin".to_string()),
            }],
            expression: None,
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        groups: vec!["admin".to_string()],
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    };
    let result = engine.decide(&ctx).await;
    assert_eq!(result.decision, Decision::Allow);

    let ctx_no_admin = PolicyContext {
        groups: vec!["user".to_string()],
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    };
    let result_no_admin = engine.decide(&ctx_no_admin).await;
    assert_eq!(result_no_admin.decision, Decision::Deny);
}

#[tokio::test]
async fn in_condition_with_string_value_checks_the_named_field() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "admin-role-access".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![Condition {
                field: "roles".to_string(),
                op: "in".to_string(),
                value: Value::String("admin".to_string()),
            }],
            expression: None,
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    // A matching group must not stand in for the required role.
    let group_only = PolicyContext {
        groups: vec!["admin".to_string()],
        roles: vec![],
        ..test_context()
    };
    assert_eq!(engine.decide(&group_only).await.decision, Decision::Deny);

    // The named field with the required value grants access.
    let with_role = PolicyContext {
        groups: vec![],
        roles: vec!["admin".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&with_role).await.decision, Decision::Allow);
}

#[tokio::test]
async fn entitlement_conditions_resolve_the_context_list() {
    let mut allow_reader = make_allow_rule("allow-erp-reader");
    allow_reader.conditions = vec![Condition {
        field: "entitlements".to_string(),
        op: "contains".to_string(),
        value: Value::String("app:erp:read".to_string()),
    }];
    let mut forbid_admin = make_forbid_rule("forbid-admin-entitlement");
    forbid_admin.conditions = vec![Condition {
        field: "entitlement".to_string(),
        op: "equals".to_string(),
        value: Value::String("app:admin".to_string()),
    }];
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![allow_reader, forbid_admin],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    let reader = PolicyContext {
        entitlements: vec!["app:erp:read".to_string()],
        ..test_context()
    };
    let details = engine.decide(&reader).await;
    assert_eq!(details.decision, Decision::Allow);
    assert_eq!(details.policy_id, "allow-erp-reader");

    let admin = PolicyContext {
        entitlements: vec!["app:erp:read".to_string(), "app:admin".to_string()],
        ..test_context()
    };
    let details = engine.decide(&admin).await;
    assert_eq!(details.decision, Decision::Deny);
    assert_eq!(details.policy_id, "forbid-admin-entitlement");

    let unentitled = PolicyContext {
        entitlements: vec!["app:erp:write".to_string()],
        ..test_context()
    };
    let details = engine.decide(&unentitled).await;
    assert_eq!(details.decision, Decision::Deny);
    assert_eq!(details.policy_id, "test");
}

#[tokio::test]
async fn like_conditions_match_every_resolved_value() {
    let mut forbid_admin = make_forbid_rule("forbid-admin-group");
    forbid_admin.conditions = vec![Condition {
        field: "groups".to_string(),
        op: "like".to_string(),
        value: Value::String("admin*".to_string()),
    }];
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![make_allow_rule("allow-all"), forbid_admin],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    // The matching group is not first in the list; the forbid rule must
    // still apply to the whole multi-valued field.
    let later_admin = PolicyContext {
        groups: vec!["staff".to_string(), "admin-root".to_string()],
        ..test_context()
    };
    let details = engine.decide(&later_admin).await;
    assert_eq!(details.decision, Decision::Deny);
    assert_eq!(details.policy_id, "forbid-admin-group");

    let ordinary = PolicyContext {
        groups: vec!["staff".to_string(), "viewer".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&ordinary).await.decision, Decision::Allow);
}

#[tokio::test]
async fn test_condition_numeric_thresholds_compare_faithfully() {
    fn condition(op: &str, threshold: Value) -> Condition {
        Condition {
            field: "risk_score".to_string(),
            op: op.to_string(),
            value: threshold,
        }
    }
    fn ctx_with_score(score: u64) -> PolicyContext {
        PolicyContext {
            risk_score: Some(score),
            ..test_context()
        }
    }
    let frac = |f: f64| Value::Number(serde_json::Number::from_f64(f).unwrap());
    let int = |u: u64| Value::Number(serde_json::Number::from(u));

    // Fractional thresholds must not coerce to zero: 0 gte 0.5 is false,
    // 10 lt 10.5 is true, 10 gt 10.5 is false.
    assert_eq!(
        condition_matches(&condition("gte", frac(0.5)), &ctx_with_score(0)),
        Some(false)
    );
    assert_eq!(
        condition_matches(&condition("lt", frac(10.5)), &ctx_with_score(10)),
        Some(true)
    );
    assert_eq!(
        condition_matches(&condition("gt", frac(10.5)), &ctx_with_score(10)),
        Some(false)
    );
    assert_eq!(
        condition_matches(&condition("gt", frac(10.5)), &ctx_with_score(11)),
        Some(true)
    );
    // Negative thresholds compare faithfully against unsigned scores.
    let neg = Value::Number(serde_json::Number::from(-1i64));
    assert_eq!(
        condition_matches(&condition("gt", neg.clone()), &ctx_with_score(10)),
        Some(true)
    );
    assert_eq!(
        condition_matches(&condition("lt", neg), &ctx_with_score(10)),
        Some(false)
    );
    // Large integers stay exact: u64 precision must survive comparison.
    // (A float-only comparison would round both sides to the same f64.)
    assert_eq!(
        condition_matches(
            &condition("gt", int(u64::MAX - 1)),
            &ctx_with_score(u64::MAX)
        ),
        Some(true)
    );
    assert_eq!(
        condition_matches(&condition("gte", int(u64::MAX)), &ctx_with_score(u64::MAX)),
        Some(true)
    );
    // Non-numeric thresholds never match a numeric comparison.
    assert_eq!(
        condition_matches(
            &condition("gt", Value::String("80".to_string())),
            &ctx_with_score(90)
        ),
        Some(false)
    );
    // Scalar numeric membership compares against the resolved number, and
    // list membership keeps working.
    assert_eq!(
        condition_matches(&condition("in", int(80)), &ctx_with_score(80)),
        Some(true)
    );
    assert_eq!(
        condition_matches(&condition("member_of", int(80)), &ctx_with_score(81)),
        Some(false)
    );
    assert_eq!(
        condition_matches(
            &condition("in", Value::Array(vec![int(80), int(81)])),
            &ctx_with_score(81)
        ),
        Some(true)
    );
}

#[tokio::test]
async fn test_forbid_rule_with_fractional_threshold() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![
            Rule {
                name: "fractional-risk".to_string(),
                rule_type: RuleType::Forbid,
                action: "*".to_string(),
                resource_host: None,
                conditions: vec![Condition {
                    field: "risk_score".to_string(),
                    op: "gt".to_string(),
                    value: Value::Number(serde_json::Number::from_f64(10.5).unwrap()),
                }],
                expression: None,
                rate_limit_profile: None,
                inject_headers: None,
                pep: PepPolicyActions::default(),
            },
            make_allow_rule("allow-all"),
        ],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let below = PolicyContext {
        risk_score: Some(10),
        ..test_context()
    };
    assert_eq!(engine.decide(&below).await.decision, Decision::Allow);
    let above = PolicyContext {
        risk_score: Some(11),
        ..test_context()
    };
    assert_eq!(engine.decide(&above).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_condition_numeric_operators() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![
            Rule {
                name: "high-risk".to_string(),
                rule_type: RuleType::Forbid,
                action: "*".to_string(),
                resource_host: None,
                conditions: vec![Condition {
                    field: "risk_score".to_string(),
                    op: "gt".to_string(),
                    value: Value::Number(serde_json::Number::from(80u64)),
                }],
                expression: None,
                rate_limit_profile: None,
                inject_headers: None,
                pep: PepPolicyActions::default(),
            },
            make_allow_rule("allow-all"),
        ],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let high_risk = PolicyContext {
        risk_score: Some(90),
        ..test_context()
    };
    assert_eq!(engine.decide(&high_risk).await.decision, Decision::Deny);
    let low_risk = PolicyContext {
        risk_score: Some(10),
        ..test_context()
    };
    assert_eq!(engine.decide(&low_risk).await.decision, Decision::Allow);
}
