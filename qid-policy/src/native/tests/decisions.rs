use super::*;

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

#[tokio::test]
async fn test_pep_actions_are_loaded_from_matching_rule() {
    let bundle = parse_policy_bundle(serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "finance-egress",
            "type": "allow",
            "action": "forward.connect",
            "resource_host": "*.finance.example.com",
            "pep": {
                "override_upstream": "https://finance-upstream.example.com",
                "timeout_override_ms": 2500,
                "mirror_upstreams": ["https://mirror.example.com"],
                "force_inspect": true,
                "force_tunnel": false,
                "cache_bypass": true
            }
        }]
    }));
    let mut engine = NativePolicyEngine::new();
    engine.load(bundle, "test".to_string());

    let result = engine
        .decide(&PolicyContext {
            resource_action: Some("forward.connect".to_string()),
            resource_host: Some("api.finance.example.com".to_string()),
            ..PolicyContext::default()
        })
        .await;

    assert_eq!(result.decision, Decision::Allow);
    assert_eq!(
        result.pep.override_upstream.as_deref(),
        Some("https://finance-upstream.example.com")
    );
    assert_eq!(result.pep.timeout_override_ms, Some(2500));
    assert_eq!(
        result.pep.mirror_upstreams,
        vec!["https://mirror.example.com"]
    );
    assert_eq!(result.pep.force_inspect, Some(true));
    assert_eq!(result.pep.force_tunnel, Some(false));
    assert_eq!(result.pep.cache_bypass, Some(true));
}

#[tokio::test]
async fn test_pep_actions_accept_canonical_rule_field() {
    let bundle = parse_policy_bundle(serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "pep-egress",
            "type": "allow",
            "action": "forward.connect",
            "pep": {
                "force_tunnel": true
            },
            "conditions": [{
                "field": "pep_registration",
                "op": "equals",
                "value": "egress-main"
            }]
        }]
    }));
    let mut engine = NativePolicyEngine::new();
    engine.load(bundle, "test".to_string());

    let result = engine
        .decide(&PolicyContext {
            resource_action: Some("forward.connect".to_string()),
            pep_registration: Some("egress-main".to_string()),
            ..PolicyContext::default()
        })
        .await;

    assert_eq!(result.decision, Decision::Allow);
    assert_eq!(result.pep.force_tunnel, Some(true));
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
