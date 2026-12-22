use super::*;

/// Determinism property: the same input always produces the same decision.
#[tokio::test]
async fn test_native_policy_is_deterministic() {
    let mut engine = NativePolicyEngine::new();
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![
            make_allow_rule("allow-all"),
            make_forbid_rule("forbid-mallory"),
        ],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());
    let ctx = PolicyContext {
        subject_id: Some("mallory".to_string()),
        ..test_context()
    };
    let first = engine.decide(&ctx).await;
    let second = engine.decide(&ctx).await;
    assert_eq!(
        first.decision, second.decision,
        "native policy engine must be deterministic"
    );
    assert_eq!(
        first.policy_id, second.policy_id,
        "native policy engine must produce the same policy_id"
    );
}

/// Differential consistency: NativePolicyEngine with default-deny and
/// no loaded bundle must produce Deny.
#[tokio::test]
async fn test_default_deny_consistent_across_contexts() {
    let engine = NativePolicyEngine::new();
    // No bundle loaded → engine uses default_decision = Deny.
    let ctx_a = PolicyContext {
        subject_id: Some("user-a".to_string()),
        ..test_context()
    };
    let ctx_b = PolicyContext {
        subject_id: Some("user-b".to_string()),
        ..test_context()
    };
    assert_eq!(
        engine.decide(&ctx_a).await.decision,
        Decision::Deny,
        "no-bundle Native must default-deny"
    );
    assert_eq!(
        engine.decide(&ctx_b).await.decision,
        Decision::Deny,
        "no-bundle Native must default-deny for any subject"
    );
}

fn allow_rule(name: &str, conditions: Vec<Condition>) -> Rule {
    Rule {
        name: name.to_string(),
        rule_type: RuleType::Allow,
        action: "*".to_string(),
        resource_host: None,
        conditions,
        expression: None,
        rate_limit_profile: None,
        inject_headers: None,
        pep: PepPolicyActions::default(),
    }
}

fn number_condition(field: &str, op: &str, value: u64) -> Condition {
    Condition {
        field: field.to_string(),
        op: op.to_string(),
        value: Value::Number(value.into()),
    }
}

#[tokio::test]
async fn absent_risk_and_age_cannot_satisfy_allow_rule() {
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![allow_rule(
                "low-risk-fresh",
                vec![
                    number_condition("risk.score", "<=", 10),
                    number_condition("auth.age_seconds", "<", 300),
                ],
            )],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    // Missing evidence is not zero risk or fresh authentication.
    assert_eq!(
        engine.decide(&test_context()).await.decision,
        Decision::Deny
    );
    let fresh = PolicyContext {
        risk_score: Some(5),
        auth_age_seconds: Some(100),
        ..test_context()
    };
    assert_eq!(engine.decide(&fresh).await.decision, Decision::Allow);
    let stale = PolicyContext {
        risk_score: Some(5),
        auth_age_seconds: Some(1_000),
        ..test_context()
    };
    assert_eq!(engine.decide(&stale).await.decision, Decision::Deny);
}

#[tokio::test]
async fn negation_over_absent_evidence_does_not_match() {
    let mut engine = NativePolicyEngine::new();
    let mut rule = allow_rule("not-high-risk", vec![]);
    rule.expression = Some(Expression::Not {
        not: Box::new(Expression::Condition(Condition {
            field: "risk.score".to_string(),
            op: ">".to_string(),
            value: Value::Number(100.into()),
        })),
    });
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![rule],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    // Unknown risk is neither established low nor high: no match.
    assert_eq!(
        engine.decide(&test_context()).await.decision,
        Decision::Deny
    );
    let low = PolicyContext {
        risk_score: Some(50),
        ..test_context()
    };
    assert_eq!(engine.decide(&low).await.decision, Decision::Allow);
    let high = PolicyContext {
        risk_score: Some(200),
        ..test_context()
    };
    assert_eq!(engine.decide(&high).await.decision, Decision::Deny);
}

#[tokio::test]
async fn indeterminate_restrictive_rules_fail_closed_without_overmatching() {
    let mut unknown_risk = make_forbid_rule("block-high-risk");
    unknown_risk.conditions = vec![number_condition("risk.score", ">", 100)];

    let mut missing_host = make_forbid_rule("forbid-any-host");
    missing_host.resource_host = Some("*".to_string());

    let missing_action = make_forbid_rule("forbid-any-action");

    let mut missing_action_expression = make_forbid_rule("forbid-action-expression");
    missing_action_expression.expression = Some(Expression::MatchAction {
        action: "test.read".to_string(),
    });

    let mut unrelated_action = make_forbid_rule("unrelated-action");
    unrelated_action.action = "write".to_string();
    unrelated_action.resource_host = Some("*".to_string());

    let mut missing_host_step_up = make_forbid_rule("step-up-any-host");
    missing_host_step_up.rule_type = RuleType::StepUp;
    missing_host_step_up.resource_host = Some("*".to_string());

    let mut unknown_operator = make_forbid_rule("forbid-unknown-operator");
    unknown_operator.conditions = vec![Condition {
        field: "acr".to_string(),
        op: "eqauls".to_string(),
        value: Value::String("high".to_string()),
    }];

    let cases = vec![
        (
            "unknown risk condition",
            unknown_risk,
            test_context(),
            Decision::Deny,
            "block-high-risk",
        ),
        (
            "missing host",
            missing_host,
            PolicyContext {
                resource_action: Some("test.read".to_string()),
                ..PolicyContext::default()
            },
            Decision::Deny,
            "forbid-any-host",
        ),
        (
            "missing action",
            missing_action,
            PolicyContext::default(),
            Decision::Deny,
            "forbid-any-action",
        ),
        (
            "missing action expression",
            missing_action_expression,
            PolicyContext::default(),
            Decision::Deny,
            "forbid-action-expression",
        ),
        (
            "known action mismatch",
            unrelated_action,
            PolicyContext {
                resource_action: Some("test.read".to_string()),
                ..PolicyContext::default()
            },
            Decision::Allow,
            "allow-all",
        ),
        (
            "step-up with missing host",
            missing_host_step_up,
            PolicyContext {
                resource_action: Some("test.read".to_string()),
                ..PolicyContext::default()
            },
            Decision::Deny,
            "step-up-any-host",
        ),
        (
            "unknown condition operator",
            unknown_operator,
            PolicyContext {
                acr: Some("high".to_string()),
                ..test_context()
            },
            Decision::Deny,
            "forbid-unknown-operator",
        ),
    ];

    for (name, restrictive_rule, ctx, expected_decision, expected_policy) in cases {
        let mut engine = NativePolicyEngine::new();
        engine.load(
            PolicyBundle {
                version: "1".to_string(),
                rules: vec![make_allow_rule("allow-all"), restrictive_rule],
                default_decision: Decision::Allow,
            },
            "test".to_string(),
        );

        let details = engine.decide(&ctx).await;
        assert_eq!(details.decision, expected_decision, "case: {name}");
        assert_eq!(details.policy_id, expected_policy, "case: {name}");
    }
}

#[tokio::test]
async fn allow_default_applies_after_restrictive_rule_is_proven_not_applicable() {
    let mut forbid_write = make_forbid_rule("forbid-write");
    forbid_write.action = "write".to_string();
    forbid_write.resource_host = Some("*".to_string());

    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![forbid_write],
            default_decision: Decision::Allow,
        },
        "test".to_string(),
    );

    // A known action mismatch proves the forbid does not apply; the
    // missing host cannot make that unrelated restriction applicable.
    let ctx = PolicyContext {
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    };
    let details = engine.decide(&ctx).await;
    assert_eq!(details.decision, Decision::Allow);
    assert_eq!(details.policy_id, "test");
    assert!(details.matched_rules.is_empty());
}

#[tokio::test]
async fn no_match_honors_configured_default_decision() {
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![allow_rule(
                "finance-only",
                vec![Condition {
                    field: "group".to_string(),
                    op: "equals".to_string(),
                    value: Value::String("finance".to_string()),
                }],
            )],
            default_decision: Decision::StepUp,
        },
        "test".to_string(),
    );

    let details = engine.decide(&test_context()).await;
    assert_eq!(details.decision, Decision::StepUp);
    assert!(
        details
            .policy_tags
            .contains(&"qid:default-step_up".to_string())
    );
    assert!(
        details
            .trace
            .iter()
            .any(|line| line.contains("default step_up")),
        "trace must name the applied default, got: {:?}",
        details.trace
    );
}

#[test]
fn decision_names_round_trip_and_reject_unknown() {
    for decision in [
        Decision::Allow,
        Decision::Deny,
        Decision::StepUp,
        Decision::ConsentRequired,
        Decision::LocalResponse,
        Decision::ApprovalRequired,
        Decision::Quarantine,
        Decision::AuditOnly,
        Decision::Conditional,
    ] {
        assert_eq!(Decision::parse(decision.as_str()), Some(decision));
    }
    assert_eq!(Decision::parse("bogus"), None);
    assert_eq!(Decision::parse(""), None);
    assert_eq!(Decision::parse("ALLOW"), None);
}

fn expression_rule(name: &str, expression: Expression) -> Rule {
    Rule {
        name: name.to_string(),
        rule_type: RuleType::Allow,
        action: "*".to_string(),
        resource_host: None,
        conditions: vec![],
        expression: Some(expression),
        rate_limit_profile: None,
        inject_headers: None,
        pep: PepPolicyActions::default(),
    }
}

fn risk_above(value: u64) -> Expression {
    Expression::Condition(Condition {
        field: "risk.score".to_string(),
        op: ">".to_string(),
        value: Value::Number(value.into()),
    })
}

fn group_is(name: &str) -> Expression {
    Expression::Condition(Condition {
        field: "group".to_string(),
        op: "equals".to_string(),
        value: Value::String(name.to_string()),
    })
}

#[tokio::test]
async fn or_with_absent_evidence_stays_unknown() {
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![expression_rule(
                "risky-or-finance",
                Expression::Or {
                    or: vec![risk_above(100), group_is("finance")],
                },
            )],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    // Absent risk with a non-matching group is unknown, not a match:
    // absence must not satisfy a disjunction.
    assert_eq!(
        engine.decide(&test_context()).await.decision,
        Decision::Deny
    );
    let finance = PolicyContext {
        groups: vec!["finance".to_string()],
        ..test_context()
    };
    assert_eq!(engine.decide(&finance).await.decision, Decision::Allow);
    let risky = PolicyContext {
        risk_score: Some(200),
        ..test_context()
    };
    assert_eq!(engine.decide(&risky).await.decision, Decision::Allow);
}

#[tokio::test]
async fn and_with_absent_evidence_stays_unknown() {
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![expression_rule(
                "risky-finance",
                Expression::And {
                    and: vec![risk_above(100), group_is("finance")],
                },
            )],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    assert_eq!(
        engine.decide(&test_context()).await.decision,
        Decision::Deny
    );
    let both = PolicyContext {
        groups: vec!["finance".to_string()],
        risk_score: Some(200),
        ..test_context()
    };
    assert_eq!(engine.decide(&both).await.decision, Decision::Allow);
    // Established counter-evidence still denies the conjunction even
    // when the other input is absent.
    let low_unknown_group = PolicyContext {
        risk_score: Some(10),
        ..test_context()
    };
    assert_eq!(
        engine.decide(&low_unknown_group).await.decision,
        Decision::Deny
    );
}

#[tokio::test]
async fn negation_over_conjunction_with_absent_evidence_does_not_match() {
    let mut engine = NativePolicyEngine::new();
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![expression_rule(
                "not-risky-finance",
                Expression::Not {
                    not: Box::new(Expression::And {
                        and: vec![risk_above(100), group_is("finance")],
                    }),
                },
            )],
            default_decision: Decision::Deny,
        },
        "test".to_string(),
    );

    // And(absent, true) is unknown, so its negation is unknown too:
    // absent evidence never satisfies the rule through negation.
    let finance_unknown_risk = PolicyContext {
        groups: vec!["finance".to_string()],
        ..test_context()
    };
    assert_eq!(
        engine.decide(&finance_unknown_risk).await.decision,
        Decision::Deny
    );
    // Established counter-evidence annihilates the conjunction even
    // with the other input absent, so the negation matches soundly.
    assert_eq!(
        engine.decide(&test_context()).await.decision,
        Decision::Allow
    );
    let plain = PolicyContext {
        groups: vec!["engineering".to_string()],
        risk_score: Some(10),
        ..test_context()
    };
    assert_eq!(engine.decide(&plain).await.decision, Decision::Allow);
}
