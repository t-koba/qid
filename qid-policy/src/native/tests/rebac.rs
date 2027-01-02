use super::*;

/// A mock ReBAC evaluator that returns true when the relationship
/// tuple exists in its internal map.
struct MockRebacEvaluator {
    /// Map from "namespace:object_id#relation:subject_namespace:subject_id" -> allowed
    tuples: std::collections::HashMap<String, bool>,
}

#[async_trait::async_trait]
impl RebacEvaluator for MockRebacEvaluator {
    async fn check(
        &self,
        namespace: &str,
        object_id: &str,
        relation: &str,
        subject_namespace: &str,
        subject_id: &str,
    ) -> qid_core::error::QidResult<bool> {
        let key = format!("{namespace}:{object_id}#{relation}:{subject_namespace}:{subject_id}");
        Ok(self.tuples.get(&key).copied().unwrap_or(false))
    }
}

#[tokio::test]
async fn test_rebac_check_expression_allows_when_tuple_exists() {
    let mut tuples = std::collections::HashMap::new();
    tuples.insert("doc:doc-1#owner:user:alice".to_string(), true);
    let evaluator = Arc::new(MockRebacEvaluator { tuples });

    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "owner-access".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::RebacCheck {
                namespace: "doc".to_string(),
                object_id: "doc-1".to_string(),
                relation: "owner".to_string(),
                subject_namespace: "user".to_string(),
            }),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = PolicyContext {
        subject_id: Some("alice".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Allow);
}

#[tokio::test]
async fn test_rebac_check_expression_denies_when_tuple_missing() {
    let tuples = std::collections::HashMap::new(); // empty
    let evaluator = Arc::new(MockRebacEvaluator { tuples });

    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "owner-access".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::RebacCheck {
                namespace: "doc".to_string(),
                object_id: "doc-1".to_string(),
                relation: "owner".to_string(),
                subject_namespace: "user".to_string(),
            }),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = PolicyContext {
        subject_id: Some("bob".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_rebac_check_expression_denies_when_no_subject_id() {
    let tuples = std::collections::HashMap::new();
    let evaluator = Arc::new(MockRebacEvaluator { tuples });

    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![Rule {
            name: "owner-access".to_string(),
            rule_type: RuleType::Allow,
            action: "*".to_string(),
            resource_host: None,
            conditions: vec![],
            expression: Some(Expression::RebacCheck {
                namespace: "doc".to_string(),
                object_id: "doc-1".to_string(),
                relation: "owner".to_string(),
                subject_namespace: "user".to_string(),
            }),
            rate_limit_profile: None,
            inject_headers: None,
            pep: PepPolicyActions::default(),
        }],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = test_context(); // no subject_id
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_rebac_forbid_overrides_allow() {
    let mut tuples = std::collections::HashMap::new();
    tuples.insert("doc:doc-1#viewer:user:mallory".to_string(), true);
    let evaluator = Arc::new(MockRebacEvaluator { tuples });

    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![
            Rule {
                name: "block-mallory".to_string(),
                rule_type: RuleType::Forbid,
                action: "*".to_string(),
                resource_host: None,
                conditions: vec![],
                expression: Some(Expression::RebacCheck {
                    namespace: "doc".to_string(),
                    object_id: "doc-1".to_string(),
                    relation: "viewer".to_string(),
                    subject_namespace: "user".to_string(),
                }),
                rate_limit_profile: None,
                inject_headers: None,
                pep: PepPolicyActions::default(),
            },
            Rule {
                name: "allow-all".to_string(),
                rule_type: RuleType::Allow,
                action: "*".to_string(),
                resource_host: None,
                conditions: vec![],
                expression: None,
                rate_limit_profile: None,
                inject_headers: None,
                pep: PepPolicyActions::default(),
            },
        ],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = PolicyContext {
        subject_id: Some("mallory".to_string()),
        ..test_context()
    };
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Deny);
    assert_eq!(engine.decide(&ctx).await.policy_id, "block-mallory");
}

/// Evaluator that always reports a storage failure. The expression
/// evaluator must map it to unknown, never to evidence.
struct FailingRebacEvaluator;

#[async_trait::async_trait]
impl RebacEvaluator for FailingRebacEvaluator {
    async fn check(
        &self,
        _namespace: &str,
        _object_id: &str,
        _relation: &str,
        _subject_namespace: &str,
        _subject_id: &str,
    ) -> qid_core::error::QidResult<bool> {
        Err(qid_core::error::QidError::Storage {
            message: "rebac unavailable".to_string(),
        })
    }
}

#[tokio::test]
async fn test_rebac_forbid_fails_closed_on_evaluator_error() {
    let mut forbid = make_forbid_rule("rebac-unavailable");
    forbid.expression = Some(Expression::RebacCheck {
        namespace: "doc".to_string(),
        object_id: "doc-1".to_string(),
        relation: "viewer".to_string(),
        subject_namespace: "user".to_string(),
    });

    let evaluator = Arc::new(FailingRebacEvaluator);
    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    engine.load(
        PolicyBundle {
            version: "1".to_string(),
            rules: vec![make_allow_rule("allow-all"), forbid],
            default_decision: Decision::Allow,
        },
        "test".to_string(),
    );

    let ctx = PolicyContext {
        subject_id: Some("alice".to_string()),
        ..test_context()
    };
    let details = engine.decide(&ctx).await;
    assert_eq!(details.decision, Decision::Deny);
    assert_eq!(details.policy_id, "rebac-unavailable");
}

fn negated_rebac_allow_rule() -> Rule {
    Rule {
        name: "non-member-access".to_string(),
        rule_type: RuleType::Allow,
        action: "*".to_string(),
        resource_host: None,
        conditions: vec![],
        expression: Some(Expression::Not {
            not: Box::new(Expression::RebacCheck {
                namespace: "doc".to_string(),
                object_id: "doc-1".to_string(),
                relation: "viewer".to_string(),
                subject_namespace: "user".to_string(),
            }),
        }),
        rate_limit_profile: None,
        inject_headers: None,
        pep: PepPolicyActions::default(),
    }
}

#[tokio::test]
async fn test_negated_rebac_check_does_not_match_on_evaluator_error() {
    let evaluator = Arc::new(FailingRebacEvaluator);
    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![negated_rebac_allow_rule()],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = PolicyContext {
        subject_id: Some("alice".to_string()),
        ..test_context()
    };
    // Unknown under negation stays unknown: no match, default Deny holds.
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Deny);
}

#[tokio::test]
async fn test_negated_rebac_check_matches_on_established_false() {
    let tuples = std::collections::HashMap::new(); // Ok(false): established absence
    let evaluator = Arc::new(MockRebacEvaluator { tuples });
    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(evaluator);
    let bundle = PolicyBundle {
        version: "1".to_string(),
        rules: vec![negated_rebac_allow_rule()],
        default_decision: Decision::Deny,
    };
    engine.load(bundle, "test".to_string());

    let ctx = PolicyContext {
        subject_id: Some("bob".to_string()),
        ..test_context()
    };
    // Genuine Ok(false) is counter-evidence, so the negation satisfies the rule.
    assert_eq!(engine.decide(&ctx).await.decision, Decision::Allow);
}
