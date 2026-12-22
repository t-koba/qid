use super::*;
use crate::models::{Condition, Decision, Expression, PolicyBundle, PolicyContext, RuleType};
use serde_json::Value;

fn test_context() -> PolicyContext {
    PolicyContext {
        resource_action: Some("test.read".to_string()),
        ..PolicyContext::default()
    }
}

fn make_allow_rule(name: &str) -> Rule {
    Rule {
        name: name.to_string(),
        rule_type: RuleType::Allow,
        action: "*".to_string(),
        resource_host: None,
        conditions: vec![],
        expression: None,
        rate_limit_profile: None,
        inject_headers: None,
        pep: PepPolicyActions::default(),
    }
}

fn make_forbid_rule(name: &str) -> Rule {
    Rule {
        name: name.to_string(),
        rule_type: RuleType::Forbid,
        action: "*".to_string(),
        resource_host: None,
        conditions: vec![],
        expression: None,
        rate_limit_profile: None,
        inject_headers: None,
        pep: PepPolicyActions::default(),
    }
}

fn parse_policy_bundle(value: serde_json::Value) -> PolicyBundle {
    match serde_json::from_value(value) {
        Ok(bundle) => bundle,
        Err(err) => panic!("policy bundle test fixture must be valid: {err}"),
    }
}

mod decisions;
mod rebac;
mod semantics;
