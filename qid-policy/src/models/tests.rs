use super::*;
use serde_json::json;

fn bundle(value: serde_json::Value) -> PolicyBundle {
    serde_json::from_value(value).expect("test bundle must parse")
}

#[test]
fn named_actions_enumerates_resource_action_conditions() {
    let bundle = bundle(json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [
            {
                "name": "equals-condition",
                "type": "allow",
                "action": "execute",
                "conditions": [
                    {"field": "resource.action", "op": "equals", "value": "read"}
                ]
            },
            {
                "name": "in-array-condition",
                "type": "allow",
                "action": "*",
                "conditions": [
                    {"field": "resource.action", "op": "in", "value": ["write", "delete"]}
                ]
            },
            {
                "name": "context-prefix-condition",
                "type": "allow",
                "action": "other",
                "conditions": [
                    {"field": "context.resource.action", "op": "==", "value": "publish"}
                ]
            },
            {
                "name": "nested-expression-conditions",
                "type": "allow",
                "action": "*",
                "expression": {
                    "and": [
                        {"field": "resource.action", "op": "equals", "value": "share"},
                        {"field": "subject_id", "op": "equals", "value": "share"}
                    ]
                }
            },
            {
                "name": "or-nested-condition",
                "type": "allow",
                "action": "*",
                "expression": {
                    "or": [
                        {"field": "context.resource.action", "op": "contains", "value": "audit"},
                        {"field": "resource.action", "op": "member_of", "value": "archive"}
                    ]
                }
            },
            {
                "name": "not-nested-condition",
                "type": "allow",
                "action": "*",
                "expression": {
                    "not": {"field": "resource.action", "op": "has", "value": "review"}
                }
            },
            {
                "name": "export-condition",
                "type": "allow",
                "action": "*",
                "expression": {
                    "field": "context.resource.action", "op": "equals", "value": "export"
                }
            },
            {
                "name": "literal-star-and-globs",
                "type": "allow",
                "action": "*",
                "conditions": [
                    {"field": "resource.action", "op": "equals", "value": "*"}
                ],
                "expression": {
                    "or": [
                        {"field": "resource.action", "op": "like", "value": "adm*"},
                        {"field": "resource.action", "op": "matches", "value": "read*"},
                        {"field": "resource.action", "op": "equals", "value": "*"},
                        {"field": "subject_id", "op": "equals", "value": "ignored-field"}
                    ]
                }
            }
        ]
    }));
    assert_eq!(
        bundle.named_actions(),
        vec![
            "*".to_string(),
            "archive".to_string(),
            "audit".to_string(),
            "delete".to_string(),
            "execute".to_string(),
            "export".to_string(),
            "other".to_string(),
            "publish".to_string(),
            "read".to_string(),
            "review".to_string(),
            "share".to_string(),
            "write".to_string(),
        ]
    );
}

#[test]
fn named_actions_ignores_unrelated_fields_and_patterns() {
    let bundle = bundle(json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [
            {
                "name": "unrelated",
                "expression": {"action": "*"},
                "type": "allow",
                "action": "*",
                "conditions": [
                    {"field": "subject_id", "op": "equals", "value": "someone"},
                    {"field": "resource.action", "op": "like", "value": "read*"},
                    {"field": "risk.score", "op": "lt", "value": 3}
                ]
            }
        ]
    }));
    assert!(bundle.named_actions().is_empty());
}
