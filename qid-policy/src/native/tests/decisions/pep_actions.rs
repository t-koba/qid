use super::super::super::*;
use super::super::*;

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
