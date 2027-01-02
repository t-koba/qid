use super::super::pep::{pep_decision_obligations, qid_decision_obligation};
use super::*;

#[test]
pub(super) fn pep_decision_request_wire_shape_is_qid_owned() {
    let json = serde_json::json!({
        "schema_id": PEP_DECISION_REQUEST_SCHEMA_ID,
        "request_id": "req-1",
        "traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        "principal": {
            "id": "alice@example.com",
            "groups": ["finance"],
            "roles": ["analyst"],
            "entitlements": ["app:erp:read"],
            "device_id": "device-1",
            "posture": ["managed"],
            "assurance_level": "phr"
        },
        "resource": {
            "id": "finance.example.com",
            "host": "finance.example.com",
            "path": "/",
            "port": 443,
            "sni": "finance.example.com"
        },
        "operation": {
            "name": "connect",
            "method": "CONNECT"
        },
        "pep": {
            "registration": "egress-main",
            "capabilities": [
                { "effect": "local_response" },
                { "effect": "inject_headers" }
            ]
        },
        "risk": {
            "score": 7,
            "destination_category": "banking",
            "destination_reputation": "known-good",
            "destination_application": "erp"
        },
        "context": {
            "route": "corp-egress"
        },
        "auth_assertions": {
            "realm": "test",
            "audience": "urn:qid:pep:test/egress-main",
            "capabilities": ["local_response"]
        }
    });

    let req: PepDecisionRequest = serde_json::from_value(json).unwrap();

    assert_eq!(req.proxy.proxy_name, "egress-main");
    assert_eq!(req.proxy.action.as_deref(), Some("connect"));
    assert_eq!(
        req.identity
            .as_ref()
            .and_then(|identity| identity.user.as_deref()),
        Some("alice@example.com")
    );
    assert!(req.declared_capabilities.contains("local_response"));
    assert!(req.declared_capabilities.contains("inject_headers"));

    let json = serde_json::json!({
        "request_id": "req-1",
        "edge": { "name": "egress-main" },
        "traffic": { "host": "finance.example.com", "method": "CONNECT" }
    });

    let err = serde_json::from_value::<PepDecisionRequest>(json).unwrap_err();
    let message = err.to_string();
    assert!(message.contains("unknown field") || message.contains("missing field"));
}

#[test]
pub(super) fn pep_decision_request_without_principal_stays_anonymous() {
    let resource = serde_json::json!({
        "id": "finance.example.com",
        "host": "finance.example.com"
    });
    for principal in [None, Some(serde_json::json!({}))] {
        let mut json = serde_json::json!({
            "resource": resource,
            "operation": { "name": "connect" },
            "pep": { "registration": "egress-main" }
        });
        if let Some(principal) = principal {
            json["principal"] = principal;
        }
        let req: PepDecisionRequest = serde_json::from_value(json).unwrap();
        assert!(req.identity.is_none());

        let advisory = pep_decision_risk_advisory(&req);
        assert!(
            advisory
                .policy_tags
                .iter()
                .any(|tag| tag == "risk:anonymous"),
            "{:?}",
            advisory.policy_tags
        );
        assert!(
            !advisory.policy_tags.iter().any(|tag| {
                tag == "risk:missing-device" || tag == "risk:non-phishing-resistant-auth"
            }),
            "{:?}",
            advisory.policy_tags
        );
    }
}

#[test]
pub(super) fn unrecognized_destination_reputation_is_unknown_risk() {
    let known_good = pep_decision_risk_advisory(&request());
    let mut req = request();
    req.destination.as_mut().expect("destination").reputation = Some("malicous".to_string());

    let advisory = pep_decision_risk_advisory(&req);
    assert!(advisory.score > known_good.score);
    assert!(
        advisory
            .policy_tags
            .iter()
            .any(|tag| tag == "risk:unknown-destination"),
        "{:?}",
        advisory.policy_tags
    );
    assert!(
        !advisory
            .policy_tags
            .iter()
            .any(|tag| tag.starts_with("risk:destination-reputation:")),
        "{:?}",
        advisory.policy_tags
    );
}

#[test]
pub(super) fn authzen_request_serde_contract() {
    let json = serde_json::json!({
        "subject": {
            "type": "user",
            "id": "alice@example.com",
            "properties": {},
            "future_subject_field": "ignore-me"
        },
        "action": {
            "name": "document.read",
            "properties": {},
            "future_action_field": 1
        },
        "resource": {
            "type": "document",
            "id": "doc-1",
            "properties": {},
            "future_resource_field": true
        },
        "context": {},
        "future_top_level_field": { "nested": true }
    });
    let req: AuthZenEvaluationRequest =
        serde_json::from_value(json).expect("AuthZEN receivers must ignore unknown fields");
    assert_eq!(req.action.expect("action").name, "document.read");

    // §7: absent top-level subject/action/resource parse as boxcar defaults
    // inherited by `evaluations` items; single-mode evaluation rejects them
    // at the handler instead of the extractor.
    let missing = serde_json::json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "action": { "name": "read" }
    });
    let req: AuthZenEvaluationRequest =
        serde_json::from_value(missing).expect("absent resource parses as a boxcar default");
    assert!(req.resource.is_none());

    let mistyped_resource = serde_json::json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "action": { "name": "read" },
        "resource": "document"
    });
    assert!(serde_json::from_value::<AuthZenEvaluationRequest>(mistyped_resource).is_err());

    let mut mistyped = serde_json::json!({
        "subject": { "type": "user", "id": "alice@example.com" },
        "action": { "name": 7 },
        "resource": { "type": "document", "id": "doc-1" }
    });
    assert!(serde_json::from_value::<AuthZenEvaluationRequest>(mistyped.clone()).is_err());

    mistyped["action"]["name"] = serde_json::json!("read");
    serde_json::from_value::<AuthZenEvaluationRequest>(mistyped).expect("valid request");
}

#[test]
pub(super) fn authzen_request_maps_to_policy_context() {
    let ctx = authzen_policy_context(&authzen_request()).unwrap();

    assert_eq!(ctx.subject_id.as_deref(), Some("alice@example.com"));
    assert_eq!(ctx.groups, vec!["finance", "engineering"]);
    assert_eq!(ctx.acr.as_deref(), Some("phr"));
    assert_eq!(ctx.resource_action.as_deref(), Some("document.read"));
    assert_eq!(ctx.resource_host.as_deref(), Some("finance.example.com"));
    assert_eq!(ctx.risk_score, Some(10));

    let mut nested = authzen_request();
    nested
        .subject
        .as_mut()
        .expect("subject")
        .properties
        .remove("acr");
    nested.context.remove("risk_score");
    nested.context.insert(
        "auth".to_string(),
        serde_json::json!({"acr": "mfa", "age_seconds": 45}),
    );
    nested
        .context
        .insert("risk".to_string(), serde_json::json!({"score": 7}));
    let nested = authzen_policy_context(&nested).unwrap();
    assert_eq!(nested.acr.as_deref(), Some("mfa"));
    assert_eq!(nested.auth_age_seconds, Some(45));
    assert_eq!(nested.risk_score, Some(7));

    let mut flat = authzen_request();
    flat.subject
        .as_mut()
        .expect("subject")
        .properties
        .remove("acr");
    flat.context
        .insert("acr".to_string(), serde_json::json!("pwd"));
    flat.context
        .insert("auth_age_seconds".to_string(), serde_json::json!(12));
    let flat = authzen_policy_context(&flat).unwrap();
    assert_eq!(flat.acr.as_deref(), Some("pwd"));
    assert_eq!(flat.auth_age_seconds, Some(12));

    let mut invalid = authzen_request();
    invalid.action.as_mut().expect("action").name = " ".to_string();
    let err = authzen_policy_context(&invalid).unwrap_err();
    assert!(err.message().contains("action.name"));
}

#[test]
pub(super) fn authzen_policy_context_rejects_malformed_list_properties() {
    for (name, value) in [
        ("groups", serde_json::json!("admin")),
        ("roles", serde_json::json!(["admin", 7])),
        ("entitlements", serde_json::json!({"read": true})),
    ] {
        let mut request = authzen_request();
        request
            .subject
            .as_mut()
            .expect("subject")
            .properties
            .insert(name.to_string(), value);
        let error = authzen_policy_context(&request).unwrap_err();
        assert!(error.message().contains(name), "{error}");
        assert!(error.message().contains("array of strings"), "{error}");
    }

    let mut request = authzen_request();
    request
        .context
        .insert("posture".to_string(), serde_json::json!("managed"));
    let error = authzen_policy_context(&request).unwrap_err();
    assert!(error.message().contains("posture"), "{error}");
}

#[test]
pub(super) fn pep_decision_cache_key_covers_identity_and_decision_inputs() {
    let key = pep_decision_cache_key(&request(), "policy-rev-1").unwrap();
    let rendered = key
        .render(&CacheBackendConfig {
            kind: CacheBackendKind::Redis,
            endpoints: vec!["redis://127.0.0.1:6379".to_string()],
            key_prefix: "qid".to_string(),
            ttl_seconds: 30,
        })
        .unwrap();

    assert!(rendered.starts_with("qid:pep_decision:"));
    assert!(!rendered.contains("alice@example.com"));
    assert!(!rendered.contains("finance.example.com"));
    assert_ne!(
        key.digest,
        pep_decision_cache_key(&request(), "policy-rev-2")
            .unwrap()
            .digest
    );

    let digest =
        |req: &PepDecisionRequest| pep_decision_cache_key(req, "policy-rev-1").unwrap().digest;
    let original = digest(&request());
    assert_eq!(original, digest(&request()));

    let mut req = request();
    req.adapter_realm_id = Some("other-realm".to_string());
    assert_ne!(original, digest(&req), "adapter realm");
    req.adapter_realm_id = None;
    assert_ne!(original, digest(&req), "absent adapter realm");

    let mut req = request();
    req.identity.as_mut().unwrap().roles.clear();
    assert_ne!(original, digest(&req), "roles");

    let mut req = request();
    req.identity.as_mut().unwrap().entitlements.clear();
    assert_ne!(original, digest(&req), "entitlements");

    let mut req = request();
    req.risk_score = Some(0);
    let explicit_zero = digest(&req);
    assert_ne!(original, explicit_zero, "explicit risk score");
    req.risk_score = None;
    assert_ne!(explicit_zero, digest(&req), "absent risk score");

    let mut req = request();
    req.context
        .insert("auth_age_seconds".to_string(), serde_json::json!(60));
    let flat_age = digest(&req);
    assert_ne!(original, flat_age, "auth age");
    req.context.clear();
    req.context
        .insert("auth".to_string(), serde_json::json!({"age_seconds": 60}));
    assert_eq!(flat_age, digest(&req), "nested auth age alias");
    req.context
        .insert("auth".to_string(), serde_json::json!({"age_seconds": 900}));
    assert_ne!(flat_age, digest(&req), "different auth age");

    // Identity presence affects the computed risk even when all fields are empty.
    req.identity = Some(IdentityInfo {
        user: None,
        groups: vec![],
        roles: vec![],
        entitlements: vec![],
        device_id: None,
        posture: vec![],
        auth_strength: None,
    });
    let empty_identity = digest(&req);
    req.identity = None;
    assert_ne!(empty_identity, digest(&req), "absent identity");

    let mut req = request();
    let mut capabilities: Vec<_> = req.adapter_capabilities.iter().cloned().collect();
    capabilities.sort_unstable();
    req.adapter_capabilities = capabilities.iter().cloned().collect();
    let original = digest(&req);
    req.adapter_capabilities = capabilities.into_iter().rev().collect();
    assert_eq!(original, digest(&req), "capability insertion order");

    let declared_capabilities = std::mem::take(&mut req.declared_capabilities);
    assert_eq!(original, digest(&req), "request-declared capabilities");

    req.declared_capabilities = declared_capabilities;
    assert!(req.adapter_capabilities.remove("local_response"));
    assert_ne!(original, digest(&req), "local registration capabilities");
}

#[test]
pub(super) fn pep_decision_response_does_not_expose_qpx_effect_shape() {
    let mut response = response("allow", 30_000, true);
    response.obligations.push(qid_decision_obligation(
        "inject_headers",
        serde_json::json!({ "request_set": { "x-qid-user": "alice" } }),
    ));

    let value = serde_json::to_value(response).unwrap();

    assert_eq!(value["schema_id"], PEP_DECISION_RESPONSE_SCHEMA_ID);
    assert!(value.get("inject_headers").is_none());
    assert!(value.get("local_response").is_none());
    assert!(value.get("override_upstream").is_none());
    assert_eq!(value["obligations"][0]["name"], "inject_headers");
}

#[test]
pub(super) fn pep_decision_obligations_follow_capabilities_and_policy_actions() {
    let details = DecisionDetails {
        decision: Decision::Allow,
        policy_id: "policy-1".to_string(),
        inject_headers: Some(HashMap::from([(
            "x-qid-user".to_string(),
            "alice".to_string(),
        )])),
        ..DecisionDetails::default()
    };
    let risk = PepDecisionRiskAdvisory {
        score: 7,
        force_inspect: None,
        force_tunnel: None,
        rate_limit_profile: None,
        cache_bypass: None,
        policy_tags: Vec::new(),
    };

    let err = pep_decision_obligations(&details, &risk, "decision-1", &HashSet::new()).unwrap_err();
    assert!(err.message().contains("inject_headers"));

    let obligations = pep_decision_obligations(
        &details,
        &risk,
        "decision-1",
        &normalize_string_capabilities(&["inject_headers".to_string()]),
    )
    .unwrap();
    assert_eq!(obligations[0].name, "inject_headers");

    let details = DecisionDetails {
        decision: Decision::Deny,
        policy_id: "policy-1".to_string(),
        pep: PepPolicyActions {
            force_inspect: Some(true),
            ..PepPolicyActions::default()
        },
        ..DecisionDetails::default()
    };
    let risk = PepDecisionRiskAdvisory {
        score: 80,
        force_inspect: None,
        force_tunnel: None,
        rate_limit_profile: None,
        cache_bypass: Some(true),
        policy_tags: vec!["risk:high".to_string()],
    };
    let capabilities = normalize_string_capabilities(&[
        "local_response".to_string(),
        "force_inspect".to_string(),
        "cache_bypass".to_string(),
    ]);

    let obligations =
        pep_decision_obligations(&details, &risk, "decision-1", &capabilities).unwrap();

    assert!(
        obligations
            .iter()
            .any(|obligation| obligation.name == "local_response")
    );
    assert!(
        obligations
            .iter()
            .any(|obligation| obligation.name == "force_inspect")
    );
    assert!(
        obligations
            .iter()
            .any(|obligation| obligation.name == "cache_bypass")
    );
}

#[test]
pub(super) fn pep_decision_cache_put_respects_cacheable_flag() {
    assert!(
        pep_decision_cache_put(
            &request(),
            &response("allow", 30_000, false),
            "policy-rev-1"
        )
        .unwrap()
        .is_none()
    );

    let put = pep_decision_cache_put(&request(), &response("allow", 30_000, true), "policy-rev-1")
        .unwrap()
        .unwrap();
    assert_eq!(put.ttl_seconds, 30);
    let cached: PepDecisionResponse = serde_json::from_slice(&put.value).unwrap();
    assert_eq!(cached.schema_id, PEP_DECISION_RESPONSE_SCHEMA_ID);
}
