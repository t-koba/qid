use super::*;
use qid_core::config::DecisionCacheClass;
use qid_ops::{CacheBackendConfig, CacheBackendKind};
use qid_policy::{DecisionDetails, PepPolicyActions};

/// A temporary store: the repository holds the `.lock` file in the directory,
/// so fields drop in declaration order to release it before Windows removes the
/// directory.
struct TempRepo {
    repo: qid_storage::FileRepository,
    _dir: tempfile::TempDir,
}

async fn temp_file_repository() -> TempRepo {
    let dir = tempfile::tempdir().expect("test repository directory");
    let path = dir.path().join("store.json");
    let repo = qid_storage::FileRepository::new(path.to_str().expect("valid temp path"))
        .await
        .expect("file repository");
    repo.migrate().await.expect("file repository migration");
    TempRepo { repo, _dir: dir }
}

/// Owns a shared state and the store behind it. State and router handles
/// obtained from `state()` must be released before this fixture goes out of
/// scope; field order then guarantees the repository closes before its files
/// are removed.
struct StateFixture {
    state: Arc<SharedState<qid_storage::FileRepository>>,
    _repo: TempRepo,
}

impl StateFixture {
    fn state(&self) -> Arc<SharedState<qid_storage::FileRepository>> {
        Arc::clone(&self.state)
    }
}

fn request() -> PepDecisionRequest {
    PepDecisionRequest {
        schema_id: PEP_DECISION_REQUEST_SCHEMA_ID.to_string(),
        request_id: Some("req-1".to_string()),
        traceparent: Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".to_string()),
        proxy: ProxyInfo {
            proxy_name: "egress-main".to_string(),
            action: Some("connect".to_string()),
        },
        request: Some(RequestInfo {
            dst_port: Some(443),
            host: Some("finance.example.com".to_string()),
            sni: Some("finance.example.com".to_string()),
            method: Some("CONNECT".to_string()),
            path: Some("/".to_string()),
        }),
        identity: Some(IdentityInfo {
            user: Some("alice@example.com".to_string()),
            groups: vec!["finance".to_string()],
            roles: vec!["analyst".to_string()],
            entitlements: vec!["app:erp:read".to_string()],
            device_id: Some("device-1".to_string()),
            posture: vec!["managed".to_string()],
            auth_strength: Some("phr".to_string()),
        }),
        destination: Some(DestinationInfo {
            category: Some("banking".to_string()),
            reputation: Some("known-good".to_string()),
            application: Some("erp".to_string()),
        }),
        risk_score: Some(7),
        context: HashMap::new(),
        extensions: HashMap::new(),
        auth_assertions: Some(PepAuthAssertions {
            realm: Some("test".to_string()),
            audience: Some("urn:qid:pep:test/egress-main".to_string()),
            capabilities: vec!["local_response".to_string()],
        }),
        declared_capabilities: normalize_string_capabilities(&["local_response".to_string()]),
        adapter_capabilities: normalize_string_capabilities(&[
            "inject_headers".to_string(),
            "local_response".to_string(),
            "override_upstream".to_string(),
            "force_inspect".to_string(),
            "force_tunnel".to_string(),
            "cache_bypass".to_string(),
            "rate_limit".to_string(),
        ]),
        adapter_realm_id: Some("test".to_string()),
        adapter_tenant_id: Some("tenant-1".to_string()),
    }
}

fn authzen_request() -> AuthZenEvaluationRequest {
    AuthZenEvaluationRequest {
        subject: Some(AuthZenEntity {
            r#type: "user".to_string(),
            id: "alice@example.com".to_string(),
            properties: HashMap::from([
                (
                    "groups".to_string(),
                    serde_json::json!(["finance", "engineering"]),
                ),
                ("acr".to_string(), serde_json::json!("phr")),
            ]),
        }),
        action: Some(AuthZenAction {
            name: "document.read".to_string(),
            properties: HashMap::new(),
        }),
        resource: Some(AuthZenEntity {
            r#type: "document".to_string(),
            id: "finance.example.com".to_string(),
            properties: HashMap::from([(
                "host".to_string(),
                serde_json::json!("finance.example.com"),
            )]),
        }),
        context: HashMap::from([("risk_score".to_string(), serde_json::json!(10))]),
        evaluations: None,
        options: None,
    }
}

fn response(decision: &str, ttl_ms: u64, cacheable: bool) -> PepDecisionResponse {
    PepDecisionResponse {
        schema_id: PEP_DECISION_RESPONSE_SCHEMA_ID.to_string(),
        decision: decision.to_string(),
        decision_id: "decision-1".to_string(),
        policy_id: "policy-1".to_string(),
        policy_revision: "policy-rev-1".to_string(),
        ttl_ms,
        cacheable,
        decision_scope: "request".to_string(),
        obligations: Vec::new(),
        audit: PepDecisionAuditInfo {
            severity: "normal".to_string(),
            policy_id: "policy-1".to_string(),
            policy_tags: vec!["qid:allow:policy-1".to_string()],
            risk_score: Some(7),
        },
        extensions: HashMap::new(),
    }
}

#[test]
fn pep_decision_request_accepts_qid_owned_shape() {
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
}

#[test]
fn pep_decision_request_rejects_old_qpx_shape() {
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
fn authzen_request_ignores_unknown_fields_for_forward_compat() {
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
}

#[test]
fn authzen_request_maps_to_policy_context() {
    let ctx = authzen_policy_context(&authzen_request()).unwrap();

    assert_eq!(ctx.subject_id.as_deref(), Some("alice@example.com"));
    assert_eq!(ctx.groups, vec!["finance", "engineering"]);
    assert_eq!(ctx.acr.as_deref(), Some("phr"));
    assert_eq!(ctx.resource_action.as_deref(), Some("document.read"));
    assert_eq!(ctx.resource_host.as_deref(), Some("finance.example.com"));
    assert_eq!(ctx.risk_score, Some(10));

    let mut invalid = authzen_request();
    invalid.action.as_mut().expect("action").name = " ".to_string();
    let err = authzen_policy_context(&invalid).unwrap_err();
    assert!(err.message().contains("action.name"));
}

#[test]
fn pep_decision_cache_key_hashes_identity_material() {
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
}

#[test]
fn pep_decision_cache_key_distinguishes_decision_inputs() {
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
}

#[test]
fn pep_decision_cache_key_uses_only_the_local_capability_set() {
    let digest =
        |req: &PepDecisionRequest| pep_decision_cache_key(req, "policy-rev-1").unwrap().digest;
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
fn pep_decision_response_does_not_expose_qpx_effect_shape() {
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
fn pep_decision_obligations_fail_closed_when_capability_is_missing() {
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
}

#[test]
fn pep_decision_obligations_preserve_qid_owned_policy_actions() {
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
fn pep_decision_cache_put_respects_cacheable_flag() {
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

#[test]
fn the_registration_names_the_lifetime_of_each_decision_class() {
    let config = cache_ttl_test_config(Some((2, 7)));
    let registration = config.realms[0]
        .pep_registrations
        .registrations
        .iter()
        .find(|registration| registration.name == "egress-main")
        .expect("the registration");
    assert_eq!(
        registration
            .decision
            .cache
            .ttl_ms(DecisionCacheClass::Positive),
        7_000
    );
    assert_eq!(
        registration
            .decision
            .cache
            .ttl_ms(DecisionCacheClass::Negative),
        2_000
    );
}

fn rebac_test_config() -> QidConfig {
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {"id": "realm-a", "issuer": "https://proxy.example.com/realm-a", "tenant_id": "tenant-a",
             "policy": {"default_decision": "step_up"}},
            {"id": "realm-b", "issuer": "https://proxy.example.com/realm-b"},
            {"id": "realm-c", "issuer": "https://proxy.example.com/realm-c",
             "policy": {"default_decision": "bogus"}}
        ]
    }))
    .expect("test config must deserialize")
}

#[test]
fn rebac_scope_prefers_realm_tenant() {
    let config = rebac_test_config();
    assert_eq!(rebac_scope_for_realm(&config, "realm-a"), "tenant-a");
}

#[test]
fn rebac_scope_falls_back_to_realm_without_tenant() {
    let config = rebac_test_config();
    assert_eq!(rebac_scope_for_realm(&config, "realm-b"), "realm-b");
    assert_eq!(
        rebac_scope_for_realm(&config, "unknown-realm"),
        "unknown-realm"
    );
}

#[test]
fn fallback_bundle_uses_realm_default_decision() {
    let config = rebac_test_config();
    let bundle = fallback_bundle_for_realm(&config, "realm-a").unwrap();
    assert!(bundle.rules.is_empty());
    assert_eq!(
        bundle.default_decision,
        qid_policy::Decision::StepUp,
        "realm default must be honored, not silently denied"
    );
    let plain = fallback_bundle_for_realm(&config, "realm-b").unwrap();
    assert_eq!(plain.default_decision, qid_policy::Decision::Deny);
    let unknown = fallback_bundle_for_realm(&config, "unknown-realm").unwrap();
    assert_eq!(unknown.default_decision, qid_policy::Decision::Deny);
    assert!(
        fallback_bundle_for_realm(&config, "realm-c").is_err(),
        "unknown default_decision values must fail loudly"
    );
}

#[tokio::test]
async fn rebac_tenant_tuples_drive_pep_decisions_without_cross_tenant_leak() {
    let config = rebac_test_config();
    let store = temp_file_repository().await;
    let repo = store.repo.clone();

    // Tuple as stored by the tenant-scoped admin API (`{tenant}::{namespace}`).
    qid_iga::write_tuples(
        &repo,
        &[qid_core::models::RelationshipTuple {
            namespace: "tenant-a::document".to_string(),
            object_id: "doc-1".to_string(),
            relation: "viewer".to_string(),
            subject_namespace: "tenant-a::user".to_string(),
            subject_id: "alice".to_string(),
            subject_relation: String::new(),
            created_at_epoch_seconds: qid_core::util::now_seconds(),
        }],
    )
    .await
    .expect("relationship tuple write");

    // Same unscoped ReBAC allow rule for both realms; only the tenant scope differs.
    let compiled = serde_json::json!({
        "version": "1",
        "default_decision": "deny",
        "rules": [{
            "name": "rebac-viewer",
            "type": "allow",
            "action": "*",
            "expression": {
                "namespace": "document",
                "object_id": "doc-1",
                "relation": "viewer",
                "subject_namespace": "user"
            }
        }]
    });
    for (realm_id, id) in [("realm-a", "bundle-a"), ("realm-b", "bundle-b")] {
        repo.create_policy_bundle(&qid_core::models::PolicyBundle {
            id: id.to_string(),
            realm_id: realm_id.to_string(),
            name: "rebac-bundle".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json: compiled.clone(),
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");
    }

    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-rebac-tenant-isolation",
    ));
    let state = SharedState::new(config, Arc::new(repo), signer, serde_json::json!({}))
        .expect("shared state");

    let ctx = PolicyContext {
        subject_id: Some("alice".to_string()),
        ..PolicyContext::default()
    };

    // Both the cold DB path and the cached path must attach the evaluator.
    for realm in ["realm-a", "realm-b"] {
        let expected = if realm == "realm-a" {
            Decision::Allow
        } else {
            Decision::Deny
        };
        for _ in 0..2 {
            let engine = load_policy_engine(&state, realm)
                .await
                .expect("engine loads");
            assert_eq!(
                engine.decide(&ctx).await.decision,
                expected,
                "{realm} stays isolated"
            );
        }
    }
}

fn pep_adapter_config(enabled: bool) -> QidConfig {
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {
                "id": "test",
                "issuer": "https://proxy.example.com/realm-test",
                "pep_registrations": {
                    "enabled": enabled,
                    "registrations": [{
                        "name": "egress-main",
                        "audience": "urn:qid:pep:test/egress-main",
                        "capabilities": [{"effect": "local_response"}],
                        "decision": {"fail_policy": "deny"}
                    }]
                }
            }
        ]
    }))
    .expect("test config must deserialize")
}

async fn pep_adapter_state(enabled: bool) -> StateFixture {
    let store = temp_file_repository().await;
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-disabled-pep-registrations",
    ));
    let state = Arc::new(
        SharedState::new(
            pep_adapter_config(enabled),
            Arc::new(store.repo.clone()),
            signer,
            serde_json::json!({}),
        )
        .expect("shared state"),
    );
    StateFixture {
        state,
        _repo: store,
    }
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    headers
}

fn sign_pep_adapter_token(
    state: &SharedState<qid_storage::FileRepository>,
    mut extra: HashMap<String, serde_json::Value>,
) -> String {
    let now = qid_core::util::now_seconds();
    extra.insert(
        "realm_id".to_string(),
        serde_json::Value::String("test".to_string()),
    );
    state
        .signer
        .sign(&qid_core::jwt::JwtClaims {
            iss: Some("https://proxy.example.com".to_string()),
            sub: Some("egress-main".to_string()),
            aud: Some(qid_core::jwt::Audience::single(
                "urn:qid:pep:test/egress-main".to_string(),
            )),
            exp: Some((now + 60) as usize),
            nbf: Some((now - 5) as usize),
            iat: Some(now as usize),
            jti: Some(format!("pep-adapter-{}", ulid::Ulid::new())),
            extra,
        })
        .expect("adapter token")
}

fn pep_adapter_token(state: &SharedState<qid_storage::FileRepository>) -> String {
    sign_pep_adapter_token(state, HashMap::new())
}

fn sender_constrained_pep_adapter_token(
    state: &SharedState<qid_storage::FileRepository>,
    cnf: serde_json::Value,
) -> String {
    sign_pep_adapter_token(state, HashMap::from([("cnf".to_string(), cnf)]))
}

#[tokio::test]
async fn sender_constrained_adapter_tokens_are_not_accepted_as_plain_bearers() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let req = request();

    let pep_headers = bearer_headers(&pep_adapter_token(&state));
    let pep_auth = authenticate_pep_decision_adapter(&pep_headers, &state, &req)
        .expect("unbound token authenticates PEP decisions");
    let authzen_headers = bearer_headers(&pep_adapter_token(&state));
    let authzen_auth = authenticate_authzen_adapter(&authzen_headers, &state)
        .expect("unbound token authenticates AuthZEN");
    assert_eq!(pep_auth.realm_id, "test");
    assert_eq!(authzen_auth.realm_id, "test");

    for cnf in [
        serde_json::json!({"jkt": "thumbprint"}),
        serde_json::json!({"x5t#S256": "thumbprint"}),
    ] {
        let headers = bearer_headers(&sender_constrained_pep_adapter_token(&state, cnf));
        let err = authenticate_pep_decision_adapter(&headers, &state, &req)
            .expect_err("sender-constrained token must not authenticate PEP decisions");
        assert!(
            err.message()
                .contains("invalid PEP registration authentication token"),
            "{err:?}"
        );
        let err = authenticate_authzen_adapter(&headers, &state)
            .expect_err("sender-constrained token must not authenticate AuthZEN");
        assert!(
            err.message()
                .contains("invalid AuthZEN adapter authentication token"),
            "{err:?}"
        );
    }
}

#[tokio::test]
async fn a_realm_that_disables_its_registrations_serves_no_pep() {
    let enabled = pep_adapter_state(true).await;
    let enabled_state = enabled.state();
    let token = pep_adapter_token(&enabled_state);
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    let req = request();

    let auth = authenticate_pep_decision_adapter(&headers, &enabled_state, &req)
        .expect("the enabled realm serves its registration");
    assert_eq!(auth.realm_id, "test");

    let disabled = pep_adapter_state(false).await;
    let disabled_state = disabled.state();
    let err = authenticate_pep_decision_adapter(&headers, &disabled_state, &req)
        .expect_err("a realm that disables its registrations serves no PEP");
    assert!(
        err.message()
            .contains("invalid PEP registration authentication token")
    );
}

fn cache_ttl_test_config(cache: Option<(u64, u64)>) -> QidConfig {
    let mut registration = serde_json::json!({
        "name": "egress-main",
        "decision": {"fail_policy": "deny"}
    });
    if let Some((negative_ttl, positive_ttl)) = cache {
        registration["decision"]["cache"] = serde_json::json!({
            "positive_ttl_seconds": positive_ttl,
            "negative_ttl_seconds": negative_ttl
        });
    }
    serde_json::from_value(serde_json::json!({
        "server": {"listen": "127.0.0.1:1", "public_base_url": "https://proxy.example.com"},
        "realms": [
            {
                "id": "test",
                "issuer": "https://proxy.example.com/realm-test",
                "pep_registrations": {
                    "enabled": true,
                    "registrations": [registration]
                }
            }
        ]
    }))
    .expect("test config must deserialize")
}

async fn cache_ttl_state(config: QidConfig, default_decision: &str) -> StateFixture {
    state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": default_decision,
            "rules": []
        }),
    )
    .await
}

/// Default-allow bundle with a forbid rule on `document.deny`, so one boxcar
/// can cover both outcomes without a parallel harness.
async fn allow_deny_boxcar_state() -> StateFixture {
    state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": [
                {"name": "deny-sensitive", "type": "forbid", "action": "document.deny"}
            ]
        }),
    )
    .await
}

async fn state_with_bundle(config: QidConfig, compiled_json: serde_json::Value) -> StateFixture {
    let store = temp_file_repository().await;
    store
        .repo
        .create_policy_bundle(&qid_core::models::PolicyBundle {
            id: "bundle-test".to_string(),
            realm_id: "test".to_string(),
            name: "bundle-test".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json,
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");
    let signer = Arc::new(qid_crypto::LocalSigner::from_secret(
        "test",
        b"test-secret-for-pep-decision-cache-ttl",
    ));
    let state = Arc::new(
        SharedState::new(
            config,
            Arc::new(store.repo.clone()),
            signer,
            serde_json::json!({}),
        )
        .expect("shared state"),
    );
    StateFixture {
        state,
        _repo: store,
    }
}

/// How long the cached decision still lives, or `None` when the decision is
/// not cached.
fn cached_lifetime(
    state: &SharedState<qid_storage::FileRepository>,
    req: &PepDecisionRequest,
) -> Option<std::time::Duration> {
    let digest = pep_decision_cache_key(req, &state.policy_revision())
        .expect("cache key")
        .digest;
    let cache = state.decision_cache.read().expect("cache lock");
    cache.get(&digest).map(|entry| {
        entry
            .expires_at
            .saturating_duration_since(std::time::Instant::now())
    })
}

#[tokio::test]
async fn the_registration_lifetime_bounds_the_cached_negative_decision() {
    let fixture = cache_ttl_state(cache_ttl_test_config(Some((2, 7))), "deny").await;
    let state = fixture.state();
    let req = request();
    // The first decision loads the policy bundle, so the second one can key the cache.
    for _ in 0..2 {
        let response = do_check(&state, &req).await.expect("decision");
        assert_eq!(response.decision, "deny");
        assert_eq!(
            response.ttl_ms, 2_000,
            "the wire names the lifetime the registration asks for"
        );
    }
    let remaining = cached_lifetime(&state, &req).expect("the decision is cached");
    assert!(
        remaining <= std::time::Duration::from_secs(2),
        "the negative decision lives for the registration's negative lifetime, not longer: {remaining:?}"
    );
    assert!(
        remaining > std::time::Duration::from_millis(500),
        "the negative decision is still cached: {remaining:?}"
    );
}

#[tokio::test]
async fn a_zero_negative_lifetime_keeps_the_negative_decision_out_of_the_cache() {
    let fixture = cache_ttl_state(cache_ttl_test_config(Some((0, 7))), "deny").await;
    let state = fixture.state();
    let req = request();
    for _ in 0..2 {
        let response = do_check(&state, &req).await.expect("decision");
        assert_eq!(response.decision, "deny");
        assert_eq!(response.ttl_ms, 0, "a lifetime of zero is no lifetime");
        assert!(!response.cacheable);
    }
    assert!(
        cached_lifetime(&state, &req).is_none(),
        "a registration that names no negative lifetime keeps negative decisions out of the cache"
    );
}

#[tokio::test]
async fn the_registration_lifetime_bounds_the_cached_positive_decision() {
    let fixture = cache_ttl_state(cache_ttl_test_config(Some((2, 7))), "allow").await;
    let state = fixture.state();
    let req = request();
    for _ in 0..2 {
        let response = do_check(&state, &req).await.expect("decision");
        assert_eq!(response.decision, "allow");
        assert_eq!(
            response.ttl_ms, 7_000,
            "the wire names the lifetime the registration asks for"
        );
    }
    let remaining = cached_lifetime(&state, &req).expect("the decision is cached");
    assert!(
        remaining <= std::time::Duration::from_secs(7),
        "the positive decision lives for the registration's positive lifetime, not longer: {remaining:?}"
    );
}

#[tokio::test]
async fn a_registration_without_a_lifetime_keeps_the_product_defaults() {
    let fixture = cache_ttl_state(cache_ttl_test_config(None), "allow").await;
    let state = fixture.state();
    let req = request();
    let response = do_check(&state, &req).await.expect("decision");
    assert_eq!(response.decision, "allow");
    assert_eq!(response.ttl_ms, 30_000);

    let fixture = cache_ttl_state(cache_ttl_test_config(None), "deny").await;
    let state = fixture.state();
    let response = do_check(&state, &req).await.expect("decision");
    assert_eq!(response.decision, "deny");
    assert_eq!(response.ttl_ms, 5_000);
}

fn fail_open_test_config(fail_policy: &str) -> QidConfig {
    let mut config = pep_adapter_config(true);
    for registration in &mut config.realms[0].pep_registrations.registrations {
        registration.decision.fail_policy = fail_policy.to_string();
        registration.capabilities = request()
            .adapter_capabilities
            .into_iter()
            .map(|effect| qid_core::config::PepCapabilityConfig { effect })
            .collect();
    }
    config
}

fn fail_open_state(config: QidConfig, default_decision: &str) -> StateFixture {
    // Reuse the cache TTL fixture shape: one stored bundle, file repository.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    rt.block_on(cache_ttl_state(config, default_decision))
}

#[test]
fn fail_open_eligible_covers_only_internal_and_storage_errors() {
    let fixture = fail_open_state(fail_open_test_config("allow"), "deny");
    let state = fixture.state();
    let req = request();
    for err in [
        QidError::Internal {
            message: "boom".to_string(),
        },
        QidError::Storage {
            message: "boom".to_string(),
        },
    ] {
        assert!(
            pep_decision_fail_open(&state, &req, "test", &err).is_some(),
            "system error must be fail-open eligible: {err:?}"
        );
    }
    for err in [
        QidError::Config {
            message: "boom".to_string(),
        },
        QidError::Crypto {
            message: "boom".to_string(),
        },
        QidError::Unauthorized {
            message: "boom".to_string(),
        },
        QidError::BadRequest {
            message: "boom".to_string(),
        },
        QidError::NotFound {
            resource: "boom".to_string(),
        },
        QidError::TooManyRequests {
            message: "boom".to_string(),
        },
        QidError::AttemptBudgetSpent {
            message: "boom".to_string(),
        },
        QidError::Conflict {
            message: "boom".to_string(),
        },
        QidError::DpopNonce {
            message: "boom".to_string(),
        },
    ] {
        assert!(
            pep_decision_fail_open(&state, &req, "test", &err).is_none(),
            "non-system error must stay fail-closed: {err:?}"
        );
    }
}

#[test]
fn fail_open_defaults_to_deny_for_system_errors() {
    let fixture = fail_open_state(fail_open_test_config("deny"), "deny");
    let state = fixture.state();
    let req = request();
    for err in [
        QidError::Internal {
            message: "boom".to_string(),
        },
        QidError::Storage {
            message: "boom".to_string(),
        },
    ] {
        assert!(
            pep_decision_fail_open(&state, &req, "test", &err).is_none(),
            "the default deny registration must stay fail-closed: {err:?}"
        );
    }
}

#[test]
fn fail_open_allow_answers_only_internal_or_storage_errors() {
    let fixture = fail_open_state(fail_open_test_config("allow"), "deny");
    let state = fixture.state();
    let req = request();
    for err in [
        QidError::Internal {
            message: "boom".to_string(),
        },
        QidError::Storage {
            message: "boom".to_string(),
        },
    ] {
        let resp = pep_decision_fail_open(&state, &req, "test", &err)
            .expect("allow plus a system error must fail open");
        assert_eq!(resp.decision, "allow");
        assert_eq!(resp.decision_id, "fail-open");
        assert_eq!(resp.policy_id, "fail-open");
        assert_ne!(resp.decision_id, "fail-closed");
        assert_eq!(resp.ttl_ms, 0);
        assert!(!resp.cacheable);
        assert!(resp.obligations.is_empty());
        assert_eq!(resp.schema_id, PEP_DECISION_RESPONSE_SCHEMA_ID);
        assert_eq!(resp.audit.policy_id, "fail-open");
        let body = serde_json::to_value(&resp).expect("fail-open serializes");
        assert!(body.get("error").is_none());
        assert!(body.get("message").is_none());
    }
    for err in [
        QidError::Config {
            message: "boom".to_string(),
        },
        QidError::Unauthorized {
            message: "boom".to_string(),
        },
        QidError::BadRequest {
            message: "boom".to_string(),
        },
        QidError::Crypto {
            message: "boom".to_string(),
        },
        QidError::NotFound {
            resource: "boom".to_string(),
        },
    ] {
        assert!(
            pep_decision_fail_open(&state, &req, "test", &err).is_none(),
            "non-system errors must stay fail-closed even with allow: {err:?}"
        );
    }
}

#[test]
fn fail_open_needs_the_authenticated_registration() {
    let fixture = fail_open_state(fail_open_test_config("allow"), "deny");
    let state = fixture.state();
    let err = QidError::Internal {
        message: "boom".to_string(),
    };
    let mut unknown_registration = request();
    unknown_registration.proxy.proxy_name = "unknown-pep".to_string();
    assert!(
        pep_decision_fail_open(&state, &unknown_registration, "test", &err).is_none(),
        "an unknown registration must stay fail-closed"
    );
    let req = request();
    assert!(
        pep_decision_fail_open(&state, &req, "other-realm", &err).is_none(),
        "another realm must stay fail-closed"
    );
}

#[tokio::test]
async fn check_routes_only_authenticated_opt_in_system_failures_to_fail_open() {
    for (fail_policy, expected_status) in
        [("deny", StatusCode::FORBIDDEN), ("allow", StatusCode::OK)]
    {
        let mut config = fail_open_test_config(fail_policy);
        if fail_policy == "deny" {
            // Exercise the omitted decision configuration's default, not an opt-in.
            config.realms[0].pep_registrations.registrations[0].decision = Default::default();
            assert_eq!(
                config.realms[0].pep_registrations.registrations[0]
                    .decision
                    .fail_policy,
                "deny"
            );
        }
        let fixture = cache_ttl_state(config, "deny").await;
        let state = fixture.state();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(&state))
                .parse()
                .unwrap(),
        );
        // A successful handler call loads the policy revision. Explicit policy
        // deny remains an ordinary decision even for an opted-in registration.
        let first = check(State(state.clone()), headers.clone(), JsonObject(request()))
            .await
            .into_response();
        assert_eq!(first.status(), StatusCode::OK);
        let body = axum::body::to_bytes(first.into_body(), 16_384)
            .await
            .unwrap();
        let first: PepDecisionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(first.decision, "deny");
        assert_ne!(first.decision_id, "fail-open");

        // Match the realm, tenant and capabilities check assigns after auth,
        // including the configured tenant rather than request()'s fixture tenant.
        let mut req = request();
        let realm = &state.config.realms[0];
        req.adapter_capabilities =
            normalize_capabilities(&realm.pep_registrations.registrations[0].capabilities);
        req.adapter_realm_id = Some(realm.id.clone());
        req.adapter_tenant_id = realm.tenant_id.clone();
        let digest = pep_decision_cache_key(&req, &state.policy_revision())
            .unwrap()
            .digest;
        // Best-effort in production; ignore here so the poisoned-cache path is exercised below.
        let _ = state.decision_cache_put(digest, serde_json::json!({"bogus": true}), 60);
        assert!(matches!(
            do_check(&state, &req).await,
            Err(QidError::Internal { .. })
        ));

        if fail_policy == "allow" {
            // Even with a poisoned cache waiting behind authentication, missing
            // and invalid bearer tokens retain the existing HTTP auth response.
            for (authorization, message) in [
                (None, "PEP registration authentication token is required"),
                (
                    Some("Bearer invalid"),
                    "invalid PEP registration authentication token",
                ),
            ] {
                let mut unauthenticated = HeaderMap::new();
                if let Some(value) = authorization {
                    unauthenticated
                        .insert(axum::http::header::AUTHORIZATION, value.parse().unwrap());
                }
                let response = check(State(state.clone()), unauthenticated, JsonObject(request()))
                    .await
                    .into_response();
                let expected = qid_http::error_response(QidError::Unauthorized {
                    message: message.into(),
                });
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    response.headers().get("www-authenticate"),
                    expected.headers().get("www-authenticate")
                );
                let body = axum::body::to_bytes(response.into_body(), 16_384)
                    .await
                    .unwrap();
                let expected = axum::body::to_bytes(expected.into_body(), 16_384)
                    .await
                    .unwrap();
                assert_eq!(
                    body, expected,
                    "auth failures must never become fallback decisions"
                );
            }
        }
        // Authentication replay protection stays enabled: use a fresh token.
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(&state))
                .parse()
                .unwrap(),
        );
        let response = check(State(state.clone()), headers, JsonObject(request()))
            .await
            .into_response();
        assert_eq!(
            response.status(),
            expected_status,
            "fail_policy={fail_policy}"
        );
        let body = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        let response: PepDecisionResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(response.schema_id, PEP_DECISION_RESPONSE_SCHEMA_ID);
        assert_eq!(response.ttl_ms, 0);
        assert!(!response.cacheable);
        if fail_policy == "allow" {
            assert_eq!(response.decision, "allow");
            assert_eq!(response.decision_id, "fail-open");
            assert_eq!(response.policy_id, "fail-open");
            assert_eq!(response.audit.policy_id, "fail-open");
            assert!(response.obligations.is_empty());
        } else {
            assert_eq!(response.decision, "deny");
            assert_eq!(response.decision_id, "fail-closed");
        }
    }
}

#[tokio::test]
async fn invalid_policy_bundle_stays_fail_closed_with_opt_in_allow() {
    let fixture = cache_ttl_state(fail_open_test_config("allow"), "deny").await;
    let state = fixture.state();
    // Replace the stored bundle with one that cannot deserialize: a genuine
    // configuration error out of the existing bundle load path.
    state
        .repo
        .delete_policy_bundle("bundle-test")
        .await
        .expect("previous bundle removed");
    state
        .repo
        .create_policy_bundle(&qid_core::models::PolicyBundle {
            id: "bundle-broken".to_string(),
            realm_id: "test".to_string(),
            name: "bundle-broken".to_string(),
            source_hash: "sha256:broken".to_string(),
            compiled_json: serde_json::json!({"bogus": true}),
            version: 2,
            active: true,
        })
        .await
        .expect("broken bundle stored");
    // Drop the warm bundle cache so the broken row is actually loaded.
    *state
        .policy_bundle_cache
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
    let req = request();
    let err = do_check(&state, &req).await.expect_err("broken bundle");
    assert!(
        matches!(err, QidError::Config { .. }),
        "a broken bundle must surface a config error: {err:?}"
    );
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::AUTHORIZATION,
        format!("Bearer {}", pep_adapter_token(&state))
            .parse()
            .unwrap(),
    );
    let response = check(State(state.clone()), headers, JsonObject(req))
        .await
        .into_response();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(response.into_body(), 16_384)
        .await
        .unwrap();
    let response: PepDecisionResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(response.decision, "deny");
    assert_eq!(response.decision_id, "fail-closed");
}

#[tokio::test]
async fn missing_mandatory_capability_stays_fail_closed_with_opt_in_allow() {
    let fixture = cache_ttl_state(fail_open_test_config("allow"), "deny").await;
    let state = fixture.state();
    let mut req = request();
    // Load the policy revision, then cache the decision for the capable adapter.
    for _ in 0..2 {
        let response = do_check(&state, &req).await.expect("decision");
        assert_eq!(response.decision, "deny");
    }
    assert!(cached_lifetime(&state, &req).is_some());

    // The same decision needs `local_response` and cannot be reused by an
    // instance whose local registration lacks the capability.
    req.adapter_capabilities.clear();
    let err = do_check(&state, &req)
        .await
        .expect_err("capability refusal");
    assert!(
        matches!(err, QidError::Unauthorized { .. }),
        "a missing mandatory capability must refuse: {err:?}"
    );
    assert!(
        pep_decision_fail_open(&state, &req, "test", &err).is_none(),
        "capability refusals must stay fail-closed even with allow"
    );
}

#[test]
fn quarantine_is_a_stable_positive_class_but_a_deny_at_the_wire() {
    let cache = PepDecisionCacheConfig::default();
    assert_eq!(
        Decision::Quarantine.cache_class(),
        DecisionCacheClass::Positive
    );
    assert_eq!(cache.ttl_ms(DecisionCacheClass::Positive), 30_000);
    assert_eq!(cache.ttl_ms(Decision::Deny.cache_class()), 5_000);
    assert_eq!(pep_decision_wire_decision(&Decision::Quarantine), "deny");
    assert_eq!(audit_severity(&Decision::Quarantine), "normal");
    let payload = qid_local_response_payload(&Decision::Quarantine, "decision-1");
    assert_eq!(payload["status"], 403);
    assert_eq!(payload["body"]["error"], "quarantine_required");
}

#[test]
fn authzen_content_type_requires_application_json() {
    let mut headers = axum::http::HeaderMap::new();
    assert!(require_authzen_json_content_type(&headers).is_err());

    headers.insert(
        axum::http::header::CONTENT_TYPE,
        "text/plain".parse().expect("valid header value"),
    );
    let err = require_authzen_json_content_type(&headers).unwrap_err();
    assert!(err.message().contains("application/json"));

    for value in ["application/json", "application/json; charset=utf-8"] {
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            value.parse().expect("valid header value"),
        );
        require_authzen_json_content_type(&headers).expect("valid AuthZEN content type");
    }
}

#[test]
fn authzen_content_type_rejects_duplicate_and_non_utf8_fields() {
    let mut headers = axum::http::HeaderMap::new();
    for _ in 0..2 {
        headers.append(
            axum::http::header::CONTENT_TYPE,
            "application/json".parse().expect("valid header value"),
        );
    }
    let Err(QidError::BadRequest { message }) = require_authzen_json_content_type(&headers) else {
        panic!("duplicate Content-Type fields must be rejected");
    };
    assert_eq!(
        message,
        "AuthZEN requests require Content-Type: application/json"
    );

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_bytes(&[0xff]).expect("raw header value"),
    );
    assert!(matches!(
        require_authzen_json_content_type(&headers),
        Err(QidError::BadRequest { .. })
    ));
}

#[test]
fn authzen_request_parses_boxcar_defaults_but_rejects_mistyped_fields() {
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

#[tokio::test]
async fn authzen_evaluation_echoes_request_id_on_extractor_rejection() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = pep_adapter_state(true).await;
    let state = fixture.state();
    let app = pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone());

    // Malformed JSON is rejected by JsonObject before the handler runs; the
    // shared request-ID layer still wraps that rejection and echoes §10.1.3's
    // arbitrary identifier verbatim.
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/evaluation")
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req+abc/def")
        .body(Body::from("{"))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        res.headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req+abc/def")
    );
}

#[tokio::test]
async fn authzen_evaluation_error_responses() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone());

    let cases = [
        (
            "non-JSON content type",
            "text/plain",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "Content-Type",
        ),
        ("empty body", "application/json", "", "not valid JSON"),
        ("malformed JSON", "application/json", "{", "not valid JSON"),
        (
            "missing resource",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"}}"#,
            "expected shape",
        ),
        (
            "missing action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "mistyped action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":7},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.type",
            "application/json",
            r#"{"subject":{"id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.id",
            "application/json",
            r#"{"subject":{"type":"user"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document"}}"#,
            "expected shape",
        ),
        (
            "blank subject.type",
            "application/json",
            r#"{"subject":{"type":"  ","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.type",
        ),
        (
            "blank subject.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"  "},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.id",
        ),
        (
            "blank resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"  ","id":"doc-1"}}"#,
            "resource.type",
        ),
        (
            "blank resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"  "}}"#,
            "resource.id",
        ),
    ];

    for (case, content_type, body, fragment) in cases {
        let req = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header(CONTENT_TYPE, content_type)
            .header("x-request-id", "req.authzen-errors")
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", pep_adapter_token(&state)),
            )
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json"),
            "{case}"
        );
        assert_eq!(
            res.headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some("req.authzen-errors"),
            "{case}"
        );
        let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let message = error
            .get("error")
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| panic!("{case}: expected an error string: {error}"));
        assert!(
            message.contains(fragment),
            "{case}: unexpected error: {message}"
        );
    }
}

fn authzen_route_config() -> QidConfig {
    let mut config = pep_adapter_config(true);
    let capabilities = &mut config.realms[0].pep_registrations.registrations[0].capabilities;
    capabilities.push(qid_core::config::PepCapabilityConfig {
        effect: "authzen".to_string(),
    });
    capabilities.push(qid_core::config::PepCapabilityConfig {
        effect: "policy_tags".to_string(),
    });
    config
}

#[tokio::test]
async fn authzen_evaluation_returns_the_same_decision_for_repeated_authenticated_inputs() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::AUTHORIZATION, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone());
    let request_id = "req+authzen/success";
    let body = serde_json::json!({
        "subject": {
            "type": "user",
            "id": "alice@example.com",
            "properties": {"groups": ["finance", "engineering"]}
        },
        "action": {"name": "document.read"},
        "resource": {
            "type": "document",
            "id": "finance.example.com",
            "properties": {"host": "finance.example.com"}
        }
    })
    .to_string();

    // Each iteration gets a fresh PEP credential: this asserts decision
    // stability for repeated evaluation inputs, not an HTTP retry with a
    // consumed token, which replay protection rejects with 401.
    let mut decisions = Vec::new();
    for _ in 0..2 {
        let req = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", request_id)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", pep_adapter_token(&state)),
            )
            .body(Body::from(body.clone()))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        assert_eq!(
            res.headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some(request_id)
        );
        let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "body: {}",
            String::from_utf8_lossy(&bytes)
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["decision"], true);
        for field in ["decision_id", "policy_id", "reason"] {
            let value = json["context"][field]
                .as_str()
                .unwrap_or_else(|| panic!("expected {field} to be a string: {json}"));
            assert!(
                !value.is_empty(),
                "expected {field} to be non-empty: {json}"
            );
        }
        decisions.push(json["decision"].clone());
    }
    assert_eq!(decisions[0], decisions[1]);
}

/// Build the AuthZEN app for boxcar tests: the shared request-ID layer plus
/// the PEP decision routes, mirroring the single-evaluation tests.
fn boxcar_app(state: &Arc<SharedState<qid_storage::FileRepository>>) -> axum::Router {
    pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone())
}

/// POST one AuthZEN body with a fresh adapter credential (registration
/// tokens carry replay protection, so every request signs a new one) and
/// return the status plus the parsed JSON body.
async fn post_authzen_body_at(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    uri: &str,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    use axum::{
        body::Body,
        http::{Request, header::AUTHORIZATION, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req.authzen-boxcar")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(state)),
        )
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 65_536).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

async fn post_authzen_body(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, "/access/v1/evaluation", body).await
}

fn assert_evaluation_identity(eval: &serde_json::Value) {
    for field in ["decision_id", "policy_id", "reason"] {
        let value = eval["context"][field]
            .as_str()
            .unwrap_or_else(|| panic!("expected {field} to be a string: {eval}"));
        assert!(
            !value.is_empty(),
            "expected {field} to be non-empty: {eval}"
        );
    }
}

#[tokio::test]
async fn authzen_boxcar_execute_all_applies_defaults_and_overrides() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"future_option": true},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {"subject": {"type": "user", "id": "bob@example.com"},
             "resource": {"type": "document", "id": "doc-2"}}
        ]
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(
        json.get("decision").is_none(),
        "boxcar omits the top-level single-evaluation decision: {json}"
    );
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 3, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[2]["decision"], true);
    assert_eq!(evaluations[1]["context"]["reason"], "deny");
    for eval in evaluations {
        assert_evaluation_identity(eval);
        assert!(eval["context"].get("code").is_none(), "{eval}");
        assert!(eval["context"].get("error").is_none(), "{eval}");
    }
}

#[tokio::test]
async fn authzen_boxcar_deny_on_first_deny_truncates_with_marker() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "deny_on_first_deny"},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {}
        ]
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[1]["context"]["code"], "200");
    assert_eq!(evaluations[1]["context"]["reason"], "deny_on_first_deny");
}

#[tokio::test]
async fn authzen_boxcar_permit_on_first_permit_truncates() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "permit_on_first_permit"},
        "evaluations": [
            {"action": {"name": "document.deny"}},
            {},
            {"action": {"name": "document.deny"}}
        ]
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], false);
    assert_eq!(evaluations[0]["context"]["reason"], "deny");
    assert!(evaluations[0]["context"].get("code").is_none());
    assert_eq!(evaluations[1]["decision"], true);
}

#[tokio::test]
async fn authzen_boxcar_per_item_error_keeps_siblings_and_returns_200() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    // No top-level subject: the first item inherits nothing and fails
    // per-item, while the second supplies its own subject and evaluates.
    let body = serde_json::json!({
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {},
            {"subject": {"type": "user", "id": "bob@example.com"}}
        ]
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], false);
    assert_eq!(evaluations[0]["context"]["reason"], "error");
    assert_eq!(evaluations[0]["context"]["decision_id"], "");
    assert_eq!(evaluations[0]["context"]["policy_id"], "");
    assert_eq!(evaluations[0]["context"]["error"]["status"], 400);
    let message = evaluations[0]["context"]["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error message: {json}"));
    assert!(message.contains("subject"), "{json}");
    assert_eq!(evaluations[1]["decision"], true);
    assert_evaluation_identity(&evaluations[1]);
}

#[tokio::test]
async fn authzen_boxcar_malformed_item_shape_is_per_item_error() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    // First item mistypes the action name so item deserialization fails;
    // the valid sibling (with an ignored unknown member per §10) still
    // evaluates under the default `execute_all` semantic.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {"action": {"name": 42}},
            {"unknown_future_member": true}
        ]
    });
    let (status, json) =
        post_authzen_body_at(boxcar_app(&state), &state, "/access/v1/evaluations", &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], false);
    assert_eq!(evaluations[0]["context"]["reason"], "error");
    assert_eq!(evaluations[0]["context"]["decision_id"], "");
    assert_eq!(evaluations[0]["context"]["policy_id"], "");
    assert_eq!(evaluations[0]["context"]["error"]["status"], 400);
    let message = evaluations[0]["context"]["error"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error message: {json}"));
    assert!(message.contains("expected shape"), "{json}");
    assert_eq!(evaluations[1]["decision"], true);
    assert_evaluation_identity(&evaluations[1]);
}

#[tokio::test]
async fn authzen_boxcar_rejects_non_array_evaluations() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": {"action": {"name": "document.read"}}
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains("expected shape"), "{json}");
}

#[tokio::test]
async fn authzen_boxcar_empty_evaluations_uses_single_shape() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": []
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["decision"], true);
    assert!(
        json.get("evaluations").is_none(),
        "empty boxcar keeps the single-evaluation shape: {json}"
    );
    assert_evaluation_identity(&json);
}

#[tokio::test]
async fn authzen_boxcar_rejects_unknown_semantic() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "stop_at_first_deny"},
        "evaluations": [{}]
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains("evaluations_semantic"), "{json}");
}

#[tokio::test]
async fn authzen_boxcar_rejects_more_than_max_evaluations() {
    use axum::http::StatusCode;

    let mut config = authzen_route_config();
    config.server.paths.authzen_evaluations_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": [
                {"name": "deny-sensitive", "type": "forbid", "action": "document.deny"}
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let evaluations: Vec<serde_json::Value> = (0..3).map(|_| serde_json::json!({})).collect();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": evaluations
    });
    let (status, json) = post_authzen_body(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains('2'), "{json}");
    assert!(message.contains("must not exceed"), "{json}");
}

#[tokio::test]
async fn authzen_boxcar_plural_endpoint_accepts_boxcar() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}}
        ]
    });
    let (status, json) =
        post_authzen_body_at(boxcar_app(&state), &state, "/access/v1/evaluations", &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    for eval in evaluations {
        assert_evaluation_identity(eval);
    }
}

#[tokio::test]
async fn authzen_configuration_serves_pdp_metadata_without_auth() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // No Authorization header: §9 metadata is public discovery-style, like
    // OIDC discovery.
    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/authzen-configuration")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK,);
    let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let obj = json.as_object().expect("metadata must be a JSON object");
    assert_eq!(
        obj.keys()
            .map(String::as_str)
            .collect::<std::collections::HashSet<_>>(),
        [
            "policy_decision_point",
            "access_evaluation_endpoint",
            "access_evaluations_endpoint",
            "search_subject_endpoint",
            "search_resource_endpoint",
            "search_action_endpoint"
        ]
        .into_iter()
        .collect::<std::collections::HashSet<_>>(),
        "{json}"
    );
    let base = state.config.server.public_base_url.clone();
    assert_eq!(json["policy_decision_point"], serde_json::json!(base));
    assert_eq!(
        json["access_evaluation_endpoint"],
        serde_json::json!(format!(
            "{base}{}",
            state.config.server.paths.authzen_evaluation
        ))
    );
    assert_eq!(
        json["access_evaluations_endpoint"],
        serde_json::json!(format!(
            "{base}{}",
            state.config.server.paths.authzen_evaluations
        ))
    );
    assert_eq!(
        json["search_subject_endpoint"],
        serde_json::json!(format!(
            "{base}{}",
            state.config.server.paths.authzen_search_subject
        ))
    );
    assert_eq!(
        json["search_resource_endpoint"],
        serde_json::json!(format!(
            "{base}{}",
            state.config.server.paths.authzen_search_resource
        ))
    );
    assert_eq!(
        json["search_action_endpoint"],
        serde_json::json!(format!(
            "{base}{}",
            state.config.server.paths.authzen_search_action
        ))
    );
}

#[tokio::test]
async fn authzen_configuration_follows_custom_well_known_path() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let mut config = authzen_route_config();
    config.server.paths.well_known_authzen_configuration =
        "/.well-known/custom-authzen".to_string();
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": []
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/custom-authzen")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK,);
    let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        json["policy_decision_point"],
        serde_json::json!(state.config.server.public_base_url.clone())
    );
}

#[tokio::test]
async fn authzen_configuration_custom_trailing_slash_path_does_not_double_register() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let mut config = authzen_route_config();
    config.server.paths.well_known_authzen_configuration =
        "/.well-known/custom-authzen/".to_string();
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": []
        }),
    )
    .await;
    let state = fixture.state();
    // Router construction must not panic on the duplicate registration.
    // The default fixture identifier is root-ish, so discovery stays at
    // the trimmed base plus its slash form; an unrelated suffix is 404.
    let app = boxcar_app(&state);
    for uri in [
        "/.well-known/custom-authzen",
        "/.well-known/custom-authzen/",
    ] {
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{uri}");
    }
    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/custom-authzen/tenant")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "unrelated suffix must not resolve for a root identifier"
    );
}

#[test]
fn authzen_configuration_trimmed_collision_rejected_by_config_validation() {
    // seq839: a trimmed collision (jwks=/custom with wk=/custom/ and the
    // reversed pairing) must fail config load before the assembled router is
    // built, so pep_decision_routes never sees duplicate exact GET routes.
    for (jwks, well_known) in [("/custom", "/custom/"), ("/custom/", "/custom")] {
        let mut config = authzen_route_config();
        config.server.paths.jwks = jwks.to_string();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config.validate().expect_err("trimmed collision must fail");
        assert!(err.message().contains("collision"), "{err}");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{err}"
        );
        assert!(err.message().contains("jwks"), "{err}");
    }
}

#[tokio::test]
async fn authzen_configuration_returns_identifier_verbatim_with_trailing_slash() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    let mut config = authzen_route_config();
    config.server.public_base_url = "https://example.com/".to_string();
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": []
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let req = Request::builder()
        .method("GET")
        .uri("/.well-known/authzen-configuration")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK,);
    let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // §9.2.3: the identifier is identical to the configured base, slash kept.
    assert_eq!(
        json["policy_decision_point"],
        serde_json::json!("https://example.com/")
    );
    // Endpoint concatenation still trims the slash: no `//`.
    assert_eq!(
        json["access_evaluation_endpoint"],
        serde_json::json!(format!(
            "https://example.com{}",
            state.config.server.paths.authzen_evaluation
        ))
    );
    assert_eq!(
        json["access_evaluations_endpoint"],
        serde_json::json!(format!(
            "https://example.com{}",
            state.config.server.paths.authzen_evaluations
        ))
    );
}

#[tokio::test]
async fn authzen_configuration_serves_path_inserted_suffix() {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    async fn get_json(
        app: &axum::Router,
        uri: &str,
    ) -> (axum::http::StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            panic!(
                "GET {uri}: status {status}, body {:?}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, json)
    }

    async fn get_status(app: &axum::Router, uri: &str) -> axum::http::StatusCode {
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(req).await.unwrap().status()
    }

    // §9.2 discovery routing: the identifier path is inserted after the
    // well-known base, so `https://example.com/tenant` is discovered at
    // `/.well-known/authzen-configuration/tenant`.
    let mut config = authzen_route_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let (status, exact) = get_json(&app, "/.well-known/authzen-configuration/tenant").await;
    assert_eq!(status, StatusCode::OK, "{exact}");
    assert_eq!(
        exact["policy_decision_point"],
        serde_json::json!("https://example.com/tenant"),
        "{exact}"
    );
    let (status, slash) = get_json(&app, "/.well-known/authzen-configuration/tenant/").await;
    assert_eq!(status, StatusCode::OK, "{slash}");
    assert_eq!(slash, exact, "slash form serves the same document");
    for uri in [
        "/.well-known/authzen-configuration",
        "/.well-known/authzen-configuration/other",
    ] {
        assert_eq!(
            get_status(&app, uri).await,
            StatusCode::NOT_FOUND,
            "{uri} must not resolve for a tenant identifier"
        );
    }
}

/// A realm user for §8 subject-search fixtures.
fn search_user(id: &str, email: Option<&str>) -> qid_core::models::User {
    qid_core::models::User {
        id: id.to_string(),
        realm_id: "test".to_string(),
        email: email.map(str::to_string),
        email_verified: email.is_some(),
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    }
}

/// A realm service account for §8 subject-search fixtures.
fn search_service_account(id: &str, client_id: &str) -> qid_core::models::ServiceAccount {
    qid_core::models::ServiceAccount {
        id: id.to_string(),
        client_id: client_id.to_string(),
        realm_id: "test".to_string(),
        description: None,
        created_at: 0,
    }
}

/// POST one §8 search body with a fresh adapter credential and return the
/// status plus the parsed JSON body.
async fn post_search_body_at(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    uri: &str,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, uri, body).await
}

fn search_results(json: &serde_json::Value) -> &Vec<serde_json::Value> {
    json.get("results")
        .and_then(serde_json::Value::as_array)
        .unwrap_or_else(|| panic!("expected results array: {json}"))
}

fn search_page(json: &serde_json::Value) -> Option<&serde_json::Value> {
    json.get("page")
}

/// Subject search: the realm's users (IDs and emails) are the candidate
/// universe; the policy below permits a subset for the fixed action and
/// resource, and results carry the requested type with sorted ids.
#[tokio::test]
async fn authzen_search_subject_returns_permitted_subjects_sorted() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-read-reports",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["alice", "alice@example.com", "carol"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for (id, email) in [
        ("alice", Some("alice@example.com")),
        ("bob", Some("bob@example.com")),
        ("carol", None),
    ] {
        state
            .repo
            .create_user(&search_user(id, email))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "user", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["alice", "alice@example.com", "carol"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

#[tokio::test]
async fn authzen_search_subject_paginates_over_complete_universe() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let mut body = serde_json::json!({
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "context": {}, "page": {"limit": 2, "extension": true}
    });
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 2);
    assert_eq!(first["results"][0]["id"], "alice");
    assert_eq!(first["results"][1]["id"], "bob");
    assert_eq!(first["page"]["count"], 2);
    assert!(first["page"].get("total").is_none(), "{first}");
    let token = first["page"]["next_token"].as_str().expect("token");
    assert!(!token.is_empty());
    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    assert_eq!(search_results(&second).len(), 1);
    assert_eq!(second["results"][0]["id"], "carol");
    assert_eq!(
        second["page"],
        serde_json::json!({"count":1,"next_token":""})
    );

    // Corrupting the fingerprint prefix invalidates the token even though the
    // cursor suffix is untouched.
    let mut tampered = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    tampered[0] ^= 0xff;
    for (path, value) in [
        ("/resource/id", "other".into()),
        ("/subject/type", "other".into()),
        ("/action/name", "other".into()),
        ("/page/limit", 1.into()),
        (
            "/page/token",
            qid_core::util::base64_url_encode(&tampered).into(),
        ),
        ("/context", serde_json::json!({"region":"other"})),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(path).expect("field") = value;
        let (status, error) = post_search_body_at(app.clone(), &state, uri, &changed).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{path}: {error}"
        );
        assert!(error.to_string().contains("page.token"), "{error}");
    }

    // A cursor naming a candidate that is not a permit resumes positionally
    // instead of failing: suffixing the cursor (as a directory change could)
    // still returns the following permits.
    let mut shifted = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    shifted.extend_from_slice(b"-removed");
    let mut resumed = body.clone();
    *resumed.pointer_mut("/page/token").expect("field") =
        qid_core::util::base64_url_encode(&shifted).into();
    let (status, resumed_json) = post_search_body_at(app, &state, uri, &resumed).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{resumed_json}");
    let ids: Vec<&str> = search_results(&resumed_json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{resumed_json}");
}

/// Scan budget: with `scan_max` 2 over a five-user universe where only the
/// 3rd and 5th candidates permit, each page evaluates at most two candidates.
/// The first page carries no `page` request, so the default limit applies;
/// the budget cuts the scan after two denies with candidates remaining, and
/// the §8.2 MAY page is present with an empty result set. Following the
/// tokens walks the suffix without re-evaluating the prefix: 2+2+1
/// evaluations cover the whole universe.
#[tokio::test]
async fn authzen_search_scan_budget_returns_partial_pages_and_resumes() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-late",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["u3", "u5"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["u1", "u2", "u3", "u4", "u5"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });

    SEARCH_FETCH_COUNT.set(0);
    SEARCH_EVALUATION_COUNT.set(0);
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 0, "{first}");
    let page = search_page(&first).expect("budget cut must carry a continuation");
    assert_eq!(page["count"], 0, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{first}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 3);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        2,
        "the scan budget bounds the first page"
    );

    // The second page resumes after the second candidate: two more
    // evaluations find the permit at position 3 with candidates remaining.
    let mut next = body.clone();
    next["page"] = serde_json::json!({"token": token});
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &next).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u3"], "{second}");
    let page = search_page(&second).expect("more candidates remain");
    assert_eq!(page["count"], 1, "{second}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{second}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 6);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        4,
        "the prefix is not re-evaluated"
    );

    // The tail page evaluates the last candidate and terminates: five
    // evaluations walked five candidates exactly once.
    let mut last = body.clone();
    last["page"] = serde_json::json!({"token": token});
    let (status, third) = post_search_body_at(app, &state, uri, &last).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u5"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
    assert_eq!(SEARCH_FETCH_COUNT.get(), 7);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        5,
        "pages advance monotonically without rescanning"
    );
}

#[tokio::test]
async fn authzen_search_dense_permits_exit_early_without_rescanning() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let ids: Vec<_> = (0..33).map(|i| format!("u{i:02}")).collect();
    for group in ids.chunks_exact(3).rev() {
        state
            .repo
            .create_user(&search_user(&group[0], Some(&group[2])))
            .await
            .expect("create user");
        // Interleaved service-account identifiers must not appear in a
        // `user` search; only user IDs and emails are `user` members.
        state
            .repo
            .create_service_account(&search_service_account(&group[1], &group[2]))
            .await
            .expect("create service account");
    }
    let expected: Vec<&String> = ids
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 1)
        .map(|(_, id)| id)
        .collect();
    let app = boxcar_app(&state);
    let mut body = serde_json::json!({
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}, "page": {"limit": 1}
    });
    for (i, id) in expected.iter().enumerate() {
        SEARCH_FETCH_COUNT.set(0);
        SEARCH_EVALUATION_COUNT.set(0);
        let (status, page) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{page}");
        assert_eq!(
            page["results"],
            serde_json::json!([{"type":"user", "id":id}])
        );
        assert_eq!(SEARCH_FETCH_COUNT.get(), (expected.len() - i).min(3));
        assert_eq!(SEARCH_EVALUATION_COUNT.get(), 1);
        let next = page["page"]["next_token"].as_str().expect("token");
        assert_eq!(next.is_empty(), i + 1 == expected.len());
        body["page"]["token"] = next.into();
    }
}

#[test]
fn authzen_search_tokens_bind_requested_and_effective_limits_and_budget() {
    let auth = AdapterAuthentication {
        realm_id: "test".into(),
        tenant_id: None,
        capabilities: Default::default(),
    };
    let first = SearchPagination::new(None, 2, 3, &auth, "subject").expect("initial page");
    let token = first
        .finish(1, Some("u".into()), false)
        .expect("close page")
        .expect("continued page")
        .next_token;
    for (limit, max, scan) in [(Some(2), 2, 3), (None, 1, 3), (None, 2, 4)] {
        let page = AuthZenSearchPageRequest {
            token: Some(token.clone()),
            limit,
        };
        assert!(SearchPagination::new(Some(&page), max, scan, &auth, "subject").is_err());
    }
}

/// A token cursor naming a since-deleted candidate still resumes: deleting
/// the last evaluated user after page 1 returns the following permits with
/// 200 rather than failing the token (searches are non-atomic per §8.2).
#[tokio::test]
async fn authzen_search_deleted_cursor_resumes_positionally() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let mut body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 1}
    });

    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["alice"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    state
        .repo
        .delete_user("alice", Some("test"))
        .await
        .expect("user deleted");

    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["bob"], "{second}");
    let token = search_page(&second)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    body["page"]["token"] = token.into();
    let (status, third) = post_search_body_at(app, &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
}

/// A denied-first universe still finds a later permit: streaming evaluation
/// in sorted order skips leading denies, so they never hide a later allow
/// even when the server max is 1.
#[tokio::test]
async fn authzen_search_subject_denied_first_still_finds_later_permit() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-carol",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "equals",
                    "value": "carol"
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{json}");
    assert!(search_page(&json).is_none(), "single permit fits: {json}");
}

#[tokio::test]
async fn authzen_search_subject_selects_inventory_by_type() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", Some("alice@example.com")))
        .await
        .expect("user created");
    state
        .repo
        .create_service_account(&search_service_account("sa-1", "client-1"))
        .await
        .expect("service account created");
    let app = boxcar_app(&state);

    for (kind, expected) in [
        ("service_account", vec!["client-1", "sa-1"]),
        ("user", vec!["alice", "alice@example.com"]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<_> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind);
                entry["id"].as_str().expect("id")
            })
            .collect();
        assert_eq!(ids, expected);
        assert!(search_page(&json).is_none());
    }

    // Types with no qid subject inventory return empty: permission to
    // evaluate a synthesized tuple does not establish membership in them.
    for kind in ["person", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}

/// Resource search: the identifiers declared under the requested type in
/// `protocols.oauth.authzen_resource_types` are the candidate universe; the
/// policy permits a subset for the fixed subject and action.
#[tokio::test]
async fn authzen_search_resource_returns_permitted_resources_sorted() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    for kind in ["document", "invoice", "resource_server"] {
        config.realms[0]
            .protocols
            .oauth
            .authzen_resource_types
            .insert(
                kind.to_string(),
                vec![
                    "api://archive".to_string(),
                    "https://docs.example/files".to_string(),
                ],
            );
    }
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for kind in ["document", "invoice", "resource_server"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(
            ids,
            vec!["api://archive", "https://docs.example/files"],
            "{json}"
        );
        assert!(
            search_page(&json).is_none(),
            "complete set omits page: {json}"
        );
    }
}

/// Resource search enumerates only the requested type: each declared type maps
/// to its own identifiers, and a type with no mapping returns empty with 200.
#[tokio::test]
async fn authzen_search_resource_enumerates_only_requested_type() {
    let mut config = authzen_route_config();
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "document".to_string(),
            vec!["archive.example".to_string(), "reports.example".to_string()],
        );
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert("invoice".to_string(), vec!["billing.example".to_string()]);
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "document"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "document", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["archive.example", "reports.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "invoice"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "invoice", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["billing.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    for kind in ["contract", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}

/// The canonical `resource_server` type keeps the pre-mapping OAuth
/// inventory when the realm declares no mapping entry for it, so existing
/// deployments retain that search without migrating configuration.
#[tokio::test]
async fn authzen_search_resource_server_type_uses_oauth_inventory_by_default() {
    use qid_core::config::OAuthResourceServerConfig;
    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://archive".to_string(),
        resources: vec!["https://docs.example/files".to_string()],
        scopes: vec![],
        introspection_client_ids: vec![],
        token_exchange_requester_client_ids: vec![],
        require_sender_constraint: false,
        high_risk: false,
    }];
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for (kind, expected) in [
        (
            "resource_server",
            vec!["api://archive", "https://docs.example/files"],
        ),
        ("document", vec![]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(ids, expected, "{kind}: {json}");
    }
}

/// Action search: the distinct action names in the active bundle (rule
/// actions plus nested `MatchAction` expression actions) are the candidate
/// universe; only names that permit for the fixed subject/resource return.
#[tokio::test]
async fn authzen_search_action_returns_permitted_action_names() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {
                    "name": "allow-delete",
                    "type": "allow",
                    "action": "document.delete",
                    "conditions": [{
                        "field": "subject_id",
                        "op": "equals",
                        "value": "carol"
                    }]
                },
                {
                    "name": "allow-approve",
                    "type": "allow",
                    "action": "*",
                    "expression": {"or": [{"in_group": "editors"}, {"action": "document.approve"}]}
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let names: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve", "document.read"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

/// Resource search paginates with §8.2.2 cursors: with max 1 and two permits,
/// the first page returns one result plus `page.next_token`, and following the
/// cursor returns the second permit with a terminal token.
#[tokio::test]
async fn authzen_search_resource_paginates_with_cursor() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "resource_server".to_string(),
            vec![
                "api://archive".to_string(),
                "https://docs.example/files".to_string(),
            ],
        );
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["api://archive"], "{first}");
    let page = search_page(&first).expect("more remain so page is required");
    assert_eq!(page["count"], 1, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["https://docs.example/files"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}

/// Malformed or zero-limit `page` inputs fail closed with the mirrored
/// transport error; an oversized `page.limit` is capped at the server max.
#[tokio::test]
async fn authzen_search_validates_page_and_caps_limit() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", None))
        .await
        .expect("user created");
    let app = boxcar_app(&state);

    for page in serde_json::json!([
        {"token":"!!!"}, {"token":""}, {"token":1}, {"token":null},
        {"limit":0}, {"limit":-1}, {"limit":1.0}, {"limit":"1"}, {"limit":null}
    ])
    .as_array()
    .expect("pages")
    {
        let body = serde_json::json!({
            "subject": {"type": "user"}, "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}, "page": page
        });
        let (status, error) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{page}: {error}"
        );
        assert!(error.get("error").is_some(), "{error}");
    }

    // An explicit oversized `page.limit` is capped at the server max, not an
    // error: with max 1 the first page still carries a continuation.
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 100}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert_eq!(search_results(&json).len(), 1, "{json}");
    assert!(
        search_page(&json).is_some(),
        "capped page continues: {json}"
    );
}

/// Action search paginates like the other dimensions.
#[tokio::test]
async fn authzen_search_action_paginates_with_cursor() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {"name": "allow-approve", "type": "allow", "action": "document.approve"}
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let names: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|v| v.as_str())
        .expect("cursor")
        .to_string();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let names: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.read"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}

/// A deny-all realm searches to empty results, never an error.
#[tokio::test]
async fn authzen_search_empty_universe_or_no_permits_returns_empty_results() {
    let fixture = cache_ttl_state(authzen_route_config(), "deny").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // No users exist, and the bundle names no actions: every dimension is empty.
    for (uri, body) in [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "resource_server"}
            }),
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
    ] {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{uri}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{uri}: {json}");
        assert!(search_page(&json).is_none(), "{uri}: {json}");
    }
}

/// Search validation mirrors evaluation transport errors: a searched entity
/// carrying an id is rejected, a blank type is rejected, a present action is
/// rejected from action search, and missing entities report the same
/// missing-entity shape error evaluation uses.
#[tokio::test]
async fn authzen_search_validation_errors() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);

    let cases = [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "subject.id",
            "must not be present",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "  "},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.type",
            "subject.type",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing action",
            "missing action",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({"subject": {"id": "alice"}}),
            "missing subject.type",
            "expected shape",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "resource.id",
            "must not be present",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "  "}
            }),
            "blank resource.type",
            "resource.type",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "present action",
            "must not be present",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "  "},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.id",
            "subject.id",
        ),
    ];

    for (uri, body, case, fragment) in cases {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{case}: {json}"
        );
        let body_bytes = json.to_string();
        assert!(
            body_bytes.contains(fragment),
            "{case}: expected {fragment:?} in {json}"
        );
    }
}

/// Search endpoints authenticate the adapter exactly like evaluation: no
/// credential is 401, and the fixed entities are validated even when the
/// candidate universe is empty.
#[tokio::test]
async fn authzen_search_requires_authentication() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    })
    .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/search/subject")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

/// Custom search paths are honored by the router.
#[tokio::test]
async fn authzen_search_custom_paths_are_routed() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_subject = "/custom/search/subjects".to_string();
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let (status, json) = post_search_body_at(
        app,
        &state,
        "/custom/search/subjects",
        &serde_json::json!({
            "subject": {"type": "user"},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert!(json.get("results").is_some(), "{json}");
}
