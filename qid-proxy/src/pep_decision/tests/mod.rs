use super::pep::normalize_string_capabilities;
use super::*;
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

    async fn read_only_state(&self) -> Arc<SharedState<qid_storage::FileRepository>> {
        let path = self._repo._dir.path().join("store.json");
        let repo =
            qid_storage::FileRepository::open_read_only(path.to_str().expect("valid temp path"))
                .await
                .expect("read-only file repository");
        Arc::new(
            SharedState::new(
                self.state.config.clone(),
                Arc::new(repo),
                Arc::clone(&self.state.signer),
                serde_json::json!({}),
            )
            .expect("read-only shared state"),
        )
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

mod adapter;
mod authzen;
mod authzen_search;
mod cache;
mod fail_open;
mod rebac;
mod wire;
