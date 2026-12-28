use super::AdminPermission as Perm;
use super::*;
use qid_core::web::JsonObject;
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct PolicySimulationRequest {
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    entitlements: Vec<String>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    posture: Vec<String>,
    #[serde(default)]
    acr: Option<String>,
    #[serde(default)]
    auth_age_seconds: Option<u64>,
    #[serde(default)]
    risk_score: Option<u64>,
    #[serde(default)]
    resource_host: Option<String>,
    action: String,
    #[serde(default)]
    pep_registration: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct PolicySimulationResponse {
    realm_id: String,
    dry_run: bool,
    active_bundle: Option<String>,
    decision: DecisionDetails,
}

pub(crate) async fn simulate_policy<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<PolicySimulationRequest>,
) -> impl IntoResponse {
    let (_admin, _elevation) = admin_mutation!(state, &headers, Perm::SecurityAdmin, Some(&realm));
    match run_policy_simulation(&state, &realm, req).await {
        Ok(response) => {
            if let Err(e) = append_admin_audit(
                &state,
                &headers,
                &_admin,
                &_elevation,
                Some(realm.clone()),
                "policy.simulate",
                "policy",
                response.active_bundle.as_deref().unwrap_or("default"),
                serde_json::json!({
                    "dry_run": true,
                    "decision": response.decision.decision.clone(),
                    "policy_id": response.decision.policy_id.clone(),
                    "matched_rules": response.decision.matched_rules.clone(),
                }),
            )
            .await
            {
                return qid_http::error_response(e);
            }
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(e) => qid_http::error_response(e),
    }
}

async fn run_policy_simulation<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    req: PolicySimulationRequest,
) -> QidResult<PolicySimulationResponse> {
    let ctx = policy_simulation_context(req)?;
    let snapshot = qid_iga::load_effective_policy(state.repo.clone(), &state.config, realm).await?;
    Ok(PolicySimulationResponse {
        realm_id: realm.to_string(),
        dry_run: true,
        active_bundle: snapshot.bundle_name,
        decision: snapshot.engine.explain(&ctx).await,
    })
}

fn policy_simulation_context(req: PolicySimulationRequest) -> QidResult<PolicyContext> {
    if req.action.trim().is_empty() {
        return Err(QidError::BadRequest {
            message: "policy simulation action must not be empty".to_string(),
        });
    }
    Ok(PolicyContext {
        subject_id: req.subject,
        groups: req.groups,
        roles: req.roles,
        entitlements: req.entitlements,
        device_id: req.device_id,
        posture: req.posture,
        acr: req.acr,
        auth_age_seconds: req.auth_age_seconds,
        risk_score: req.risk_score,
        resource_host: req.resource_host,
        resource_action: Some(req.action),
        pep_registration: req.pep_registration.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::state::SharedState;
    use qid_crypto::LocalSigner;
    use qid_storage::FileRepository;

    #[tokio::test]
    async fn simulation_uses_realm_fallback_default_without_active_bundle() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store_path = dir.path().join("store.json");
        let repo = FileRepository::new(store_path.to_str().expect("valid temp path"))
            .await
            .expect("file repository");
        let mut config = qid_core::test_helpers::test_config();
        config.realms[0].policy.default_decision = "step_up".to_string();
        // Effective policy requires the same persisted tenant binding used by
        // configured realms at startup, including an implicit default tenant.
        repo.create_realm(
            &TenantId::from("default"),
            &RealmId::from("test"),
            &config.realms[0].issuer,
            config.realms[0].display_name.as_deref(),
        )
        .await
        .expect("stored default tenant binding");
        let signer = Arc::new(LocalSigner::from_secret(
            "test",
            b"test-secret-for-policy-simulation",
        ));
        let state = SharedState::new(config, Arc::new(repo), signer, serde_json::json!({}))
            .expect("shared state");
        let req: PolicySimulationRequest = serde_json::from_value(serde_json::json!({
            "subject": "alice@example.com",
            "action": "document.read"
        }))
        .expect("simulation request");

        let response = run_policy_simulation(&state, "test", req)
            .await
            .expect("simulation");
        assert_eq!(response.active_bundle, None);
        assert_eq!(response.decision.decision, qid_policy::Decision::StepUp);
    }
}
