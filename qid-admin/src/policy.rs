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
    let mut engine = NativePolicyEngine::new();
    let active_bundle = state
        .repo
        .get_active_policy_bundle(&RealmId(realm.to_string()))
        .await?;
    let active_bundle_name = if let Some(bundle) = active_bundle {
        let policy_bundle: qid_policy::PolicyBundle = serde_json::from_value(bundle.compiled_json)
            .map_err(|e| QidError::Config {
                message: format!("invalid policy bundle: {e}"),
            })?;
        let bundle_name = bundle.name;
        engine.load(policy_bundle, bundle_name.clone());
        Some(bundle_name)
    } else {
        engine.load(
            qid_policy::PolicyBundle {
                version: "1".to_string(),
                rules: Vec::new(),
                default_decision: qid_policy::Decision::Deny,
            },
            "default".to_string(),
        );
        None
    };
    Ok(PolicySimulationResponse {
        realm_id: realm.to_string(),
        dry_run: true,
        active_bundle: active_bundle_name,
        decision: engine.explain(&ctx).await,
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
