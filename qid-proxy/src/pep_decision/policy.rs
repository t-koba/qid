use super::*;

pub(super) fn fallback_bundle_for_realm(
    config: &QidConfig,
    realm_id: &str,
) -> QidResult<qid_policy::PolicyBundle> {
    let name = config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .map(|realm| realm.policy.default_decision.clone())
        .unwrap_or_else(|| "deny".to_string());
    let Some(default_decision) = qid_policy::Decision::parse(&name) else {
        return Err(QidError::Config {
            message: format!("realm {realm_id} has invalid policy default_decision: {name}"),
        });
    };
    Ok(qid_policy::PolicyBundle {
        version: "1".to_string(),
        rules: Vec::new(),
        default_decision,
    })
}

/// Tenant scope for ReBAC namespaces in policy decisions: the realm's tenant
/// when configured, otherwise the realm itself. The fallback matches nothing
/// the tenant-scoped admin API wrote, keeping relationship checks fail-closed.
pub(super) fn rebac_scope_for_realm(config: &QidConfig, realm_id: &str) -> String {
    config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .and_then(|realm| realm.tenant_id.clone())
        .unwrap_or_else(|| realm_id.to_string())
}

pub(super) async fn load_policy_engine<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<NativePolicyEngine> {
    // Try the in-memory cache first (fast path, no DB)
    if let Ok(guard) = state.policy_bundle_cache.read()
        && let Some((ref name, ref compiled_json)) = *guard
    {
        let cache_prefix = format!("{realm_id}:");
        if name.starts_with(&cache_prefix) {
            if let Ok(policy_bundle) =
                serde_json::from_value::<qid_policy::PolicyBundle>(compiled_json.clone())
            {
                let mut engine = NativePolicyEngine::new().with_rebac_evaluator(
                    qid_iga::tenant_scoped_rebac_evaluator(
                        state.repo.clone(),
                        &rebac_scope_for_realm(&state.config, realm_id),
                    ),
                );
                engine.load(policy_bundle, name.clone());
                return Ok(engine);
            }
            tracing::warn!("cached policy bundle is invalid, falling back to DB");
        }
    }

    // Cold path: load from DB and cache
    let mut engine =
        NativePolicyEngine::new().with_rebac_evaluator(qid_iga::tenant_scoped_rebac_evaluator(
            state.repo.clone(),
            &rebac_scope_for_realm(&state.config, realm_id),
        ));

    if let Some(bundle) = state
        .repo
        .get_active_policy_bundle(&realm_id.to_string().into())
        .await?
    {
        let policy_bundle: qid_policy::PolicyBundle =
            serde_json::from_value(bundle.compiled_json.clone()).map_err(|e| QidError::Config {
                message: format!("invalid policy bundle: {e}"),
            })?;
        // Use name before moving into cache
        engine.load(policy_bundle, bundle.name.clone());
        // Cache for subsequent requests (fast path avoids DB)
        *state
            .policy_bundle_cache
            .write()
            .unwrap_or_else(|e| e.into_inner()) =
            Some((format!("{realm_id}:{}", bundle.name), bundle.compiled_json));
    } else {
        // No bundle is configured: fall back to the realm's configured
        // default (deny unless configured). Unknown values fail closed and
        // loudly; startup validation rejects them first.
        metrics::counter!("qid_proxy_pep_decision_fail_closed_total").increment(1);
        let default = fallback_bundle_for_realm(&state.config, realm_id)?;
        engine.load(default, "default".to_string());
    }

    Ok(engine)
}
