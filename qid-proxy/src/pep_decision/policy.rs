use super::*;

use qid_core::state::CachedPolicyBundle;
use qid_iga::EffectivePolicy;

/// Resolve a realm's effective policy with a per-realm in-memory cache.
pub(super) async fn load_effective_policy<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
) -> QidResult<EffectivePolicy> {
    // ReBAC scope is authoritative storage state, not a config-derived
    // default. Resolve it before accepting a cached evaluator.
    let rebac_scope = qid_iga::rebac_scope_for_realm(state.repo.as_ref(), realm_id).await?;
    let cached = state
        .policy_bundle_cache
        .read()
        .ok()
        .and_then(|guard| guard.get(realm_id).cloned());
    if let Some(cached) = cached {
        if cached.rebac_scope == rebac_scope {
            match qid_iga::effective_policy_from_cached(
                state.repo.clone(),
                realm_id,
                cached.name.as_deref(),
                &cached.compiled_json,
                &rebac_scope,
                cached.revision.clone(),
            ) {
                Ok(snapshot) => return Ok(snapshot),
                Err(_) => {
                    tracing::warn!(
                        realm = realm_id,
                        "cached policy bundle is invalid, reloading from storage"
                    );
                }
            }
        }
        if let Ok(mut guard) = state.policy_bundle_cache.write()
            && guard
                .get(realm_id)
                .is_some_and(|entry| entry.revision == cached.revision)
        {
            guard.remove(realm_id);
        }
    }

    // Cold path: fetch the active bundle (or fallback) and cache the snapshot.
    let stored = state
        .repo
        .get_active_policy_bundle(&realm_id.to_string().into())
        .await?;
    if stored.is_none() {
        // No bundle is configured: fall back to the realm's configured
        // default (deny unless configured). Unknown values fail closed and
        // loudly; startup validation rejects them first.
        metrics::counter!("qid_proxy_pep_decision_fail_closed_total").increment(1);
    }
    let snapshot = qid_iga::effective_policy_from_stored(
        state.repo.clone(),
        &state.config,
        realm_id,
        &rebac_scope,
        stored.as_ref(),
    )?;
    let compiled_json = match &stored {
        Some(bundle) => bundle.compiled_json.clone(),
        None => qid_iga::fallback_policy_json(&state.config, realm_id)?,
    };
    state
        .policy_bundle_cache
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            realm_id.to_string(),
            CachedPolicyBundle {
                name: stored.map(|bundle| bundle.name),
                compiled_json,
                rebac_scope: snapshot.rebac_scope.clone(),
                revision: snapshot.revision.clone(),
            },
        );
    Ok(snapshot)
}
