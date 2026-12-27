//! Shared effective policy resolution for realms.
//!
//! A realm's effective policy is its sole active stored bundle when one exists,
//! otherwise its configured fallback default decision. The policy engine always
//! carries the tenant-scoped ReBAC evaluator so relationship rules resolve in
//! the same scope as the admin ReBAC API.

use std::sync::Arc;

use qid_core::{
    config::QidConfig,
    error::{QidError, QidResult},
    models::PolicyBundle as StoredPolicyBundle,
    tenant::RealmId,
};
use qid_policy::{NativePolicyEngine, PolicyBundle};
use qid_storage::traits::{PolicyRepository, RebacRepository};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The policy engine and identity a realm resolves to for a decision.
pub struct EffectivePolicy {
    pub engine: NativePolicyEngine,
    /// Active stored bundle name, or `None` when the realm fallback applies.
    pub bundle_name: Option<String>,
    /// Stable content identity of the realm, bundle and ReBAC scope.
    pub revision: String,
}

/// Fallback bundle for a realm without an active stored bundle.
pub fn fallback_bundle_for_realm(config: &QidConfig, realm_id: &str) -> QidResult<PolicyBundle> {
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
    Ok(PolicyBundle {
        version: "1".to_string(),
        rules: Vec::new(),
        default_decision,
    })
}

/// Tenant scope for ReBAC namespaces in policy decisions: the realm's tenant
/// when configured, otherwise the realm itself. The fallback matches nothing
/// the tenant-scoped admin API wrote, keeping relationship checks fail-closed.
pub fn rebac_scope_for_realm(config: &QidConfig, realm_id: &str) -> String {
    config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .and_then(|realm| realm.tenant_id.clone())
        .unwrap_or_else(|| realm_id.to_string())
}

/// Serialized native form of a realm's fallback bundle.
pub fn fallback_policy_json(config: &QidConfig, realm_id: &str) -> QidResult<Value> {
    let bundle = fallback_bundle_for_realm(config, realm_id)?;
    Ok(serde_json::json!({
        "version": bundle.version,
        "rules": [],
        "default_decision": bundle.default_decision.as_str(),
    }))
}

fn update_revision_field(hasher: &mut Sha256, label: &[u8], value: &[u8]) {
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label);
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn policy_revision(
    realm_id: &str,
    bundle_name: Option<&str>,
    compiled_json: &Value,
    rebac_scope: &str,
) -> QidResult<String> {
    let compiled = serde_json::to_vec(compiled_json).map_err(|e| QidError::Config {
        message: format!("invalid policy bundle: {e}"),
    })?;
    let mut hasher = Sha256::new();
    update_revision_field(&mut hasher, b"realm", realm_id.as_bytes());
    match bundle_name {
        Some(name) => update_revision_field(&mut hasher, b"bundle_name", name.as_bytes()),
        None => update_revision_field(&mut hasher, b"fallback", b"default"),
    }
    update_revision_field(&mut hasher, b"compiled_bundle", &compiled);
    update_revision_field(&mut hasher, b"rebac_scope", rebac_scope.as_bytes());
    Ok(format!("{:x}", hasher.finalize()))
}

fn build_effective_policy<R>(
    repo: Arc<R>,
    config: &QidConfig,
    realm_id: &str,
    bundle_name: Option<&str>,
    compiled_json: &Value,
    revision: Option<String>,
) -> QidResult<EffectivePolicy>
where
    R: RebacRepository + Send + Sync + 'static,
{
    let bundle: PolicyBundle =
        serde_json::from_value(compiled_json.clone()).map_err(|e| QidError::Config {
            message: format!("invalid policy bundle: {e}"),
        })?;
    let rebac_scope = rebac_scope_for_realm(config, realm_id);
    // Cache hits carry the revision computed when the entry was stored;
    // recomputing it would serialize and hash the whole bundle per request.
    let revision = match revision {
        Some(revision) => revision,
        None => policy_revision(realm_id, bundle_name, compiled_json, &rebac_scope)?,
    };
    let mut engine = NativePolicyEngine::new().with_rebac_evaluator(
        crate::rebac::tenant_scoped_rebac_evaluator(repo, &rebac_scope),
    );
    engine.load(bundle, bundle_name.unwrap_or("default").to_string());
    Ok(EffectivePolicy {
        engine,
        bundle_name: bundle_name.map(ToOwned::to_owned),
        revision,
    })
}

/// Build the effective policy from an optional stored active bundle.
pub fn effective_policy_from_stored<R>(
    repo: Arc<R>,
    config: &QidConfig,
    realm_id: &str,
    stored: Option<&StoredPolicyBundle>,
) -> QidResult<EffectivePolicy>
where
    R: RebacRepository + Send + Sync + 'static,
{
    match stored {
        Some(bundle) => build_effective_policy(
            repo,
            config,
            realm_id,
            Some(&bundle.name),
            &bundle.compiled_json,
            None,
        ),
        None => {
            let compiled_json = fallback_policy_json(config, realm_id)?;
            build_effective_policy(repo, config, realm_id, None, &compiled_json, None)
        }
    }
}

/// Rebuild a cached effective policy under the revision stored with the
/// cache entry (not recomputed), returning `Config` when the cached
/// compiled bundle is invalid so callers can drop it and reload.
pub fn effective_policy_from_cached<R>(
    repo: Arc<R>,
    config: &QidConfig,
    realm_id: &str,
    bundle_name: Option<&str>,
    compiled_json: &Value,
    revision: String,
) -> QidResult<EffectivePolicy>
where
    R: RebacRepository + Send + Sync + 'static,
{
    build_effective_policy(
        repo,
        config,
        realm_id,
        bundle_name,
        compiled_json,
        Some(revision),
    )
}

/// Load the active stored bundle for a realm (or its fallback when absent)
/// and attach the realm-tenant-scoped ReBAC evaluator.
pub async fn load_effective_policy<R>(
    repo: Arc<R>,
    config: &QidConfig,
    realm_id: &str,
) -> QidResult<EffectivePolicy>
where
    R: PolicyRepository + RebacRepository + Send + Sync + 'static,
{
    let stored = repo
        .get_active_policy_bundle(&RealmId::from(realm_id))
        .await?;
    effective_policy_from_stored(repo, config, realm_id, stored.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qid_core::models::PolicyBundle as StoredPolicyBundle;
    use qid_policy::{Decision, PolicyContext, PolicyEngine};
    use qid_storage::FileRepository;
    use tempfile::TempDir;

    fn test_config() -> QidConfig {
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

    async fn test_repo() -> (FileRepository, TempDir) {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("store.json");
        let repo = FileRepository::new(path.to_str().expect("valid temp path"))
            .await
            .expect("file repository");
        (repo, dir)
    }

    #[test]
    fn fallback_uses_realm_default_denies_unknown_and_rejects_invalid() {
        let config = test_config();
        let step_up = fallback_bundle_for_realm(&config, "realm-a").expect("fallback");
        assert!(step_up.rules.is_empty());
        assert_eq!(step_up.default_decision, Decision::StepUp);
        let unknown = fallback_bundle_for_realm(&config, "unknown-realm").expect("fallback");
        assert_eq!(unknown.default_decision, Decision::Deny);
        let err = fallback_bundle_for_realm(&config, "realm-c").expect_err("invalid default");
        assert!(matches!(err, QidError::Config { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn revision_is_stable_and_changes_with_content_name_realm_and_scope() {
        fn stored(name: &str, compiled: &Value) -> StoredPolicyBundle {
            StoredPolicyBundle {
                id: format!("realm-a:{name}"),
                realm_id: "realm-a".to_string(),
                name: name.to_string(),
                source_hash: "sha256:test".to_string(),
                compiled_json: compiled.clone(),
                version: 1,
                active: true,
            }
        }

        let config = test_config();
        let (repo, _dir) = test_repo().await;
        let repo = Arc::new(repo);
        let compiled = serde_json::json!({
            "version": "1",
            "default_decision": "allow",
            "rules": []
        });
        let bundle = stored("bundle-a", &compiled);

        let first = effective_policy_from_stored(repo.clone(), &config, "realm-a", Some(&bundle))
            .expect("effective policy");
        let second = effective_policy_from_stored(repo.clone(), &config, "realm-a", Some(&bundle))
            .expect("effective policy");
        assert!(!first.revision.is_empty());
        assert_eq!(first.revision, second.revision);

        let renamed = effective_policy_from_stored(
            repo.clone(),
            &config,
            "realm-a",
            Some(&stored("bundle-b", &compiled)),
        )
        .expect("effective policy");
        assert_ne!(first.revision, renamed.revision);

        let changed_content = serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": []
        });
        let changed = effective_policy_from_stored(
            repo.clone(),
            &config,
            "realm-a",
            Some(&stored("bundle-a", &changed_content)),
        )
        .expect("effective policy");
        assert_ne!(first.revision, changed.revision);

        let mut other_realm_bundle = stored("bundle-a", &compiled);
        other_realm_bundle.realm_id = "realm-b".to_string();
        let other_realm = effective_policy_from_stored(
            repo.clone(),
            &config,
            "realm-b",
            Some(&other_realm_bundle),
        )
        .expect("effective policy");
        assert_ne!(first.revision, other_realm.revision);

        let mut scoped_config = test_config();
        scoped_config.realms[0].tenant_id = Some("tenant-other".to_string());
        let other_scope =
            effective_policy_from_stored(repo.clone(), &scoped_config, "realm-a", Some(&bundle))
                .expect("effective policy");
        assert_ne!(first.revision, other_scope.revision);

        let fallback = effective_policy_from_stored(repo.clone(), &config, "realm-a", None)
            .expect("effective policy");
        assert_ne!(first.revision, fallback.revision);

        // The cached constructor honors the stored revision verbatim.
        let cached = effective_policy_from_cached(
            repo,
            &config,
            "realm-a",
            Some("bundle-a"),
            &compiled,
            "cached-revision".to_string(),
        )
        .expect("effective policy");
        assert_eq!(cached.revision, "cached-revision");
    }

    #[tokio::test]
    async fn stored_active_bundle_wins_over_realm_fallback() {
        let config = test_config();
        let (repo, _dir) = test_repo().await;
        let repo = Arc::new(repo);
        repo.create_policy_bundle(&StoredPolicyBundle {
            id: "realm-a:enforced".to_string(),
            realm_id: "realm-a".to_string(),
            name: "enforced".to_string(),
            source_hash: "sha256:test".to_string(),
            compiled_json: serde_json::json!({
                "version": "1",
                "default_decision": "deny",
                "rules": []
            }),
            version: 1,
            active: true,
        })
        .await
        .expect("policy bundle stored");

        let snapshot = load_effective_policy(repo.clone(), &config, "realm-a")
            .await
            .expect("effective policy");
        assert_eq!(snapshot.bundle_name.as_deref(), Some("enforced"));
        assert_eq!(
            snapshot
                .engine
                .decide(&PolicyContext::default())
                .await
                .decision,
            Decision::Deny
        );

        let fallback =
            effective_policy_from_stored(repo, &config, "realm-a", None).expect("fallback");
        assert_eq!(fallback.bundle_name, None);
        assert_eq!(
            fallback
                .engine
                .decide(&PolicyContext::default())
                .await
                .decision,
            Decision::StepUp
        );
    }
}
