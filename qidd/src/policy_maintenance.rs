use anyhow::{Context, bail};
use qid_core::{config::QidConfig, models::AuditEvent, tenant::RealmId, util::now_seconds};
use qid_storage::{AnyRepository, FileFlushMode, prelude::*};
use serde_json::json;

use crate::{Args, configured_state::configured_policy_bundle_set, startup::connect_storage};

pub(crate) async fn apply_policy_bundles(
    args: &Args,
    config: QidConfig,
    realm_name: &str,
) -> anyhow::Result<()> {
    let config_path = super::preflight_config(args, &config)?;
    let realm = config
        .realms
        .iter()
        .find(|realm| realm.id == realm_name)
        .with_context(|| format!("realm {realm_name} is not configured"))?;
    let desired = configured_policy_bundle_set(&config_path, realm).await?;
    let realm_id = RealmId::from(realm.id.clone());
    let repo = connect_storage(&config, FileFlushMode::Immediate).await?;
    verify_stored_realm(&repo, realm).await?;

    let (after, changed) = repo
        .replace_policy_bundles(&realm_id, &desired)
        .await
        .with_context(|| {
            format!(
                "failed to apply policy bundle rollout in realm {}",
                realm.id
            )
        })?;
    if changed {
        let event = AuditEvent {
            id: ulid::Ulid::new().to_string(),
            realm_id: Some(realm.id.clone()),
            actor: "local-maintenance".into(),
            action: "policy_bundle.rollout".into(),
            target_type: "policy_bundle_set".into(),
            target_id: realm.id.clone(),
            reason: "explicit qidd policy rollout".into(),
            metadata_json: json!({
                "bundles": after.iter().map(|bundle| json!({
                    "id": bundle.id,
                    "name": bundle.name,
                    "source_hash": bundle.source_hash,
                    "version": bundle.version,
                    "active": bundle.active,
                })).collect::<Vec<_>>(),
            }),
            created_at: now_seconds(),
            previous_hash: None,
            event_hash: None,
        };
        repo.append_audit_event(&event).await.map_err(|error| {
            anyhow::anyhow!("policy rollout succeeded but its audit event failed: {error}")
        })?;
        println!(
            "Applied {} configured policy bundle(s) for realm {}. Restart qidd to load the new policies.",
            desired.len(),
            realm.id
        );
    } else {
        println!(
            "Configured policy bundles for realm {} already match storage.",
            realm.id
        );
    }
    Ok(())
}

async fn verify_stored_realm(
    repo: &AnyRepository,
    realm: &qid_core::config::RealmConfig,
) -> anyhow::Result<()> {
    let realm_id = RealmId::from(realm.id.clone());
    let issuer = repo
        .get_realm_issuer(&realm_id)
        .await?
        .with_context(|| format!("realm {} does not exist in storage", realm.id))?;
    if issuer != realm.issuer {
        bail!(
            "realm {} issuer mismatch: storage has {issuer}, config has {}",
            realm.id,
            realm.issuer
        );
    }
    let tenant = repo
        .get_realm_tenant(&realm_id)
        .await?
        .with_context(|| format!("realm {} has no tenant binding in storage", realm.id))?;
    if let Some(expected) = &realm.tenant_id
        && expected != &tenant
    {
        bail!(
            "realm {} tenant mismatch: storage has {tenant}, config has {expected}",
            realm.id
        );
    }
    Ok(())
}
