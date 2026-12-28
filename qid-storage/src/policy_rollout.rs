use qid_core::{
    error::{QidError, QidResult},
    models::{AuditEvent, PolicyBundle},
    tenant::RealmId,
};
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// Plan one explicit configuration rollout without mutating the stored snapshot.
/// Configured bundles are upserted by realm/name; active bundles omitted by the
/// configuration are deactivated, while unconfigured inactive records remain.
pub(crate) fn plan_policy_bundle_rollout(
    realm_id: &RealmId,
    current: &[PolicyBundle],
    desired: &[PolicyBundle],
) -> QidResult<Vec<PolicyBundle>> {
    let mut by_name = HashMap::with_capacity(desired.len());
    let mut ids = HashSet::with_capacity(desired.len());
    let mut active = false;
    for bundle in desired {
        if bundle.realm_id != realm_id.0
            || bundle.id.trim().is_empty()
            || bundle.name.trim().is_empty()
        {
            return Err(QidError::BadRequest {
                message: "policy rollout bundles must have a non-empty ID/name and match the realm"
                    .into(),
            });
        }
        if !ids.insert(bundle.id.as_str()) || by_name.insert(bundle.name.as_str(), bundle).is_some()
        {
            return Err(QidError::BadRequest {
                message: "policy rollout contains duplicate bundle IDs or names".into(),
            });
        }
        if bundle.active && std::mem::replace(&mut active, true) {
            return Err(QidError::BadRequest {
                message: "policy rollout may configure at most one enforcing bundle".into(),
            });
        }
    }

    let mut current_names = HashSet::with_capacity(current.len());
    let mut next = Vec::with_capacity(current.len() + desired.len());
    for stored in current {
        if stored.realm_id != realm_id.0 || !current_names.insert(stored.name.as_str()) {
            return Err(QidError::Conflict {
                message: "stored policy bundle identities are ambiguous".into(),
            });
        }
        let mut bundle = stored.clone();
        if let Some(configured) = by_name.remove(stored.name.as_str()) {
            if stored.compiled_json != configured.compiled_json
                || stored.active != configured.active
            {
                bundle.compiled_json = configured.compiled_json.clone();
                bundle.source_hash = configured.source_hash.clone();
                bundle.active = configured.active;
                bundle.version =
                    stored
                        .version
                        .checked_add(1)
                        .ok_or_else(|| QidError::Conflict {
                            message: format!("policy bundle {} version is exhausted", stored.name),
                        })?;
            }
        } else if stored.active {
            bundle.active = false;
            bundle.version = stored
                .version
                .checked_add(1)
                .ok_or_else(|| QidError::Conflict {
                    message: format!("policy bundle {} version is exhausted", stored.name),
                })?;
        }
        next.push(bundle);
    }

    next.extend(by_name.into_values().map(|bundle| {
        let mut bundle = bundle.clone();
        bundle.version = 1;
        bundle
    }));
    next.sort_by(|a, b| {
        std::cmp::Reverse(a.version)
            .cmp(&std::cmp::Reverse(b.version))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(next)
}

pub(crate) fn same_policy_bundle(a: &PolicyBundle, b: &PolicyBundle) -> bool {
    a.id == b.id
        && a.realm_id == b.realm_id
        && a.name == b.name
        && a.source_hash == b.source_hash
        && a.compiled_json == b.compiled_json
        && a.version == b.version
        && a.active == b.active
}

/// Fill the audit record from the committed policy snapshot and bind it to the
/// same realm as the rollout.
pub(crate) fn policy_rollout_audit_event(
    event: &AuditEvent,
    realm_id: &RealmId,
    bundles: &[PolicyBundle],
) -> QidResult<AuditEvent> {
    if event.realm_id.as_deref() != Some(realm_id.as_str()) || event.target_id != realm_id.as_str()
    {
        return Err(QidError::BadRequest {
            message: "policy rollout audit event must target its realm".into(),
        });
    }
    let mut event = event.clone();
    event.metadata_json = json!({
        "bundles": bundles.iter().map(|bundle| json!({
            "id": bundle.id,
            "name": bundle.name,
            "source_hash": bundle.source_hash,
            "version": bundle.version,
            "active": bundle.active,
        })).collect::<Vec<_>>(),
    });
    Ok(event)
}
