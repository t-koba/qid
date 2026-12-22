use super::*;

pub async fn run_audit_retention_job<R: Repository>(
    repo: &R,
    config: AuditRetentionJobConfig,
) -> QidResult<AuditRetentionJobReport> {
    let realm = config.realm_id.as_ref().map(|id| RealmId(id.clone()));
    let realm_ref = realm.as_ref();
    let chain_verification = repo.verify_audit_chain(realm_ref).await?;
    if !chain_verification.valid {
        return Ok(AuditRetentionJobReport {
            status: AuditRetentionJobStatus::SkippedChainInvalid,
            realm_id: config.realm_id,
            chain_verification,
            plan: None,
            audit_event_id: None,
        });
    }

    let Some(plan) = repo
        .plan_audit_retention(realm_ref, config.now_epoch)
        .await?
    else {
        return Ok(AuditRetentionJobReport {
            status: AuditRetentionJobStatus::SkippedNoPolicy,
            realm_id: config.realm_id,
            chain_verification,
            plan: None,
            audit_event_id: None,
        });
    };

    let audit_event_id = if config.record_audit_event {
        let event_id = Ulid::new().to_string();
        repo.append_audit_event(&AuditEvent {
            id: event_id.clone(),
            realm_id: config.realm_id.clone(),
            actor: config.actor,
            action: "audit_retention.evaluate".to_string(),
            target_type: "audit_retention".to_string(),
            target_id: config
                .realm_id
                .as_deref()
                .unwrap_or("__global__")
                .to_string(),
            reason: config.reason,
            metadata_json: serde_json::json!({
                "retention_days": plan.retention_days,
                "legal_hold": plan.legal_hold,
                "cutoff_epoch": plan.cutoff_epoch,
                "checked_events": plan.checked_events,
                "expired_count": plan.expired_event_ids.len(),
                "retained_count": plan.retained_event_ids.len(),
                "expired_event_ids": plan.expired_event_ids,
            }),
            created_at: config.now_epoch,
            previous_hash: None,
            event_hash: None,
        })
        .await?;
        Some(event_id)
    } else {
        None
    };

    Ok(AuditRetentionJobReport {
        status: AuditRetentionJobStatus::Evaluated,
        realm_id: config.realm_id,
        chain_verification,
        plan: Some(plan),
        audit_event_id,
    })
}
