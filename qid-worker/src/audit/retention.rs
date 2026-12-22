use super::types::*;
use super::worm::{ArchiveEventOrder, write_audit_worm_archive};
use crate::AuditManifestSigner;
use qid_core::error::QidResult;
use qid_core::models::{AuditEvent, plan_audit_retention_enforcement};
use qid_core::tenant::RealmId;
use qid_storage::prelude::*;
use ulid::Ulid;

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

pub async fn run_audit_retention_execution_job<R, T>(
    repo: &R,
    archive_transport: &T,
    config: AuditRetentionExecutionConfig,
    signer: Option<&AuditManifestSigner>,
) -> QidResult<AuditRetentionExecutionReport>
where
    R: Repository,
    T: WormArchiveTransport,
{
    let realm = config.realm_id.as_ref().map(|id| RealmId(id.clone()));
    let realm_ref = realm.as_ref();
    let chain_verification = repo.verify_audit_chain(realm_ref).await?;
    if !chain_verification.valid {
        return Ok(AuditRetentionExecutionReport {
            status: AuditRetentionExecutionStatus::SkippedChainInvalid,
            realm_id: config.realm_id,
            chain_verification,
            retention_plan: None,
            archive_report: None,
            purge_event_ids: Vec::new(),
            audit_event_id: None,
        });
    }

    let Some(retention_config) = repo.get_audit_retention_config(realm_ref).await? else {
        return Ok(AuditRetentionExecutionReport {
            status: AuditRetentionExecutionStatus::SkippedNoPolicy,
            realm_id: config.realm_id,
            chain_verification,
            retention_plan: None,
            archive_report: None,
            purge_event_ids: Vec::new(),
            audit_event_id: None,
        });
    };

    let events = repo.audit_retention_snapshot(realm_ref).await?;
    let retention_plan =
        plan_audit_retention_enforcement(&retention_config, config.now_epoch, &events);

    if retention_plan.legal_hold {
        return Ok(AuditRetentionExecutionReport {
            status: AuditRetentionExecutionStatus::SkippedLegalHold,
            realm_id: config.realm_id,
            chain_verification,
            retention_plan: Some(retention_plan),
            archive_report: None,
            purge_event_ids: Vec::new(),
            audit_event_id: None,
        });
    }

    if retention_plan.expired_event_ids.is_empty() {
        return Ok(AuditRetentionExecutionReport {
            status: AuditRetentionExecutionStatus::SkippedNoExpiredEvents,
            realm_id: config.realm_id,
            chain_verification,
            retention_plan: Some(retention_plan),
            archive_report: None,
            purge_event_ids: Vec::new(),
            audit_event_id: None,
        });
    }

    let archive_report = if config.archive_required {
        let archive_report = write_audit_worm_archive(
            repo,
            archive_transport,
            AuditWormArchiveConfig {
                realm_id: config.realm_id.clone(),
                limit: retention_plan.checked_events,
                now_epoch: config.now_epoch,
                include_metadata: config.include_metadata_in_archive,
                actor: config.actor.clone(),
                reason: config.reason.clone(),
                record_audit_event: true,
                timestamp: config.timestamp.clone(),
            },
            &events,
            ArchiveEventOrder::OldestFirst,
            signer,
        )
        .await?;
        if archive_report.status != AuditWormArchiveStatus::Archived {
            return Ok(AuditRetentionExecutionReport {
                status: AuditRetentionExecutionStatus::SkippedArchiveRequired,
                realm_id: config.realm_id,
                chain_verification,
                retention_plan: Some(retention_plan),
                archive_report: Some(archive_report),
                purge_event_ids: Vec::new(),
                audit_event_id: None,
            });
        }
        Some(archive_report)
    } else {
        None
    };

    let purge_event_ids = retention_plan.expired_event_ids.clone();
    let audit_event_id = if config.record_audit_event {
        let event_id = Ulid::new().to_string();
        repo.append_audit_event(&AuditEvent {
            id: event_id.clone(),
            realm_id: config.realm_id.clone(),
            actor: config.actor,
            action: "audit_retention.ready".to_string(),
            target_type: "audit_retention".to_string(),
            target_id: config
                .realm_id
                .as_deref()
                .unwrap_or("__global__")
                .to_string(),
            reason: config.reason,
            metadata_json: serde_json::json!({
                "purge_event_ids": purge_event_ids,
                "purge_count": purge_event_ids.len(),
                "archive_required": config.archive_required,
                "archive_body_location": archive_report
                    .as_ref()
                    .and_then(|report| report.body_object.as_ref())
                    .map(|object| object.location.clone()),
                "archive_manifest_location": archive_report
                    .as_ref()
                    .and_then(|report| report.manifest_object.as_ref())
                    .map(|object| &object.location),
                "archive_signature_location": archive_report
                    .as_ref()
                    .and_then(|report| report.signature_object.as_ref())
                    .map(|object| &object.location),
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

    Ok(AuditRetentionExecutionReport {
        status: AuditRetentionExecutionStatus::Ready,
        realm_id: config.realm_id,
        chain_verification,
        retention_plan: Some(retention_plan),
        archive_report,
        purge_event_ids,
        audit_event_id,
    })
}
