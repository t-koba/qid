use super::timestamp::request_and_verify_timestamp;
use super::types::*;
use crate::{AuditManifestSigner, hex_sha256};
use qid_core::error::{QidError, QidResult};
use qid_core::models::AuditEvent;
use qid_core::tenant::RealmId;
use qid_observability::audit::{AuditExportOptions, export_jsonl};
use qid_storage::prelude::*;
use std::collections::BTreeMap;
use ulid::Ulid;

pub(crate) enum ArchiveEventOrder {
    NewestFirst,
    OldestFirst,
}

pub async fn run_audit_worm_archive_job<R, T>(
    repo: &R,
    transport: &T,
    config: AuditWormArchiveConfig,
    signer: Option<&AuditManifestSigner>,
) -> QidResult<AuditWormArchiveReport>
where
    R: Repository,
    T: WormArchiveTransport,
{
    let realm = config.realm_id.as_ref().map(|id| RealmId(id.clone()));
    let events = repo.list_audit_events(realm.as_ref(), config.limit).await?;
    write_audit_worm_archive(
        repo,
        transport,
        config,
        &events,
        ArchiveEventOrder::NewestFirst,
        signer,
    )
    .await
}

pub(super) async fn write_audit_worm_archive<R, T>(
    repo: &R,
    transport: &T,
    config: AuditWormArchiveConfig,
    events: &[AuditEvent],
    order: ArchiveEventOrder,
    signer: Option<&AuditManifestSigner>,
) -> QidResult<AuditWormArchiveReport>
where
    R: Repository,
    T: WormArchiveTransport,
{
    let Some((head, tail)) = events.first().zip(events.last()) else {
        return Ok(AuditWormArchiveReport {
            status: AuditWormArchiveStatus::SkippedNoEvents,
            realm_id: config.realm_id,
            event_count: 0,
            manifest: None,
            body_object: None,
            timestamp_object: None,
            signature_object: None,
            manifest_object: None,
            audit_event_id: None,
        });
    };
    let (first, last) = match order {
        ArchiveEventOrder::NewestFirst => (tail, head),
        ArchiveEventOrder::OldestFirst => (head, tail),
    };

    let export_options = AuditExportOptions {
        include_metadata: config.include_metadata,
        traceparent: None,
        audit_correlation_id: None,
    };
    let body = export_jsonl(events, &export_options)
        .map_err(|e| QidError::Internal {
            message: e.to_string(),
        })?
        .into_bytes();
    let archive_id = Ulid::new().to_string();
    let stream = config.realm_id.as_deref().unwrap_or("__global__");
    let base_key = format!("audit/{stream}/{}/{archive_id}", config.now_epoch);
    let body_key = format!("{base_key}.jsonl");
    let timestamp_key = format!("{base_key}.timestamp.tsr");
    let timestamp = match &config.timestamp {
        Some(timestamp_config) => {
            let (token, evidence) =
                request_and_verify_timestamp(&body, timestamp_config, timestamp_key.clone())
                    .await?;
            Some((token, evidence))
        }
        None => None,
    };
    let manifest = AuditEvidenceManifest {
        schema_version: AuditEvidenceManifest::SCHEMA_VERSION.to_string(),
        realm_id: config.realm_id.clone(),
        generated_at: config.now_epoch,
        event_count: events.len(),
        first_event_id: Some(first.id.clone()),
        last_event_id: Some(last.id.clone()),
        first_event_hash: first.event_hash.clone(),
        last_event_hash: last.event_hash.clone(),
        body_sha256: hex_sha256(&body),
        body_key: body_key.clone(),
        timestamp: timestamp.as_ref().map(|(_, evidence)| evidence.clone()),
    };

    // Sign the bytes that will be archived, before committing any WORM objects.
    let manifest_body = serde_json::to_vec(&manifest).map_err(|e| QidError::Internal {
        message: e.to_string(),
    })?;
    let signature = signer
        .map(|signer| signer.sign(&manifest_body))
        .transpose()?;

    let body_object = transport
        .put_once(AuditWormObject {
            key: body_key.clone(),
            content_type: "application/x-ndjson".to_string(),
            body,
            metadata: archive_metadata(&config, "body"),
        })
        .map_err(|e| QidError::Storage { message: e })?;
    let timestamp_object = if let Some((token, _)) = timestamp {
        Some(
            transport
                .put_once(AuditWormObject {
                    key: timestamp_key,
                    content_type: "application/timestamp-reply".to_string(),
                    body: token,
                    metadata: archive_metadata(&config, "rfc3161_timestamp"),
                })
                .map_err(|e| QidError::Storage { message: e })?,
        )
    } else {
        None
    };
    let signature_object = signature
        .map(|signature| {
            transport.put_once(AuditWormObject {
                key: format!("{base_key}.manifest.jws"),
                content_type: "application/jose".to_string(),
                body: signature.into_bytes(),
                metadata: archive_metadata(&config, "manifest_signature"),
            })
        })
        .transpose()
        .map_err(|message| QidError::Storage { message })?;
    // Publish the manifest only after all required proof sidecars are stored.
    let manifest_object = transport
        .put_once(AuditWormObject {
            key: format!("{base_key}.manifest.json"),
            content_type: "application/json".to_string(),
            body: manifest_body,
            metadata: archive_metadata(&config, "manifest"),
        })
        .map_err(|e| QidError::Storage { message: e })?;

    let audit_event_id = if config.record_audit_event {
        let event_id = Ulid::new().to_string();
        repo.append_audit_event(&AuditEvent {
            id: event_id.clone(),
            realm_id: config.realm_id.clone(),
            actor: config.actor,
            action: "audit_worm.archive".to_string(),
            target_type: "audit_worm".to_string(),
            target_id: body_key,
            reason: config.reason,
            metadata_json: serde_json::json!({
                "event_count": manifest.event_count,
                "body_sha256": manifest.body_sha256,
                "body_location": body_object.location,
                "timestamp_location": timestamp_object.as_ref().map(|object| object.location.clone()),
                "tsa_url": manifest.timestamp.as_ref().map(|timestamp| timestamp.tsa_url.clone()),
                "manifest_location": manifest_object.location,
                "signature_location": signature_object.as_ref().map(|object| &object.location),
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

    Ok(AuditWormArchiveReport {
        status: AuditWormArchiveStatus::Archived,
        realm_id: config.realm_id,
        event_count: manifest.event_count,
        manifest: Some(manifest),
        body_object: Some(body_object),
        timestamp_object,
        signature_object,
        manifest_object: Some(manifest_object),
        audit_event_id,
    })
}

fn archive_metadata(config: &AuditWormArchiveConfig, kind: &str) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("qid-object-kind".to_string(), kind.to_string());
    metadata.insert("qid-generated-at".to_string(), config.now_epoch.to_string());
    metadata.insert(
        "qid-realm-id".to_string(),
        config
            .realm_id
            .clone()
            .unwrap_or_else(|| "__global__".to_string()),
    );
    metadata
}
