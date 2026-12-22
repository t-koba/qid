use super::types::*;
use qid_core::error::{QidError, QidResult};
use qid_core::models::AuditEvent;
use qid_core::tenant::RealmId;
use qid_observability::audit::{AuditExportOptions, siem_webhook_payload};
use qid_storage::prelude::*;
use std::collections::BTreeMap;
use ulid::Ulid;

pub async fn run_audit_siem_delivery_job<R, T>(
    repo: &R,
    transport: &T,
    config: AuditSiemDeliveryConfig,
) -> QidResult<AuditSiemDeliveryReport>
where
    R: Repository,
    T: SiemWebhookTransport,
{
    if !config.endpoint_url.starts_with("https://") {
        return Err(QidError::Config {
            message: format!(
                "SIEM webhook endpoint_url must use https:// scheme, got: {}",
                config.endpoint_url
            ),
        });
    }
    let realm = config.realm_id.as_ref().map(|id| RealmId(id.clone()));
    let events = repo.list_audit_events(realm.as_ref(), config.limit).await?;
    if events.is_empty() {
        return Ok(skipped_siem_delivery_report(config));
    }

    let export_options = AuditExportOptions {
        include_metadata: config.include_metadata,
        traceparent: config.traceparent.clone(),
        audit_correlation_id: config.audit_correlation_id.clone(),
    };
    let payload = siem_webhook_payload(&events, &export_options, config.now_epoch);
    let delivery_id = format!(
        "siem-{}",
        qid_core::util::sha256_base64url(
            format!(
                "{}|{}|{}|{}",
                config.realm_id.as_deref().unwrap_or("global"),
                config.endpoint_url,
                config.now_epoch,
                payload["event_count"].as_u64().unwrap_or_default()
            )
            .as_bytes()
        )
    );
    repo.upsert_siem_delivery(&SiemDeliveryRecord {
        id: delivery_id.clone(),
        realm_id: config.realm_id.clone(),
        endpoint_url: config.endpoint_url.clone(),
        payload_json: payload.clone(),
        attempts: config.completed_attempts,
        next_retry_at: Some(config.now_epoch),
        status: SiemDeliveryStatus::Pending,
        last_error: None,
        created_at: config.now_epoch,
        updated_at: config.now_epoch,
    })
    .await?;
    let body = serde_json::to_vec(&payload).map_err(|e| qid_core::error::QidError::Internal {
        message: e.to_string(),
    })?;
    let response = transport
        .send(AuditSiemHttpRequest {
            method: "POST".to_string(),
            url: config.endpoint_url.clone(),
            headers: siem_delivery_headers(&config, body.len()),
            body,
        })
        .await;

    let (status, http_status, retry) =
        classify_siem_response(response, config.retry_policy, config.completed_attempts);
    let queue_status = siem_queue_status(&status);
    let next_retry_at = retry
        .delay_ms
        .map(|delay_ms| config.now_epoch.saturating_add(delay_ms.div_ceil(1_000)));
    if status != AuditSiemDeliveryStatus::SkippedDryRun {
        repo.mark_siem_delivery_status(
            &delivery_id,
            queue_status,
            retry.attempt,
            next_retry_at,
            retry.first_error.as_deref(),
            config.now_epoch,
        )
        .await?;
    }

    let event_count = events.len();
    let audit_event_id = if config.record_audit_event {
        let event_id = Ulid::new().to_string();
        repo.append_audit_event(&AuditEvent {
            id: event_id.clone(),
            realm_id: config.realm_id.clone(),
            actor: config.actor,
            action: "audit_siem.deliver".to_string(),
            target_type: "audit_siem".to_string(),
            target_id: config.endpoint_url.clone(),
            reason: config.reason,
            metadata_json: serde_json::json!({
                "status": status,
                "delivery_id": delivery_id,
                "event_count": event_count,
                "http_status": http_status,
                "retry": retry,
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

    Ok(AuditSiemDeliveryReport {
        status,
        delivery_id: Some(delivery_id),
        realm_id: config.realm_id,
        event_count,
        endpoint_url: config.endpoint_url,
        http_status,
        retry,
        audit_event_id,
    })
}

fn skipped_siem_delivery_report(config: AuditSiemDeliveryConfig) -> AuditSiemDeliveryReport {
    AuditSiemDeliveryReport {
        status: AuditSiemDeliveryStatus::SkippedNoEvents,
        delivery_id: None,
        realm_id: config.realm_id,
        event_count: 0,
        endpoint_url: config.endpoint_url,
        http_status: None,
        retry: AuditSiemRetryDecision {
            retry: false,
            attempt: config.completed_attempts + 1,
            delay_ms: None,
            first_error: None,
        },
        audit_event_id: None,
    }
}

fn classify_siem_response(
    response: Result<AuditSiemHttpResponse, String>,
    retry_policy: AuditSiemRetryPolicy,
    completed_attempts: u32,
) -> (AuditSiemDeliveryStatus, Option<u16>, AuditSiemRetryDecision) {
    match response {
        Ok(response) if !response.sent => (
            AuditSiemDeliveryStatus::SkippedDryRun,
            None,
            AuditSiemRetryDecision {
                retry: false,
                attempt: completed_attempts,
                delay_ms: None,
                first_error: None,
            },
        ),
        Ok(response) if (200..300).contains(&response.status) => (
            AuditSiemDeliveryStatus::Delivered,
            Some(response.status),
            AuditSiemRetryDecision {
                retry: false,
                attempt: completed_attempts + 1,
                delay_ms: None,
                first_error: None,
            },
        ),
        Ok(response) => {
            let retry = plan_siem_retry(retry_policy, completed_attempts, response.status);
            let status = if retry.retry {
                AuditSiemDeliveryStatus::FailedRetryable
            } else {
                AuditSiemDeliveryStatus::FailedPermanent
            };
            (status, Some(response.status), retry)
        }
        Err(e) => {
            let mut retry = plan_siem_retry(retry_policy, completed_attempts, 503);
            retry.first_error = Some(e);
            let status = if retry.retry {
                AuditSiemDeliveryStatus::FailedRetryable
            } else {
                AuditSiemDeliveryStatus::FailedPermanent
            };
            (status, None, retry)
        }
    }
}

fn siem_queue_status(status: &AuditSiemDeliveryStatus) -> SiemDeliveryStatus {
    match status {
        AuditSiemDeliveryStatus::Delivered => SiemDeliveryStatus::Delivered,
        AuditSiemDeliveryStatus::FailedRetryable => SiemDeliveryStatus::Pending,
        AuditSiemDeliveryStatus::FailedPermanent => SiemDeliveryStatus::Dead,
        AuditSiemDeliveryStatus::SkippedNoEvents | AuditSiemDeliveryStatus::SkippedDryRun => {
            SiemDeliveryStatus::Pending
        }
    }
}

pub async fn run_audit_siem_redrive_job<R, T>(
    repo: &R,
    transport: &T,
    config: AuditSiemRedriveConfig,
) -> QidResult<AuditSiemDeliveryReport>
where
    R: Repository,
    T: SiemWebhookTransport,
{
    let delivery = repo
        .get_siem_delivery(&config.delivery_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: format!("siem delivery {}", config.delivery_id),
        })?;
    if delivery.endpoint_url.is_empty() || !delivery.endpoint_url.starts_with("https://") {
        return Err(QidError::Config {
            message: format!(
                "SIEM webhook endpoint_url must use https:// scheme, got: {}",
                delivery.endpoint_url
            ),
        });
    }
    let body = serde_json::to_vec(&delivery.payload_json).map_err(|e| QidError::Internal {
        message: e.to_string(),
    })?;
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), body.len().to_string());
    headers.insert(
        "x-qid-event-type".to_string(),
        "qid.audit.webhook.v1".to_string(),
    );
    let response = transport
        .send(AuditSiemHttpRequest {
            method: "POST".to_string(),
            url: delivery.endpoint_url.clone(),
            headers,
            body,
        })
        .await;
    let (status, http_status, retry) =
        classify_siem_response(response, config.retry_policy, delivery.attempts);
    let queue_status = siem_queue_status(&status);
    let next_retry_at = retry
        .delay_ms
        .map(|delay_ms| config.now_epoch.saturating_add(delay_ms.div_ceil(1_000)));
    repo.mark_siem_delivery_status(
        &delivery.id,
        queue_status,
        retry.attempt,
        if status == AuditSiemDeliveryStatus::SkippedDryRun {
            Some(config.now_epoch)
        } else {
            next_retry_at
        },
        retry.first_error.as_deref(),
        config.now_epoch,
    )
    .await?;
    let event_count = delivery
        .payload_json
        .get("event_count")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or_default() as usize;
    let audit_event_id = if config.record_audit_event {
        let event_id = Ulid::new().to_string();
        repo.append_audit_event(&AuditEvent {
            id: event_id.clone(),
            realm_id: delivery.realm_id.clone(),
            actor: config.actor,
            action: "audit_siem.redrive".to_string(),
            target_type: "audit_siem".to_string(),
            target_id: delivery.id.clone(),
            reason: config.reason,
            metadata_json: serde_json::json!({
                "status": status,
                "delivery_id": delivery.id.clone(),
                "event_count": event_count,
                "http_status": http_status,
                "retry": retry,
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

    Ok(AuditSiemDeliveryReport {
        status,
        delivery_id: Some(config.delivery_id),
        realm_id: delivery.realm_id,
        event_count,
        endpoint_url: delivery.endpoint_url,
        http_status,
        retry,
        audit_event_id,
    })
}

pub fn plan_siem_retry(
    policy: AuditSiemRetryPolicy,
    completed_attempts: u32,
    status: u16,
) -> AuditSiemRetryDecision {
    let attempt = completed_attempts + 1;
    let retryable_status = status == 429 || (500..600).contains(&status);
    if !retryable_status || attempt >= policy.max_attempts {
        return AuditSiemRetryDecision {
            retry: false,
            attempt,
            delay_ms: None,
            first_error: None,
        };
    }

    let multiplier = 1_u64.checked_shl(completed_attempts).unwrap_or(u64::MAX);
    let delay_ms = policy
        .base_delay_ms
        .saturating_mul(multiplier)
        .min(policy.max_delay_ms);
    AuditSiemRetryDecision {
        retry: true,
        attempt,
        delay_ms: Some(delay_ms),
        first_error: None,
    }
}

fn siem_delivery_headers(
    config: &AuditSiemDeliveryConfig,
    content_length: usize,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    headers.insert("content-length".to_string(), content_length.to_string());
    headers.insert(
        "x-qid-event-type".to_string(),
        "qid.audit.webhook.v1".to_string(),
    );
    if let Some(traceparent) = &config.traceparent {
        headers.insert("traceparent".to_string(), traceparent.clone());
    }
    if let Some(correlation_id) = &config.audit_correlation_id {
        headers.insert(
            "x-qid-audit-correlation-id".to_string(),
            correlation_id.clone(),
        );
    }
    headers
}
