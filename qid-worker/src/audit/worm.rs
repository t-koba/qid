use super::*;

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

async fn write_audit_worm_archive<R, T>(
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

pub(super) fn siem_delivery_headers(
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

const MAX_TIMESTAMP_RESPONSE_BYTES: usize = 1024 * 1024;

pub(super) async fn request_and_verify_timestamp(
    body: &[u8],
    config: &AuditTimestampConfig,
    token_key: String,
) -> QidResult<(Vec<u8>, AuditTimestampEvidence)> {
    let url = reqwest::Url::parse(&config.url).map_err(|error| QidError::Config {
        message: format!("RFC 3161 TSA URL is invalid: {error}"),
    })?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(QidError::Config {
            message: "RFC 3161 TSA URL must be an absolute https:// URL".to_string(),
        });
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(QidError::Config {
            message: "RFC 3161 TSA URL must not contain user information".to_string(),
        });
    }
    if config.timeout_seconds == 0 {
        return Err(QidError::Config {
            message: "RFC 3161 TSA timeout_seconds must be greater than zero".to_string(),
        });
    }
    if config.trusted_roots_der.is_empty() || config.trusted_roots_der.iter().any(Vec::is_empty) {
        return Err(QidError::Config {
            message: "RFC 3161 TSA trusted roots must not be empty".to_string(),
        });
    }

    let digest = Sha256::digest(body);
    let request = TimeStampReq::new(Asn1MessageImprint::new(
        AlgorithmIdentifier::sha256(),
        digest.to_vec(),
    ));
    let request_der = request.to_der().map_err(|error| QidError::Crypto {
        message: format!("failed to encode RFC 3161 request: {error}"),
    })?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(config.timeout_seconds))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| QidError::Internal {
            message: format!("failed to build RFC 3161 TSA client: {error}"),
        })?;
    let mut response = client
        .post(url)
        .header("Content-Type", "application/timestamp-query")
        .header("Accept", "application/timestamp-reply")
        .body(request_der)
        .send()
        .await
        .map_err(|error| QidError::Internal {
            message: format!("RFC 3161 TSA request failed: {error}"),
        })?;
    if !response.status().is_success() {
        return Err(QidError::Internal {
            message: format!("RFC 3161 TSA returned HTTP status {}", response.status()),
        });
    }
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !content_type.is_some_and(|value| value.eq_ignore_ascii_case("application/timestamp-reply"))
    {
        return Err(QidError::Crypto {
            message: format!(
                "RFC 3161 TSA returned invalid content type: {}",
                content_type.unwrap_or("missing")
            ),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_TIMESTAMP_RESPONSE_BYTES as u64)
    {
        return Err(QidError::Crypto {
            message: "RFC 3161 TSA response exceeds the size limit".to_string(),
        });
    }
    let mut token = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| QidError::Internal {
        message: format!("failed to read RFC 3161 TSA response: {error}"),
    })? {
        if token.len().saturating_add(chunk.len()) > MAX_TIMESTAMP_RESPONSE_BYTES {
            return Err(QidError::Crypto {
                message: "RFC 3161 TSA response exceeds the size limit".to_string(),
            });
        }
        token.extend_from_slice(&chunk);
    }

    let (tst_info, _) = parse_timestamp_token(&token).map_err(|error| QidError::Crypto {
        message: format!("failed to parse RFC 3161 TSA response: {error}"),
    })?;
    if tst_info.nonce != request.nonce {
        return Err(QidError::Crypto {
            message: "RFC 3161 TSA response nonce does not match the request".to_string(),
        });
    }
    let roots = config
        .trusted_roots_der
        .iter()
        .cloned()
        .map(rustls_pki_types::CertificateDer::from)
        .collect();
    let verified = verify_timestamp_response(&token, body, VerifyOpts::new().with_roots(roots))
        .map_err(|error| QidError::Crypto {
            message: format!("RFC 3161 TSA response verification failed: {error}"),
        })?;
    let generated_at = u64::try_from(verified.time.as_second()).map_err(|_| QidError::Crypto {
        message: "RFC 3161 TSA generation time is before the Unix epoch".to_string(),
    })?;
    let evidence = AuditTimestampEvidence {
        tsa_url: config.url.clone(),
        generated_at,
        token_sha256: hex_sha256(&token),
        token_key,
    };
    Ok((token, evidence))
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

pub(super) fn parse_audit_export_jsonl(body: &[u8]) -> Result<Vec<AuditExportRecord>, String> {
    let raw = std::str::from_utf8(body).map_err(|e| format!("audit body is not UTF-8: {e}"))?;
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<AuditExportRecord>(line)
                .map_err(|e| format!("invalid audit export record: {e}"))
        })
        .collect()
}

pub(super) fn linked_export_bounds<'a>(
    records: &'a [AuditExportRecord],
    manifest: &AuditEvidenceManifest,
) -> Option<(&'a AuditExportRecord, &'a AuditExportRecord)> {
    let (head, tail) = records.first().zip(records.last())?;
    let mut by_hash = HashMap::with_capacity(records.len());
    let mut successors = HashMap::new();
    for record in records {
        let hash = record
            .event_hash
            .as_deref()
            .filter(|hash| !hash.is_empty())?;
        if by_hash.insert(hash, record).is_some() {
            return None;
        }
        if let Some(previous) = record.previous_hash.as_deref()
            && (previous.is_empty() || successors.insert(previous, record).is_some())
        {
            return None;
        }
    }

    let mut roots = HashMap::new();
    for record in records {
        let previous = record
            .previous_hash
            .as_deref()
            .and_then(|hash| by_hash.get(hash));
        if let Some(previous) = previous {
            if previous.realm_id != record.realm_id {
                return None;
            }
        } else if roots.insert(record.realm_id.as_deref(), record).is_some() {
            return None;
        }
    }

    let multiple_streams = roots.len() > 1;
    let mut bounds = (head, tail);
    let mut checked = 0;
    for root in roots.into_values() {
        let mut tip = root;
        checked += 1;
        while let Some(next) = successors.remove(tip.event_hash.as_deref()?) {
            tip = next;
            checked += 1;
        }
        if !multiple_streams {
            bounds = (root, tip);
        }
    }
    // A cycle has no root, so its records are not reached by the walks above.
    if checked != records.len() {
        return None;
    }
    // A single segment has link-derived bounds. For multiple streams, the
    // manifest's bounds describe the endpoints of the body in archive order.
    if multiple_streams && manifest.matches_bounds(tail, head) {
        bounds = (tail, head);
    }
    Some(bounds)
}

pub(super) fn invalid_evidence_report(
    manifest: &AuditEvidenceManifest,
    body_sha256: String,
    event_count: usize,
    broken_event_id: Option<String>,
    error: Option<String>,
) -> AuditEvidenceVerificationReport {
    AuditEvidenceVerificationReport {
        valid: false,
        event_count,
        body_sha256,
        expected_body_sha256: manifest.body_sha256.clone(),
        first_event_id: None,
        last_event_id: None,
        first_event_hash: None,
        last_event_hash: None,
        broken_event_id,
        error,
    }
}
