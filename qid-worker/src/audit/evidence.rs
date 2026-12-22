use super::types::*;
use crate::hex_sha256;
use qid_core::error::{QidError, QidResult};
use qid_core::models::ComplianceEvidencePack;
use qid_observability::audit::AuditExportRecord;
use sigstore_tsa::VerifyOpts;
use sigstore_tsa::verify::verify_timestamp_response;
use std::collections::HashMap;

pub fn compliance_evidence_pack_from_audit_archive(
    tenant_id: &str,
    controls: Vec<String>,
    period_start: u64,
    period_end: u64,
    report: &AuditWormArchiveReport,
) -> QidResult<ComplianceEvidencePack> {
    if report.status != AuditWormArchiveStatus::Archived {
        return Err(QidError::BadRequest {
            message: "audit archive report must be archived before evidence packaging".to_string(),
        });
    }
    let manifest = report
        .manifest
        .as_ref()
        .ok_or_else(|| QidError::BadRequest {
            message: "audit archive report is missing manifest".to_string(),
        })?;
    let body_object = report
        .body_object
        .as_ref()
        .ok_or_else(|| QidError::BadRequest {
            message: "audit archive report is missing body object".to_string(),
        })?;
    if report.event_count == 0 || manifest.event_count == 0 {
        return Err(QidError::BadRequest {
            message: "audit evidence package requires archived events".to_string(),
        });
    }

    let tenant_id = tenant_id.trim();
    let pack = ComplianceEvidencePack {
        id: format!(
            "audit-evidence-{tenant_id}-{}-{}",
            manifest.generated_at,
            &manifest.body_sha256[..16]
        ),
        tenant_id: tenant_id.to_string(),
        period_start,
        period_end,
        controls,
        object_uri: body_object.location.clone(),
        sha256_hex: manifest.body_sha256.clone(),
        generated_at: manifest.generated_at,
    };
    pack.validate()?;
    Ok(pack)
}

pub fn verify_audit_evidence_archive(
    manifest: &AuditEvidenceManifest,
    body: &[u8],
) -> AuditEvidenceVerificationReport {
    let body_sha256 = hex_sha256(body);
    if body_sha256 != manifest.body_sha256 {
        return invalid_evidence_report(
            manifest,
            body_sha256,
            0,
            None,
            Some("body_sha256 mismatch".to_string()),
        );
    }

    let records = match parse_audit_export_jsonl(body) {
        Ok(records) => records,
        Err(error) => {
            return invalid_evidence_report(manifest, body_sha256, 0, None, Some(error));
        }
    };
    if records.len() != manifest.event_count {
        return invalid_evidence_report(
            manifest,
            body_sha256,
            records.len(),
            None,
            Some("event_count mismatch".to_string()),
        );
    }

    let Some((first, last)) = linked_export_bounds(&records, manifest) else {
        let broken_event_id = records.first().map(|record| record.id.clone());
        return invalid_evidence_report(
            manifest,
            body_sha256,
            records.len(),
            broken_event_id,
            Some("audit export chain is not contiguous".to_string()),
        );
    };

    let valid = manifest.matches_bounds(first, last);
    AuditEvidenceVerificationReport {
        valid,
        event_count: records.len(),
        body_sha256,
        expected_body_sha256: manifest.body_sha256.clone(),
        first_event_id: Some(first.id.clone()),
        last_event_id: Some(last.id.clone()),
        first_event_hash: first.event_hash.clone(),
        last_event_hash: last.event_hash.clone(),
        broken_event_id: None,
        error: (!valid).then(|| "manifest chain boundary mismatch".to_string()),
    }
}

/// Verify the archived RFC 3161 token against the audit body and configured TSA roots.
pub fn verify_audit_timestamp_evidence(
    manifest: &AuditEvidenceManifest,
    body: &[u8],
    token: &[u8],
    trusted_roots_der: &[Vec<u8>],
) -> QidResult<()> {
    let timestamp = manifest
        .timestamp
        .as_ref()
        .ok_or_else(|| QidError::BadRequest {
            message: "audit evidence manifest has no RFC 3161 timestamp".to_string(),
        })?;
    if hex_sha256(body) != manifest.body_sha256 {
        return Err(QidError::Crypto {
            message: "audit body SHA-256 does not match the timestamped manifest".to_string(),
        });
    }
    if hex_sha256(token) != timestamp.token_sha256 {
        return Err(QidError::Crypto {
            message: "RFC 3161 token SHA-256 does not match the manifest".to_string(),
        });
    }
    if trusted_roots_der.is_empty() || trusted_roots_der.iter().any(Vec::is_empty) {
        return Err(QidError::Config {
            message: "RFC 3161 TSA trusted roots must not be empty".to_string(),
        });
    }
    let roots = trusted_roots_der
        .iter()
        .cloned()
        .map(rustls_pki_types::CertificateDer::from)
        .collect();
    let verified = verify_timestamp_response(token, body, VerifyOpts::new().with_roots(roots))
        .map_err(|error| QidError::Crypto {
            message: format!("RFC 3161 TSA response verification failed: {error}"),
        })?;
    let generated_at = u64::try_from(verified.time.as_second()).map_err(|_| QidError::Crypto {
        message: "RFC 3161 TSA generation time is before the Unix epoch".to_string(),
    })?;
    if generated_at != timestamp.generated_at {
        return Err(QidError::Crypto {
            message: "RFC 3161 generation time does not match the manifest".to_string(),
        });
    }
    Ok(())
}

fn parse_audit_export_jsonl(body: &[u8]) -> Result<Vec<AuditExportRecord>, String> {
    let raw = std::str::from_utf8(body).map_err(|e| format!("audit body is not UTF-8: {e}"))?;
    raw.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<AuditExportRecord>(line)
                .map_err(|e| format!("invalid audit export record: {e}"))
        })
        .collect()
}

fn linked_export_bounds<'a>(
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

fn invalid_evidence_report(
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
