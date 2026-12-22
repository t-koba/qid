use qid_core::models::{AuditChainVerification, AuditRetentionEnforcementPlan};
use qid_observability::audit::AuditExportRecord;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRetentionJobConfig {
    pub realm_id: Option<String>,
    pub actor: String,
    pub reason: String,
    pub now_epoch: u64,
    pub record_audit_event: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRetentionJobReport {
    pub status: AuditRetentionJobStatus,
    pub realm_id: Option<String>,
    pub chain_verification: AuditChainVerification,
    pub plan: Option<AuditRetentionEnforcementPlan>,
    pub audit_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditRetentionJobStatus {
    Evaluated,
    SkippedNoPolicy,
    SkippedChainInvalid,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemDeliveryConfig {
    pub realm_id: Option<String>,
    pub endpoint_url: String,
    pub limit: usize,
    pub now_epoch: u64,
    pub traceparent: Option<String>,
    pub audit_correlation_id: Option<String>,
    pub include_metadata: bool,
    pub actor: String,
    pub reason: String,
    pub record_audit_event: bool,
    pub completed_attempts: u32,
    pub retry_policy: AuditSiemRetryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemRedriveConfig {
    pub delivery_id: String,
    pub now_epoch: u64,
    pub actor: String,
    pub reason: String,
    pub record_audit_event: bool,
    pub retry_policy: AuditSiemRetryPolicy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemRetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for AuditSiemRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay_ms: 1_000,
            max_delay_ms: 60_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemRetryDecision {
    pub retry: bool,
    pub attempt: u32,
    pub delay_ms: Option<u64>,
    /// First error message preserved across retries to avoid overwriting
    /// the original failure context.
    pub first_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemHttpResponse {
    pub status: u16,
    pub sent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSiemDeliveryReport {
    pub status: AuditSiemDeliveryStatus,
    pub delivery_id: Option<String>,
    pub realm_id: Option<String>,
    pub event_count: usize,
    pub endpoint_url: String,
    pub http_status: Option<u16>,
    pub retry: AuditSiemRetryDecision,
    pub audit_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditSiemDeliveryStatus {
    Delivered,
    FailedRetryable,
    FailedPermanent,
    SkippedNoEvents,
    SkippedDryRun,
}

#[async_trait::async_trait]
pub trait SiemWebhookTransport {
    async fn send(&self, request: AuditSiemHttpRequest) -> Result<AuditSiemHttpResponse, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditWormArchiveConfig {
    pub realm_id: Option<String>,
    pub limit: usize,
    pub now_epoch: u64,
    pub include_metadata: bool,
    pub actor: String,
    pub reason: String,
    pub record_audit_event: bool,
    pub timestamp: Option<AuditTimestampConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditTimestampConfig {
    pub url: String,
    pub trusted_roots_der: Vec<Vec<u8>>,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRetentionExecutionConfig {
    pub realm_id: Option<String>,
    pub now_epoch: u64,
    pub actor: String,
    pub reason: String,
    pub archive_required: bool,
    pub include_metadata_in_archive: bool,
    pub record_audit_event: bool,
    pub timestamp: Option<AuditTimestampConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditWormObject {
    pub key: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditWormPutResult {
    pub key: String,
    pub version_id: Option<String>,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvidenceManifest {
    pub schema_version: String,
    pub realm_id: Option<String>,
    pub generated_at: u64,
    pub event_count: usize,
    pub first_event_id: Option<String>,
    pub last_event_id: Option<String>,
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
    pub body_sha256: String,
    pub body_key: String,
    pub timestamp: Option<AuditTimestampEvidence>,
}

impl AuditEvidenceManifest {
    pub const SCHEMA_VERSION: &'static str = "qid.audit.evidence.v2";

    pub(super) fn matches_bounds(
        &self,
        first: &AuditExportRecord,
        last: &AuditExportRecord,
    ) -> bool {
        self.first_event_id.as_deref() == Some(first.id.as_str())
            && self.last_event_id.as_deref() == Some(last.id.as_str())
            && self.first_event_hash == first.event_hash
            && self.last_event_hash == last.event_hash
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditTimestampEvidence {
    pub tsa_url: String,
    pub generated_at: u64,
    pub token_sha256: String,
    pub token_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEvidenceVerificationReport {
    pub valid: bool,
    pub event_count: usize,
    pub body_sha256: String,
    pub expected_body_sha256: String,
    pub first_event_id: Option<String>,
    pub last_event_id: Option<String>,
    pub first_event_hash: Option<String>,
    pub last_event_hash: Option<String>,
    pub broken_event_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditWormArchiveReport {
    pub status: AuditWormArchiveStatus,
    pub realm_id: Option<String>,
    pub event_count: usize,
    pub manifest: Option<AuditEvidenceManifest>,
    pub body_object: Option<AuditWormPutResult>,
    pub timestamp_object: Option<AuditWormPutResult>,
    pub signature_object: Option<AuditWormPutResult>,
    pub manifest_object: Option<AuditWormPutResult>,
    pub audit_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRetentionExecutionReport {
    pub status: AuditRetentionExecutionStatus,
    pub realm_id: Option<String>,
    pub chain_verification: AuditChainVerification,
    pub retention_plan: Option<AuditRetentionEnforcementPlan>,
    pub archive_report: Option<AuditWormArchiveReport>,
    pub purge_event_ids: Vec<String>,
    pub audit_event_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditWormArchiveStatus {
    Archived,
    SkippedNoEvents,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditRetentionExecutionStatus {
    Ready,
    SkippedNoPolicy,
    SkippedChainInvalid,
    SkippedLegalHold,
    SkippedNoExpiredEvents,
    SkippedArchiveRequired,
}

pub trait WormArchiveTransport {
    fn put_once(&self, object: AuditWormObject) -> Result<AuditWormPutResult, String>;
}
