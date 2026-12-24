use qid_core::error::{QidError, QidResult};
use qid_core::models::*;

struct StoredStrings(Vec<String>);

impl TryFrom<String> for StoredStrings {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

struct StoredJson(serde_json::Value);

impl TryFrom<String> for StoredJson {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

struct StoredOptJson(Option<serde_json::Value>);

impl TryFrom<Option<String>> for StoredOptJson {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        match json {
            Some(json) => serde_json::from_str(&json).map(Some).map(Self),
            None => Ok(Self(None)),
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaEntitlementRow {
    tenant_id: String,
    id: String,
    display_name: String,
    owner: String,
    risk_level: String,
    #[sqlx(try_from = "String")]
    conflicting_entitlements_json: StoredStrings,
    max_duration_seconds: Option<i64>,
    active: i64,
}

impl From<IgaEntitlementRow> for IgaEntitlementRecord {
    fn from(row: IgaEntitlementRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            display_name: row.display_name,
            owner: row.owner,
            risk_level: row.risk_level,
            conflicting_entitlements: row.conflicting_entitlements_json.0,
            max_duration_seconds: row.max_duration_seconds.map(|value| value as u64),
            active: row.active != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaAccessPackageRow {
    id: String,
    tenant_id: String,
    display_name: String,
    owner: String,
    #[sqlx(try_from = "String")]
    entitlement_ids_json: StoredStrings,
    #[sqlx(try_from = "String")]
    approval_policy_json: StoredJson,
    max_duration_seconds: Option<i64>,
    active: i64,
}

impl From<IgaAccessPackageRow> for IgaAccessPackageRecord {
    fn from(row: IgaAccessPackageRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            display_name: row.display_name,
            owner: row.owner,
            entitlement_ids: row.entitlement_ids_json.0,
            approval_policy_json: row.approval_policy_json.0,
            max_duration_seconds: row.max_duration_seconds.map(|value| value as u64),
            active: row.active != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaAccessRequestRow {
    id: String,
    tenant_id: String,
    subject: String,
    entitlement: String,
    reason: Option<String>,
    status: String,
    #[sqlx(try_from = "String")]
    approval_steps_json: StoredJson,
    #[sqlx(try_from = "String")]
    violations_json: StoredJson,
    #[sqlx(try_from = "Option<String>")]
    package_entitlement_ids_json: StoredOptJson,
    expires_at_epoch_seconds: Option<i64>,
    created_at_epoch_seconds: i64,
}

impl From<IgaAccessRequestRow> for IgaAccessRequestRecord {
    fn from(row: IgaAccessRequestRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            subject: row.subject,
            entitlement: row.entitlement,
            reason: row.reason,
            status: row.status,
            approval_steps_json: row.approval_steps_json.0,
            violations_json: row.violations_json.0,
            package_entitlement_ids_json: row
                .package_entitlement_ids_json
                .0
                .unwrap_or_else(|| serde_json::json!([])),
            expires_at_epoch_seconds: row.expires_at_epoch_seconds.map(|value| value as u64),
            created_at_epoch_seconds: row.created_at_epoch_seconds as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaApprovalRow {
    id: String,
    tenant_id: String,
    request_id: String,
    approver: String,
    decision: String,
    approved_at_epoch_seconds: i64,
    expires_at_epoch_seconds: Option<i64>,
    reason: Option<String>,
}

impl From<IgaApprovalRow> for IgaApprovalRecord {
    fn from(row: IgaApprovalRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            request_id: row.request_id,
            approver: row.approver,
            decision: row.decision,
            approved_at_epoch_seconds: row.approved_at_epoch_seconds as u64,
            expires_at_epoch_seconds: row.expires_at_epoch_seconds.map(|value| value as u64),
            reason: row.reason,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaAccessGrantRow {
    id: String,
    tenant_id: String,
    request_id: String,
    subject: String,
    entitlement: String,
    granted_at_epoch_seconds: i64,
    expires_at_epoch_seconds: Option<i64>,
    #[sqlx(try_from = "String")]
    approval_ids_json: StoredStrings,
    revoked: i64,
}

impl IgaAccessGrantRow {
    // Batch reconciliation additionally validates the incumbent grant's
    // timestamps and status, which row decoding cannot express.
    pub(in crate::sql) fn into_checked(self) -> QidResult<IgaAccessGrantRecord> {
        if self.granted_at_epoch_seconds <= 0
            || self
                .expires_at_epoch_seconds
                .is_some_and(|expiry| expiry <= self.granted_at_epoch_seconds)
            || !matches!(self.revoked, 0 | 1)
        {
            return Err(QidError::BadRequest {
                message: "IGA incumbent grant has malformed timestamps or revoked status"
                    .to_string(),
            });
        }
        let record: IgaAccessGrantRecord = self.into();
        record.validate()?;
        Ok(record)
    }
}

impl From<IgaAccessGrantRow> for IgaAccessGrantRecord {
    fn from(row: IgaAccessGrantRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            request_id: row.request_id,
            subject: row.subject,
            entitlement: row.entitlement,
            granted_at_epoch_seconds: row.granted_at_epoch_seconds as u64,
            expires_at_epoch_seconds: row.expires_at_epoch_seconds.map(|value| value as u64),
            approval_ids: row.approval_ids_json.0,
            revoked: row.revoked != 0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaJitPrivilegeGrantRow {
    id: String,
    tenant_id: String,
    subject: String,
    entitlement: String,
    requested_by: String,
    approved_by: Option<String>,
    reason: String,
    issued_at_epoch_seconds: i64,
    expires_at_epoch_seconds: i64,
    revoked: i64,
    #[sqlx(try_from = "String")]
    constraints_json: StoredJson,
}

impl From<IgaJitPrivilegeGrantRow> for IgaJitPrivilegeGrantRecord {
    fn from(row: IgaJitPrivilegeGrantRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            subject: row.subject,
            entitlement: row.entitlement,
            requested_by: row.requested_by,
            approved_by: row.approved_by,
            reason: row.reason,
            issued_at_epoch_seconds: row.issued_at_epoch_seconds as u64,
            expires_at_epoch_seconds: row.expires_at_epoch_seconds as u64,
            revoked: row.revoked != 0,
            constraints_json: row.constraints_json.0,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaAccessReviewCampaignRow {
    id: String,
    tenant_id: String,
    reviewer: String,
    #[sqlx(try_from = "String")]
    subjects_json: StoredJson,
    status: String,
    created_at_epoch_seconds: i64,
    due_at_epoch_seconds: Option<i64>,
}

impl From<IgaAccessReviewCampaignRow> for IgaAccessReviewCampaignRecord {
    fn from(row: IgaAccessReviewCampaignRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            reviewer: row.reviewer,
            subjects_json: row.subjects_json.0,
            status: row.status,
            created_at_epoch_seconds: row.created_at_epoch_seconds as u64,
            due_at_epoch_seconds: row.due_at_epoch_seconds.map(|value| value as u64),
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaAccessReviewDecisionRow {
    id: String,
    tenant_id: String,
    campaign_id: String,
    subject: String,
    reviewer: String,
    decision: String,
    reason: Option<String>,
    decided_at_epoch_seconds: i64,
}

impl From<IgaAccessReviewDecisionRow> for IgaAccessReviewDecisionRecord {
    fn from(row: IgaAccessReviewDecisionRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            campaign_id: row.campaign_id,
            subject: row.subject,
            reviewer: row.reviewer,
            decision: row.decision,
            reason: row.reason,
            decided_at_epoch_seconds: row.decided_at_epoch_seconds as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaCertificationRow {
    id: String,
    tenant_id: String,
    certification_type: String,
    campaign_id: Option<String>,
    subject: String,
    entitlement: String,
    certifier: String,
    decision: String,
    reason: Option<String>,
    #[sqlx(try_from = "String")]
    evidence_json: StoredJson,
    decided_at_epoch_seconds: i64,
}

impl From<IgaCertificationRow> for IgaCertificationRecord {
    fn from(row: IgaCertificationRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            certification_type: row.certification_type,
            campaign_id: row.campaign_id,
            subject: row.subject,
            entitlement: row.entitlement,
            certifier: row.certifier,
            decision: row.decision,
            reason: row.reason,
            evidence_json: row.evidence_json.0,
            decided_at_epoch_seconds: row.decided_at_epoch_seconds as u64,
        }
    }
}

#[derive(sqlx::FromRow)]
pub(in crate::sql) struct IgaFindingRow {
    id: String,
    tenant_id: String,
    finding_type: String,
    subject: String,
    severity: String,
    #[sqlx(try_from = "String")]
    evidence_json: StoredJson,
    detected_at_epoch_seconds: i64,
    resolved: i64,
}

impl From<IgaFindingRow> for IgaFindingRecord {
    fn from(row: IgaFindingRow) -> Self {
        Self {
            id: row.id,
            tenant_id: row.tenant_id,
            finding_type: row.finding_type,
            subject: row.subject,
            severity: row.severity,
            evidence_json: row.evidence_json.0,
            detected_at_epoch_seconds: row.detected_at_epoch_seconds as u64,
            resolved: row.resolved != 0,
        }
    }
}
