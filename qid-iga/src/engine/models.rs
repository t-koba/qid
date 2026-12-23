use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccessReviewDecision {
    Certify,
    Revoke,
    Exception,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CertificationType {
    Manager,
    ApplicationOwner,
    PrivilegedRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entitlement {
    pub id: String,
    pub display_name: String,
    pub owner: String,
    pub risk_level: EntitlementRiskLevel,
    #[serde(default)]
    pub conflicting_entitlements: Vec<String>,
    #[serde(default)]
    pub max_duration_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementRiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessRequestEvaluation {
    pub request_id: String,
    pub subject: String,
    pub entitlement: String,
    pub status: AccessRequestStatus,
    pub approval_steps: Vec<ApprovalStep>,
    pub violations: Vec<String>,
    pub expires_at_epoch_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessPackageEvaluation {
    pub request_id: String,
    pub subject: String,
    pub access_package_id: String,
    pub status: AccessRequestStatus,
    pub approval_steps: Vec<ApprovalStep>,
    pub violations: Vec<String>,
    pub expires_at_epoch_seconds: Option<u64>,
    pub entitlements: Vec<AccessRequestEvaluation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestStatus {
    AutoApproved,
    ApprovalRequired,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalStep {
    pub approver: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessApprovalRecord {
    pub id: String,
    pub request_id: String,
    pub approver: String,
    pub decision: AccessApprovalDecision,
    pub approved_at_epoch_seconds: u64,
    #[serde(default)]
    pub expires_at_epoch_seconds: Option<u64>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessApprovalDecision {
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalValidation {
    pub valid: bool,
    pub missing_approvers: Vec<String>,
    pub rejected_approvers: Vec<String>,
    pub violations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeBoundAccessGrant {
    pub id: String,
    pub request_id: String,
    pub subject: String,
    pub entitlement: String,
    pub granted_at_epoch_seconds: u64,
    pub expires_at_epoch_seconds: Option<u64>,
    pub approvals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessReviewCampaign {
    pub id: String,
    pub reviewer: String,
    pub subjects: Vec<AccessReviewSubject>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessReviewSubject {
    pub subject: String,
    pub entitlements: Vec<String>,
    pub recommendation: AccessReviewRecommendation,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewRecommendation {
    Certify,
    Revoke,
    Investigate,
}
