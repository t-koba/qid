use super::*;
use axum::{Json, http::StatusCode, response::IntoResponse};
use qid_core::{models::IgaEntitlementRecord, state::SharedState};
use qid_storage::prelude::*;
use std::collections::HashSet;

pub fn default_entitlement_catalog() -> Vec<Entitlement> {
    vec![
        Entitlement {
            id: "app:erp:read".to_string(),
            display_name: "ERP read access".to_string(),
            owner: "finance-ops".to_string(),
            risk_level: EntitlementRiskLevel::Low,
            conflicting_entitlements: Vec::new(),
            max_duration_seconds: Some(90 * 24 * 60 * 60),
        },
        Entitlement {
            id: "app:erp:admin".to_string(),
            display_name: "ERP administrator".to_string(),
            owner: "finance-ops".to_string(),
            risk_level: EntitlementRiskLevel::High,
            conflicting_entitlements: vec!["app:erp:audit".to_string()],
            max_duration_seconds: Some(7 * 24 * 60 * 60),
        },
        Entitlement {
            id: "app:erp:audit".to_string(),
            display_name: "ERP audit reviewer".to_string(),
            owner: "internal-audit".to_string(),
            risk_level: EntitlementRiskLevel::High,
            conflicting_entitlements: vec!["app:erp:admin".to_string()],
            max_duration_seconds: Some(30 * 24 * 60 * 60),
        },
    ]
}

pub(crate) fn sod_conflicts(entitlements: &[String], catalog: &[Entitlement]) -> Vec<String> {
    let assigned: HashSet<&str> = entitlements.iter().map(String::as_str).collect();
    let mut conflicts = Vec::new();
    for entitlement in catalog {
        if !assigned.contains(entitlement.id.as_str()) {
            continue;
        }
        for conflict in &entitlement.conflicting_entitlements {
            if assigned.contains(conflict.as_str()) {
                conflicts.push(format!("{}+{}", entitlement.id, conflict));
            }
        }
    }
    conflicts.sort();
    conflicts.dedup();
    conflicts
}

/// Tenant catalog with only active persisted entitlements. An empty tenant
/// or a fully deactivated catalog yields an empty catalog so unknown
/// entitlements fail closed; the sample ERP catalog is a test fixture only.
pub(crate) async fn catalog_for_tenant<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
) -> qid_core::error::QidResult<Vec<Entitlement>> {
    let stored = state.repo.list_iga_entitlements(tenant_id).await?;
    Ok(stored
        .into_iter()
        .filter(|entitlement| entitlement.active)
        .map(entitlement_from_record)
        .collect())
}

pub(crate) async fn revoke_active_grants_for_subject_entitlements<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    subject: &str,
    entitlements: &[String],
) -> qid_core::error::QidResult<Vec<String>> {
    let grants = state
        .repo
        .list_iga_access_grants(tenant_id, Some(subject))
        .await?;
    let entitlement_filter: HashSet<&str> = entitlements.iter().map(String::as_str).collect();
    let mut revoked = Vec::new();
    for grant in grants.into_iter().filter(|grant| {
        !grant.revoked
            && (entitlement_filter.is_empty()
                || entitlement_filter.contains(grant.entitlement.as_str()))
    }) {
        state
            .repo
            .revoke_iga_access_grant(tenant_id, &grant.id)
            .await?;
        revoked.push(grant.id);
    }
    Ok(revoked)
}

pub(crate) fn entitlement_from_record(record: IgaEntitlementRecord) -> Entitlement {
    Entitlement {
        id: record.id,
        display_name: record.display_name,
        owner: record.owner,
        risk_level: risk_level_from_str(&record.risk_level),
        conflicting_entitlements: record.conflicting_entitlements,
        max_duration_seconds: record.max_duration_seconds,
    }
}

pub(crate) fn risk_level_as_str(risk_level: &EntitlementRiskLevel) -> &'static str {
    match risk_level {
        EntitlementRiskLevel::Low => "low",
        EntitlementRiskLevel::Medium => "medium",
        EntitlementRiskLevel::High => "high",
        EntitlementRiskLevel::Critical => "critical",
    }
}

pub(crate) fn risk_level_from_str(value: &str) -> EntitlementRiskLevel {
    match value {
        "medium" => EntitlementRiskLevel::Medium,
        "high" => EntitlementRiskLevel::High,
        "critical" => EntitlementRiskLevel::Critical,
        _ => EntitlementRiskLevel::Low,
    }
}

pub(crate) fn default_true() -> bool {
    true
}

pub(crate) fn default_access_package_approval_policy() -> serde_json::Value {
    serde_json::json!({})
}

pub(crate) fn default_jit_constraints() -> serde_json::Value {
    serde_json::json!({})
}

pub(crate) fn default_certification_evidence() -> serde_json::Value {
    serde_json::json!({})
}

pub(crate) fn resolve_tenant_id<R>(
    explicit: Option<&str>,
    state: &SharedState<R>,
) -> Result<String, ()> {
    if let Some(tenant_id) = explicit.filter(|tenant_id| !tenant_id.trim().is_empty()) {
        return Ok(tenant_id.to_string());
    }
    state
        .first_realm()
        .and_then(|realm| realm.tenant_id.clone())
        .ok_or(())
}

pub(crate) fn tenant_scope_unavailable_response() -> axum::response::Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": "tenant_scope_unavailable"
        })),
    )
        .into_response()
}

pub(crate) fn unauthorized_response(error: &str) -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": error
        })),
    )
        .into_response()
}

pub(crate) fn bad_request_response(error: &str) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": error
        })),
    )
        .into_response()
}

pub(crate) fn not_found_response(error: &str) -> axum::response::Response {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": error
        })),
    )
        .into_response()
}

pub(crate) fn storage_error_response(
    operation: &str,
    error: qid_core::error::QidError,
) -> axum::response::Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({
            "error": "storage_error",
            "operation": operation,
            "message": error.to_string()
        })),
    )
        .into_response()
}

pub(crate) fn access_request_status_as_str(status: &AccessRequestStatus) -> &'static str {
    match status {
        AccessRequestStatus::AutoApproved => "auto_approved",
        AccessRequestStatus::ApprovalRequired => "approval_required",
        AccessRequestStatus::Rejected => "rejected",
    }
}

pub(crate) fn approval_decision_as_str(decision: &AccessApprovalDecision) -> &'static str {
    match decision {
        AccessApprovalDecision::Approved => "approved",
        AccessApprovalDecision::Rejected => "rejected",
    }
}

pub(crate) fn access_review_decision_as_str(decision: &AccessReviewDecision) -> &'static str {
    match decision {
        AccessReviewDecision::Certify => "certify",
        AccessReviewDecision::Revoke => "revoke",
        AccessReviewDecision::Exception => "exception",
    }
}

pub(crate) fn certification_type_as_str(certification_type: &CertificationType) -> &'static str {
    match certification_type {
        CertificationType::Manager => "manager",
        CertificationType::ApplicationOwner => "application_owner",
        CertificationType::PrivilegedRole => "privileged_role",
    }
}
