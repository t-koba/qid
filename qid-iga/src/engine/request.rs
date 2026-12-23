use super::*;
use std::collections::{HashMap, HashSet};

pub fn evaluate_access_request(
    subject: &str,
    entitlement_id: &str,
    current_entitlements: &[String],
    requested_duration_seconds: Option<u64>,
    catalog: &[Entitlement],
) -> AccessRequestEvaluation {
    let request_id = ulid::Ulid::new().to_string();
    let mut violations = Vec::new();
    let Some(entitlement) = catalog.iter().find(|item| item.id == entitlement_id) else {
        return AccessRequestEvaluation {
            request_id,
            subject: subject.to_string(),
            entitlement: entitlement_id.to_string(),
            status: AccessRequestStatus::Rejected,
            approval_steps: Vec::new(),
            violations: vec!["unknown_entitlement".to_string()],
            expires_at_epoch_seconds: None,
        };
    };

    let current: HashSet<&str> = current_entitlements.iter().map(String::as_str).collect();
    let declared: HashSet<&str> = entitlement
        .conflicting_entitlements
        .iter()
        .map(String::as_str)
        .collect();
    for conflict in &entitlement.conflicting_entitlements {
        if conflict.as_str() != entitlement_id && current.contains(conflict.as_str()) {
            violations.push(format!("sod_conflict:{conflict}"));
        }
    }
    for held in catalog {
        if held.id.as_str() != entitlement.id
            && current.contains(held.id.as_str())
            && held
                .conflicting_entitlements
                .iter()
                .any(|id| id.as_str() == entitlement_id)
            && !declared.contains(held.id.as_str())
        {
            violations.push(format!("sod_conflict:{}", held.id));
        }
    }

    let effective_duration = match (requested_duration_seconds, entitlement.max_duration_seconds) {
        (Some(requested), Some(max)) if requested > max => {
            violations.push("duration_exceeds_entitlement_max".to_string());
            Some(max)
        }
        (Some(requested), _) => Some(requested),
        (None, max) => max,
    };

    // An unrepresentable expiry cannot bound the grant, so fail closed: record the
    // violation and reject instead of granting without an expiry.
    let now = now_seconds();
    let (expires_at_epoch_seconds, duration_overflow) = match effective_duration {
        Some(duration) => match now.checked_add(duration) {
            Some(expires_at) => (Some(expires_at), false),
            None => (None, true),
        },
        None => (None, false),
    };
    if duration_overflow {
        violations.push("duration_overflow".to_string());
    }

    let approval_steps = approval_steps_for(entitlement, &violations);
    let status = if duration_overflow
        || (!violations.is_empty() && entitlement.risk_level >= EntitlementRiskLevel::High)
    {
        AccessRequestStatus::Rejected
    } else if approval_steps.is_empty() {
        AccessRequestStatus::AutoApproved
    } else {
        AccessRequestStatus::ApprovalRequired
    };

    AccessRequestEvaluation {
        request_id,
        subject: subject.to_string(),
        entitlement: entitlement_id.to_string(),
        status,
        approval_steps,
        violations,
        expires_at_epoch_seconds,
    }
}

pub fn build_access_package_evaluation(
    request_id: String,
    subject: &str,
    access_package_id: &str,
    entitlements: Vec<AccessRequestEvaluation>,
) -> AccessPackageEvaluation {
    let mut approval_steps = Vec::new();
    let mut seen_approvers = HashSet::new();
    let mut violations = Vec::new();
    let mut expires_at_epoch_seconds: Option<u64> = None;
    let mut status = AccessRequestStatus::AutoApproved;

    for evaluation in &entitlements {
        for step in &evaluation.approval_steps {
            let key = format!("{}:{}", step.approver, step.reason);
            if seen_approvers.insert(key) {
                approval_steps.push(step.clone());
            }
        }
        for violation in &evaluation.violations {
            violations.push(format!("{}:{violation}", evaluation.entitlement));
        }
        expires_at_epoch_seconds = match (
            expires_at_epoch_seconds,
            evaluation.expires_at_epoch_seconds,
        ) {
            (Some(current), Some(candidate)) => Some(current.min(candidate)),
            (None, Some(candidate)) => Some(candidate),
            (current, None) => current,
        };
        status = match (&status, &evaluation.status) {
            (_, AccessRequestStatus::Rejected) => AccessRequestStatus::Rejected,
            (AccessRequestStatus::AutoApproved, AccessRequestStatus::ApprovalRequired) => {
                AccessRequestStatus::ApprovalRequired
            }
            (current, _) => current.clone(),
        };
    }

    AccessPackageEvaluation {
        request_id,
        subject: subject.to_string(),
        access_package_id: access_package_id.to_string(),
        status,
        approval_steps,
        violations,
        expires_at_epoch_seconds,
        entitlements,
    }
}

pub fn validate_access_request_approvals(
    evaluation: &AccessRequestEvaluation,
    approvals: &[AccessApprovalRecord],
    now_epoch_seconds: u64,
) -> ApprovalValidation {
    let mut violations = Vec::new();
    let mut missing_approvers = Vec::new();
    let mut rejected_approvers = Vec::new();

    if evaluation.status == AccessRequestStatus::Rejected {
        violations.push("request_rejected".to_string());
    }
    if evaluation
        .expires_at_epoch_seconds
        .is_some_and(|expires_at| expires_at <= now_epoch_seconds)
    {
        violations.push("request_expired".to_string());
    }

    let mut approved_by: HashMap<&str, &AccessApprovalRecord> = HashMap::new();
    for approval in approvals {
        if approval.id.trim().is_empty() {
            violations.push("approval_id_empty".to_string());
        }
        if approval.request_id != evaluation.request_id {
            violations.push(format!("approval_request_mismatch:{}", approval.id));
            continue;
        }
        if approval.approver == evaluation.subject {
            violations.push(format!("self_approval:{}", approval.approver));
        }
        if approval.approved_at_epoch_seconds > now_epoch_seconds {
            violations.push(format!("approval_in_future:{}", approval.id));
        }
        if approval
            .expires_at_epoch_seconds
            .is_some_and(|expires_at| expires_at <= now_epoch_seconds)
        {
            violations.push(format!("approval_expired:{}", approval.id));
        }
        match approval.decision {
            AccessApprovalDecision::Approved => {
                approved_by.insert(approval.approver.as_str(), approval);
            }
            AccessApprovalDecision::Rejected => rejected_approvers.push(approval.approver.clone()),
        }
    }

    for step in &evaluation.approval_steps {
        if !approved_by.contains_key(step.approver.as_str()) {
            missing_approvers.push(step.approver.clone());
        }
    }
    missing_approvers.sort();
    missing_approvers.dedup();
    rejected_approvers.sort();
    rejected_approvers.dedup();
    violations.sort();
    violations.dedup();

    ApprovalValidation {
        valid: violations.is_empty()
            && missing_approvers.is_empty()
            && rejected_approvers.is_empty(),
        missing_approvers,
        rejected_approvers,
        violations,
    }
}

fn approval_steps_for(entitlement: &Entitlement, violations: &[String]) -> Vec<ApprovalStep> {
    let mut steps = Vec::new();
    if entitlement.risk_level >= EntitlementRiskLevel::Medium {
        steps.push(ApprovalStep {
            approver: entitlement.owner.clone(),
            reason: "owner_approval_required".to_string(),
        });
    }
    if entitlement.risk_level >= EntitlementRiskLevel::High || !violations.is_empty() {
        steps.push(ApprovalStep {
            approver: "security-admin".to_string(),
            reason: "security_approval_required".to_string(),
        });
    }
    steps
}
