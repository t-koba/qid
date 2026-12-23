use super::*;

/// Issue one grant per package member from an already-approved package
/// evaluation. Members inherit the package expiry bound and approval set;
/// a member that fails validation after package approval is an internal
/// inconsistency, never a silent skip.
pub(crate) fn issue_package_member_grants(
    evaluation: &AccessRequestEvaluation,
    member_entitlement_ids: &[String],
    approvals: &[AccessApprovalRecord],
    now_epoch_seconds: u64,
) -> qid_core::error::QidResult<Vec<TimeBoundAccessGrant>> {
    let mut grants = Vec::new();
    for member_id in member_entitlement_ids {
        let member_evaluation = AccessRequestEvaluation {
            entitlement: member_id.clone(),
            ..evaluation.clone()
        };
        grants.push(
            issue_time_bound_access_grant(&member_evaluation, approvals, now_epoch_seconds)
                .map_err(|_| qid_core::error::QidError::Internal {
                    message: format!(
                        "package member {member_id} failed grant validation after package approval"
                    ),
                })?,
        );
    }
    Ok(grants)
}

pub fn issue_time_bound_access_grant(
    evaluation: &AccessRequestEvaluation,
    approvals: &[AccessApprovalRecord],
    now_epoch_seconds: u64,
) -> Result<TimeBoundAccessGrant, ApprovalValidation> {
    let validation = validate_access_request_approvals(evaluation, approvals, now_epoch_seconds);
    if !validation.valid {
        return Err(validation);
    }
    Ok(TimeBoundAccessGrant {
        id: ulid::Ulid::new().to_string(),
        request_id: evaluation.request_id.clone(),
        subject: evaluation.subject.clone(),
        entitlement: evaluation.entitlement.clone(),
        granted_at_epoch_seconds: now_epoch_seconds,
        expires_at_epoch_seconds: evaluation.expires_at_epoch_seconds,
        approvals: approvals
            .iter()
            .filter(|approval| approval.request_id == evaluation.request_id)
            .map(|approval| approval.id.clone())
            .collect(),
    })
}
