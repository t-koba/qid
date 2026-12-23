use super::*;

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct ApprovalValidationRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    approvals: Vec<AccessApprovalRecord>,
    #[serde(default)]
    decision: Option<AccessApprovalDecision>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    expires_at_epoch_seconds: Option<u64>,
    #[serde(default)]
    issue_grant: bool,
}

pub(in crate::routes) async fn validate_approvals<R: Repository>(
    headers: HeaderMap,
    State(state): State<Arc<SharedState<R>>>,
    JsonObject(req): JsonObject<ApprovalValidationRequest>,
) -> impl IntoResponse {
    let (admin, tenant_id) =
        match require_admin_tenant_context(&headers, &state, req.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let request_id = match resolve_approval_request_id(&req) {
        Some(request_id) => request_id,
        None => return bad_request_response("request_id_required"),
    };

    let stored = match load_approval_request(&state, &tenant_id, &request_id).await {
        Ok(stored) => stored,
        Err(response) => return response,
    };

    if stored.status != "approval_required" && stored.status != "approved" {
        return bad_request_response(&format!(
            "request_status_not_approval_required:{}",
            stored.status
        ));
    }

    let approval_steps: Vec<ApprovalStep> =
        serde_json::from_value(stored.approval_steps_json.clone()).unwrap_or_default();

    let now = now_seconds();
    if let Some(expires_at) = req.expires_at_epoch_seconds
        && expires_at <= now
    {
        return bad_request_response("approval_expired");
    }
    let evaluation = approval_evaluation(&stored, &approval_steps);

    let current_approvals = match current_approvals_from_request(
        &req,
        &admin,
        &request_id,
        &stored,
        &approval_steps,
        now,
    ) {
        Ok(current_approvals) => current_approvals,
        Err(response) => return response,
    };
    let approvals =
        match merged_approvals(&state, &tenant_id, &request_id, &current_approvals).await {
            Ok(approvals) => approvals,
            Err(response) => return response,
        };

    let validation = validate_access_request_approvals(&evaluation, &approvals, now);

    let grants = match approval_grants(
        &state,
        &tenant_id,
        &stored,
        &evaluation,
        &approvals,
        now,
        req.issue_grant,
        validation.valid,
    )
    .await
    {
        Ok(grants) => grants,
        Err(response) => return response,
    };

    if let Err(response) =
        persist_current_approvals(&state, &tenant_id, &approvals, &current_approvals).await
    {
        return response;
    }
    let next_status = if validation.valid {
        Some("approved")
    } else if !validation.rejected_approvers.is_empty() {
        Some("rejected")
    } else {
        None
    };
    if stored.status == "approval_required"
        && let Some(status) = next_status
        && let Err(error) = state
            .repo
            .update_iga_access_request_status(&tenant_id, &request_id, status)
            .await
    {
        return storage_error_response("update_iga_access_request_status", error);
    }
    let grants = match persist_grants(&state, &tenant_id, grants).await {
        Ok(grants) => grants,
        Err(response) => return response,
    };
    Json(serde_json::json!({
        "validation": validation,
        "grant": grants.first(),
        "grants": grants,
    }))
    .into_response()
}

/// The trimmed explicit request id, or the first approval's request id.
fn resolve_approval_request_id(req: &ApprovalValidationRequest) -> Option<String> {
    req.request_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            req.approvals
                .first()
                .map(|approval| approval.request_id.clone())
        })
}

#[allow(clippy::result_large_err)]
async fn load_approval_request<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    request_id: &str,
) -> Result<IgaAccessRequestRecord, Response> {
    match state
        .repo
        .get_iga_access_request(tenant_id, request_id)
        .await
    {
        Ok(Some(stored)) => Ok(stored),
        Ok(None) => Err(not_found_response("access_request_not_found")),
        Err(error) => Err(storage_error_response("get_iga_access_request", error)),
    }
}

fn approval_evaluation(
    stored: &IgaAccessRequestRecord,
    approval_steps: &[ApprovalStep],
) -> AccessRequestEvaluation {
    AccessRequestEvaluation {
        request_id: stored.id.clone(),
        subject: stored.subject.clone(),
        entitlement: stored.entitlement.clone(),
        status: AccessRequestStatus::ApprovalRequired,
        approval_steps: approval_steps.to_vec(),
        violations: serde_json::from_value(stored.violations_json.clone()).unwrap_or_default(),
        expires_at_epoch_seconds: stored.expires_at_epoch_seconds,
    }
}

/// The approvals this request adds, or the exact response when the admin is
/// not an approver for the access request.
#[allow(clippy::result_large_err)]
fn current_approvals_from_request(
    req: &ApprovalValidationRequest,
    admin: &Admin,
    request_id: &str,
    stored: &IgaAccessRequestRecord,
    approval_steps: &[ApprovalStep],
    now: u64,
) -> Result<Vec<AccessApprovalRecord>, Response> {
    let mut current_approvals: Vec<AccessApprovalRecord> = if stored.status == "approval_required" {
        req.approvals
            .iter()
            .filter(|approval| approval.approver == admin.subject)
            .map(|approval| AccessApprovalRecord {
                id: ulid::Ulid::new().to_string(),
                request_id: request_id.to_string(),
                approver: admin.subject.clone(),
                decision: approval.decision.clone(),
                approved_at_epoch_seconds: now,
                expires_at_epoch_seconds: approval
                    .expires_at_epoch_seconds
                    .or(req.expires_at_epoch_seconds),
                reason: approval.reason.clone().or_else(|| req.reason.clone()),
            })
            .collect()
    } else {
        Vec::new()
    };
    if stored.status == "approval_required"
        && current_approvals.is_empty()
        && let Some(decision) = req.decision.clone()
    {
        current_approvals.push(AccessApprovalRecord {
            id: ulid::Ulid::new().to_string(),
            request_id: request_id.to_string(),
            approver: admin.subject.clone(),
            decision,
            approved_at_epoch_seconds: now,
            expires_at_epoch_seconds: req.expires_at_epoch_seconds,
            reason: req.reason.clone(),
        });
    }
    if !current_approvals.is_empty()
        && !approval_steps
            .iter()
            .any(|step| step.approver == admin.subject)
    {
        return Err(unauthorized_response(
            "admin is not an approver for this access request",
        ));
    }
    Ok(current_approvals)
}

/// Stored approvals followed by the current request's, or the exact response
/// for a storage or stored-record decoding failure.
#[allow(clippy::result_large_err)]
async fn merged_approvals<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    request_id: &str,
    current_approvals: &[AccessApprovalRecord],
) -> Result<Vec<AccessApprovalRecord>, Response> {
    let stored_approvals = match state.repo.list_iga_approvals(tenant_id, request_id).await {
        Ok(approvals) => approvals,
        Err(error) => return Err(storage_error_response("list_iga_approvals", error)),
    };
    let mut approvals = Vec::new();
    for approval in stored_approvals {
        match access_approval_from_stored(approval) {
            Ok(approval) => approvals.push(approval),
            Err(response) => return Err(*response),
        }
    }
    approvals.extend(current_approvals.to_vec());
    Ok(approvals)
}

/// Grants to issue for a valid request, or the exact response when a package
/// approval cannot be materialized.
#[allow(clippy::result_large_err)]
#[allow(clippy::too_many_arguments)]
async fn approval_grants<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    stored: &IgaAccessRequestRecord,
    evaluation: &AccessRequestEvaluation,
    approvals: &[AccessApprovalRecord],
    now: u64,
    issue_grant: bool,
    valid: bool,
) -> Result<Vec<TimeBoundAccessGrant>, Response> {
    let grants = if issue_grant && valid {
        if let Some(package_id) = stored.entitlement.strip_prefix("access_package:") {
            // Package approvals materialize one grant per approved member so
            // later SoD checks and access reviews resolve real entitlements
            // instead of an opaque marker. Members come from the request-time
            // snapshot; a drifted package definition refuses issuance.
            let snapshot: Vec<String> =
                serde_json::from_value(stored.package_entitlement_ids_json.clone())
                    .unwrap_or_default();
            if snapshot.is_empty() {
                return Err(bad_request_response("access_package_snapshot_missing"));
            }
            let packages = match state.repo.list_iga_access_packages(tenant_id).await {
                Ok(packages) => packages,
                Err(error) => {
                    return Err(storage_error_response("list_iga_access_packages", error));
                }
            };
            let Some(package) = packages
                .into_iter()
                .find(|package| package.id == package_id && package.active)
            else {
                return Err(bad_request_response("access_package_unknown"));
            };
            let mut current = package.entitlement_ids.clone();
            current.sort();
            let mut approved = snapshot.clone();
            approved.sort();
            if current != approved {
                return Err(bad_request_response("access_package_changed"));
            }
            match issue_package_member_grants(evaluation, &snapshot, approvals, now) {
                Ok(grants) => grants,
                Err(error) => {
                    return Err(storage_error_response("issue_package_member_grants", error));
                }
            }
        } else {
            issue_time_bound_access_grant(evaluation, approvals, now)
                .into_iter()
                .collect()
        }
    } else {
        Vec::new()
    };
    Ok(grants)
}

#[allow(clippy::result_large_err)]
async fn persist_current_approvals<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    approvals: &[AccessApprovalRecord],
    current_approvals: &[AccessApprovalRecord],
) -> Result<(), Response> {
    for approval in approvals {
        if !current_approvals
            .iter()
            .any(|current| current.id == approval.id)
        {
            continue;
        }
        let record = IgaApprovalRecord {
            id: approval.id.clone(),
            tenant_id: tenant_id.to_string(),
            request_id: approval.request_id.clone(),
            approver: approval.approver.clone(),
            decision: approval_decision_as_str(&approval.decision).to_string(),
            approved_at_epoch_seconds: approval.approved_at_epoch_seconds,
            expires_at_epoch_seconds: approval.expires_at_epoch_seconds,
            reason: approval.reason.clone(),
        };
        if let Err(error) = state.repo.store_iga_approval(&record).await {
            return Err(storage_error_response("store_iga_approval", error));
        }
    }
    Ok(())
}

/// Persist the grants and expose only the members that were stored.
#[allow(clippy::result_large_err)]
async fn persist_grants<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    grants: Vec<TimeBoundAccessGrant>,
) -> Result<Vec<TimeBoundAccessGrant>, Response> {
    let grants = if grants.is_empty() {
        grants
    } else {
        let candidates: Vec<_> = grants
            .iter()
            .map(|grant| IgaAccessGrantRecord {
                id: grant.id.clone(),
                tenant_id: tenant_id.to_string(),
                request_id: grant.request_id.clone(),
                subject: grant.subject.clone(),
                entitlement: grant.entitlement.clone(),
                granted_at_epoch_seconds: grant.granted_at_epoch_seconds,
                expires_at_epoch_seconds: grant.expires_at_epoch_seconds,
                approval_ids: grant.approvals.clone(),
                revoked: false,
            })
            .collect();
        let inserted = match state.repo.ensure_iga_access_grants(&candidates).await {
            Ok(inserted) => inserted,
            Err(error) => return Err(storage_error_response("ensure_iga_access_grants", error)),
        };
        // Keep the existing response model, but expose only persisted members.
        grants
            .into_iter()
            .filter(|grant| inserted.iter().any(|record| record.id == grant.id))
            .collect()
    };
    Ok(grants)
}

pub(super) fn access_approval_from_stored(
    record: IgaApprovalRecord,
) -> Result<AccessApprovalRecord, Box<axum::response::Response>> {
    let decision = match record.decision.as_str() {
        "approved" => AccessApprovalDecision::Approved,
        "rejected" => AccessApprovalDecision::Rejected,
        _ => {
            return Err(Box::new(bad_request_response(
                "stored_approval_decision_invalid",
            )));
        }
    };
    Ok(AccessApprovalRecord {
        id: record.id,
        request_id: record.request_id,
        approver: record.approver,
        decision,
        approved_at_epoch_seconds: record.approved_at_epoch_seconds,
        expires_at_epoch_seconds: record.expires_at_epoch_seconds,
        reason: record.reason,
    })
}
