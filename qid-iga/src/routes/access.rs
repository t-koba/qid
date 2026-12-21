use super::*;
use axum::response::Response;
use qid_core::web::JsonObject;

#[derive(Debug, Deserialize)]
pub(super) struct AccessRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    subject: String,
    #[serde(default)]
    entitlement: Option<String>,
    #[serde(default)]
    access_package_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    requested_duration_seconds: Option<u64>,
}

pub(super) async fn access_request<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<AccessRequest>,
) -> impl IntoResponse {
    let bearer_token = qid_oauth::endpoints::extract_bearer_token(&headers)
        .ok()
        .map(str::to_string);
    let tenant_id = match resolve_tenant_id(req.tenant_id.as_deref(), &state) {
        Ok(tenant_id) => tenant_id,
        Err(()) => return tenant_scope_unavailable_response(),
    };
    if let Some(token) = bearer_token {
        let decoded = match qid_oauth::endpoints::decode_access_token(&state, &token).await {
            Ok(decoded) => decoded,
            Err(_) => return unauthorized_response("invalid access request bearer token"),
        };
        let htu = format!(
            "{}/iga/v1/access-requests",
            state.plan.public_base_url.trim_end_matches('/')
        );
        if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
            &state,
            &headers,
            &axum::http::Method::POST,
            &htu,
            &token,
            &decoded,
        ) {
            return unauthorized_response(&error.to_string());
        }
        let target = state
            .plan
            .realm(&decoded.realm_id)
            .and_then(|realm| realm.iga_access_request_audience.as_deref());
        if !target.is_some_and(|target| decoded.aud.iter().any(|audience| audience == target))
            || !decoded
                .scope
                .split_whitespace()
                .any(|scope| scope == qid_core::config::IGA_ACCESS_REQUEST_SCOPE)
        {
            return unauthorized_response(
                "access request requires the configured IGA audience and qid_iga_access_request scope",
            );
        }
        if decoded.user_id != req.subject {
            return unauthorized_response("access request subject must match authenticated user");
        }
        let token_tenant = match state
            .repo
            .get_realm_tenant(&qid_core::tenant::RealmId(decoded.realm_id.clone()))
            .await
        {
            Ok(Some(tenant_id)) => tenant_id,
            Ok(None) => {
                return unauthorized_response("access request token realm is not registered");
            }
            Err(error) => return storage_error_response("get_realm_tenant", error),
        };
        if tenant_id != token_tenant {
            return unauthorized_response(
                "access request tenant does not match authenticated user",
            );
        }
    } else {
        let admin = match require_admin_session(&headers, &state).await {
            Ok(admin) => admin,
            Err(response) => return response,
        };
        if let Err(response) = resolve_admin_tenant_id(Some(&tenant_id), &state, &admin) {
            return *response;
        }
    }
    if let Some(access_package_id) = req
        .access_package_id
        .clone()
        .filter(|value| !value.trim().is_empty())
    {
        return access_package_request(&state, &tenant_id, req, &access_package_id).await;
    }
    let Some(entitlement) = req
        .entitlement
        .as_deref()
        .filter(|value| !value.trim().is_empty())
    else {
        return bad_request_response("entitlement_required");
    };
    let now = now_seconds();
    let (current_entitlements, catalog) =
        match evaluation_inputs(&state, &tenant_id, &req.subject, now).await {
            Ok(inputs) => inputs,
            Err(response) => return response,
        };
    let evaluation = evaluate_access_request(
        &req.subject,
        entitlement,
        &current_entitlements,
        req.requested_duration_seconds,
        &catalog,
    );
    let record = IgaAccessRequestRecord {
        id: evaluation.request_id.clone(),
        tenant_id: tenant_id.clone(),
        subject: evaluation.subject.clone(),
        entitlement: evaluation.entitlement.clone(),
        reason: req.reason.clone(),
        package_entitlement_ids_json: serde_json::json!([]),
        status: access_request_status_as_str(&evaluation.status).to_string(),
        approval_steps_json: serde_json::to_value(&evaluation.approval_steps)
            .unwrap_or_else(|_| serde_json::json!([])),
        violations_json: serde_json::to_value(&evaluation.violations)
            .unwrap_or_else(|_| serde_json::json!([])),
        expires_at_epoch_seconds: evaluation.expires_at_epoch_seconds,
        created_at_epoch_seconds: now,
    };
    if let Err(error) = state.repo.store_iga_access_request(&record).await {
        return storage_error_response("store_iga_access_request", error);
    }
    Json(serde_json::json!({
        "id": evaluation.request_id,
        "tenant_id": tenant_id,
        "subject": evaluation.subject,
        "entitlement": evaluation.entitlement,
        "reason": req.reason,
        "status": evaluation.status,
        "approval_steps": evaluation.approval_steps,
        "violations": evaluation.violations,
        "expires_at_epoch_seconds": evaluation.expires_at_epoch_seconds,
    }))
    .into_response()
}

pub(super) async fn access_package_request<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    req: AccessRequest,
    access_package_id: &str,
) -> axum::response::Response {
    let packages = match state.repo.list_iga_access_packages(tenant_id).await {
        Ok(packages) => packages,
        Err(error) => return storage_error_response("list_iga_access_packages", error),
    };
    let Some(package) = packages
        .into_iter()
        .find(|package| package.id == access_package_id && package.active)
    else {
        return bad_request_response("access_package_unknown");
    };
    let requested_duration = match (req.requested_duration_seconds, package.max_duration_seconds) {
        (Some(requested), Some(max)) => Some(requested.min(max)),
        (Some(requested), None) => Some(requested),
        (None, max) => max,
    };
    let now = now_seconds();
    let (current_entitlements, catalog) =
        match evaluation_inputs(state, tenant_id, &req.subject, now).await {
            Ok(inputs) => inputs,
            Err(response) => return response,
        };
    let request_id = ulid::Ulid::new().to_string();
    // Each member is evaluated against the current grants plus every other
    // package member, so a one-sided conflict cannot be hidden by ordering.
    let mut evaluations = Vec::new();
    for entitlement_id in &package.entitlement_ids {
        let effective_entitlements = current_entitlements
            .iter()
            .cloned()
            .chain(
                package
                    .entitlement_ids
                    .iter()
                    .filter(|member| *member != entitlement_id)
                    .cloned(),
            )
            .collect::<Vec<_>>();
        let mut evaluation = evaluate_access_request(
            &req.subject,
            entitlement_id,
            &effective_entitlements,
            requested_duration,
            &catalog,
        );
        evaluation.request_id = request_id.clone();
        evaluations.push(evaluation);
    }
    let package_evaluation =
        build_access_package_evaluation(request_id.clone(), &req.subject, &package.id, evaluations);
    let record = IgaAccessRequestRecord {
        id: request_id.clone(),
        tenant_id: tenant_id.to_string(),
        subject: package_evaluation.subject.clone(),
        entitlement: format!("access_package:{}", package.id),
        reason: req.reason.clone(),
        package_entitlement_ids_json: serde_json::to_value(&package.entitlement_ids)
            .unwrap_or_else(|_| serde_json::json!([])),
        status: access_request_status_as_str(&package_evaluation.status).to_string(),
        approval_steps_json: serde_json::to_value(&package_evaluation.approval_steps)
            .unwrap_or_else(|_| serde_json::json!([])),
        violations_json: serde_json::to_value(&package_evaluation.violations)
            .unwrap_or_else(|_| serde_json::json!([])),
        expires_at_epoch_seconds: package_evaluation.expires_at_epoch_seconds,
        created_at_epoch_seconds: now,
    };
    if let Err(error) = state.repo.store_iga_access_request(&record).await {
        return storage_error_response("store_iga_access_request", error);
    }
    Json(serde_json::json!({
        "id": request_id,
        "tenant_id": tenant_id,
        "subject": package_evaluation.subject,
        "access_package_id": package_evaluation.access_package_id,
        "entitlement": record.entitlement,
        "reason": req.reason,
        "status": package_evaluation.status,
        "approval_steps": package_evaluation.approval_steps,
        "violations": package_evaluation.violations,
        "expires_at_epoch_seconds": package_evaluation.expires_at_epoch_seconds,
        "package_evaluation": package_evaluation,
    }))
    .into_response()
}

async fn evaluation_inputs<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    subject: &str,
    now_epoch_seconds: u64,
) -> Result<(Vec<String>, Vec<Entitlement>), axum::response::Response> {
    let current_entitlements = match current_entitlements_for_subject(
        state,
        tenant_id,
        subject,
        now_epoch_seconds,
    )
    .await
    {
        Ok(entitlements) => entitlements,
        Err(response) => return Err(*response),
    };
    let catalog = match catalog_for_tenant(state, tenant_id).await {
        Ok(catalog) => catalog,
        Err(error) => return Err(storage_error_response("list_iga_entitlements", error)),
    };
    Ok((current_entitlements, catalog))
}

async fn current_entitlements_for_subject<R: Repository>(
    state: &SharedState<R>,
    tenant_id: &str,
    subject: &str,
    now_epoch_seconds: u64,
) -> Result<Vec<String>, Box<axum::response::Response>> {
    let grants = state
        .repo
        .list_iga_access_grants(tenant_id, Some(subject))
        .await
        .map_err(|error| Box::new(storage_error_response("list_iga_access_grants", error)))?;
    let mut entitlements = grants
        .into_iter()
        .filter(|grant| !grant.revoked)
        .filter(|grant| {
            grant
                .expires_at_epoch_seconds
                .is_none_or(|expires_at| expires_at > now_epoch_seconds)
        })
        .map(|grant| grant.entitlement)
        .collect::<Vec<_>>();
    entitlements.sort();
    entitlements.dedup();
    Ok(entitlements)
}

#[derive(Debug, Deserialize)]
pub(super) struct ApprovalValidationRequest {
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

pub(super) async fn validate_approvals<R: Repository>(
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

fn access_approval_from_stored(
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

#[derive(Debug, Deserialize)]
pub(super) struct AccessGrantQuery {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
}

pub(super) async fn list_access_grants<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(query): Query<AccessGrantQuery>,
) -> impl IntoResponse {
    let (_, tenant_id) =
        match require_admin_tenant_context(&headers, &state, query.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let subject = query
        .subject
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let grants = match state.repo.list_iga_access_grants(&tenant_id, subject).await {
        Ok(grants) => grants,
        Err(error) => return storage_error_response("list_iga_access_grants", error),
    };
    Json(serde_json::json!({
        "tenant_id": tenant_id,
        "subject": subject,
        "grants": grants,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct AccessGrantRevokeRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn revoke_access_grant<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    JsonObject(req): JsonObject<AccessGrantRevokeRequest>,
) -> impl IntoResponse {
    let (_, tenant_id) =
        match require_admin_tenant_context(&headers, &state, req.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let existing = match state.repo.list_iga_access_grants(&tenant_id, None).await {
        Ok(grants) => grants.into_iter().find(|grant| grant.id == id),
        Err(error) => return storage_error_response("list_iga_access_grants", error),
    };
    let Some(existing) = existing else {
        return not_found_response("IGA access grant not found");
    };
    if let Err(error) = state.repo.revoke_iga_access_grant(&tenant_id, &id).await {
        return storage_error_response("revoke_iga_access_grant", error);
    }
    Json(serde_json::json!({
        "tenant_id": tenant_id,
        "id": id,
        "subject": existing.subject,
        "entitlement": existing.entitlement,
        "revoked": true,
        "reason": req.reason,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct JitPrivilegeQuery {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
}

pub(super) async fn list_jit_privileges<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(query): Query<JitPrivilegeQuery>,
) -> impl IntoResponse {
    let (_, tenant_id) =
        match require_admin_tenant_context(&headers, &state, query.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let subject = query
        .subject
        .as_deref()
        .filter(|value| !value.trim().is_empty());
    let grants = match state
        .repo
        .list_iga_jit_privilege_grants(&tenant_id, subject)
        .await
    {
        Ok(grants) => grants,
        Err(error) => return storage_error_response("list_iga_jit_privilege_grants", error),
    };
    Json(serde_json::json!({
        "tenant_id": tenant_id,
        "subject": subject,
        "jit_privileges": grants,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct JitPrivilegeRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    request_id: String,
    subject: String,
    entitlement: String,
    reason: String,
    duration_seconds: u64,
    #[serde(
        default = "default_jit_constraints",
        deserialize_with = "qid_core::web::deserialize_preserved_value"
    )]
    constraints_json: serde_json::Value,
}

pub(super) async fn issue_jit_privilege<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<JitPrivilegeRequest>,
) -> impl IntoResponse {
    let (admin, tenant_id) =
        match require_admin_tenant_context(&headers, &state, req.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let stored_request = match state
        .repo
        .get_iga_access_request(&tenant_id, &req.request_id)
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => return not_found_response("jit_privilege_access_request_not_found"),
        Err(error) => return storage_error_response("get_iga_access_request", error),
    };
    if stored_request.status != "approved" {
        return bad_request_response("jit_privilege_access_request_not_approved");
    }
    if stored_request.subject != req.subject || stored_request.entitlement != req.entitlement {
        return bad_request_response("jit_privilege_request_scope_mismatch");
    }
    let approvals = match state
        .repo
        .list_iga_approvals(&tenant_id, &req.request_id)
        .await
    {
        Ok(approvals) => approvals,
        Err(error) => return storage_error_response("list_iga_approvals", error),
    };
    if approvals.is_empty() {
        return bad_request_response("jit_privilege_approval_evidence_required");
    }
    let approval_steps: Vec<ApprovalStep> =
        serde_json::from_value(stored_request.approval_steps_json.clone()).unwrap_or_default();
    let evaluation = AccessRequestEvaluation {
        request_id: stored_request.id.clone(),
        subject: stored_request.subject.clone(),
        entitlement: stored_request.entitlement.clone(),
        status: AccessRequestStatus::ApprovalRequired,
        approval_steps,
        violations: serde_json::from_value(stored_request.violations_json.clone())
            .unwrap_or_default(),
        expires_at_epoch_seconds: stored_request.expires_at_epoch_seconds,
    };
    let mut approval_records = Vec::new();
    for approval in approvals {
        match access_approval_from_stored(approval) {
            Ok(approval) => approval_records.push(approval),
            Err(response) => return *response,
        }
    }
    let catalog = match catalog_for_tenant(&state, &tenant_id).await {
        Ok(catalog) => catalog,
        Err(error) => return storage_error_response("list_iga_entitlements", error),
    };
    let Some(entitlement) = catalog
        .iter()
        .find(|entitlement| entitlement.id == req.entitlement)
    else {
        return bad_request_response("jit_privilege_unknown_entitlement");
    };
    if req.duration_seconds == 0 {
        return bad_request_response("jit_privilege_duration_required");
    }
    let max_duration = entitlement.max_duration_seconds.unwrap_or(900).min(3600);
    if req.duration_seconds > max_duration {
        return bad_request_response("jit_privilege_duration_exceeds_max");
    }
    let now = now_seconds();
    if evaluation
        .expires_at_epoch_seconds
        .is_some_and(|expires_at| expires_at <= now)
    {
        return bad_request_response("jit_privilege_access_request_expired");
    }
    let validation = validate_access_request_approvals(&evaluation, &approval_records, now);
    if !validation.valid {
        return bad_request_response("jit_privilege_approval_evidence_invalid");
    }
    let approved_by = if matches!(
        entitlement.risk_level,
        EntitlementRiskLevel::High | EntitlementRiskLevel::Critical
    ) {
        Some(admin.subject.clone())
    } else {
        None
    };
    let requested_expiry = now + req.duration_seconds;
    let expires_at_epoch_seconds = evaluation
        .expires_at_epoch_seconds
        .map_or(requested_expiry, |request_expiry| {
            request_expiry.min(requested_expiry)
        });
    let record = IgaJitPrivilegeGrantRecord {
        id: ulid::Ulid::new().to_string(),
        tenant_id: tenant_id.clone(),
        subject: req.subject,
        entitlement: req.entitlement,
        requested_by: admin.subject,
        approved_by,
        reason: req.reason,
        issued_at_epoch_seconds: now,
        expires_at_epoch_seconds,
        revoked: false,
        constraints_json: req.constraints_json,
    };
    if let Err(error) = state.repo.store_iga_jit_privilege_grant(&record).await {
        return storage_error_response("store_iga_jit_privilege_grant", error);
    }
    Json(serde_json::json!({
        "tenant_id": tenant_id,
        "jit_privilege": record,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct JitPrivilegeRevokeRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn revoke_jit_privilege<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    JsonObject(req): JsonObject<JitPrivilegeRevokeRequest>,
) -> impl IntoResponse {
    let (_, tenant_id) =
        match require_admin_tenant_context(&headers, &state, req.tenant_id.as_deref()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let existing = match state
        .repo
        .list_iga_jit_privilege_grants(&tenant_id, None)
        .await
    {
        Ok(grants) => grants.into_iter().find(|grant| grant.id == id),
        Err(error) => return storage_error_response("list_iga_jit_privilege_grants", error),
    };
    let Some(existing) = existing else {
        return not_found_response("IGA JIT privilege grant not found");
    };
    if let Err(error) = state
        .repo
        .revoke_iga_jit_privilege_grant(&tenant_id, &id)
        .await
    {
        return storage_error_response("revoke_iga_jit_privilege_grant", error);
    }
    Json(serde_json::json!({
        "tenant_id": tenant_id,
        "id": id,
        "subject": existing.subject,
        "entitlement": existing.entitlement,
        "revoked": true,
        "reason": req.reason,
    }))
    .into_response()
}
