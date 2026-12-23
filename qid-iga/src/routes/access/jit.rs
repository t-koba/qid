use super::approvals::access_approval_from_stored;
use super::*;

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct JitPrivilegeQuery {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
}

pub(in crate::routes) async fn list_jit_privileges<R: Repository>(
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
pub(in crate::routes) struct JitPrivilegeRequest {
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

pub(in crate::routes) async fn issue_jit_privilege<R: Repository>(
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
pub(in crate::routes) struct JitPrivilegeRevokeRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(in crate::routes) async fn revoke_jit_privilege<R: Repository>(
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
