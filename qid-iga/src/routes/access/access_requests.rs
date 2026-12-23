use super::*;

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct AccessRequest {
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

pub(in crate::routes) async fn access_request<R: Repository>(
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

pub(in crate::routes) async fn access_package_request<R: Repository>(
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
