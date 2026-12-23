use super::*;

#[derive(Debug, Deserialize)]
pub(in crate::routes) struct AccessGrantQuery {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
}

pub(in crate::routes) async fn list_access_grants<R: Repository>(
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
pub(in crate::routes) struct AccessGrantRevokeRequest {
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(in crate::routes) async fn revoke_access_grant<R: Repository>(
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
