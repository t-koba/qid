use super::*;

/// Browser-session consent listing: every grant for the session user under
/// this issuer, including revoked and expired rows with their `active` state.
pub(in crate::aauth) async fn list_person_token_consents<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let grants = match state
        .repo
        .list_aauth_person_token_consent_grants(&realm_id, &issuer, &session.user_id)
        .await
    {
        Ok(grants) => grants,
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    let consents = grants
        .iter()
        .map(|grant| {
            serde_json::json!({
                "agent_id": grant.agent_id,
                "agent_key_thumbprint": grant.agent_key_thumbprint,
                "resource": grant.resource,
                "granted_at": grant.granted_at,
                "expires_at": grant.expires_at,
                "revoked_at": grant.revoked_at,
                "active": grant.is_active_at(now),
            })
        })
        .collect::<Vec<_>>();
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({ "consents": consents })),
    )
        .into_response()
}

/// Browser-session consent revocation (CSRF-protected like every other
/// session route): the body names `{agent_id, agent_key_thumbprint,
/// resource}` with a canonical resource origin. The revocation commits
/// atomically with its audit event; unknown grants are `404 not_found`.
pub(in crate::aauth) async fn revoke_person_token_consent<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let invalid = |detail: &str| problem(StatusCode::BAD_REQUEST, "invalid_request", Some(detail));
    let (agent_id, agent_key_thumbprint, resource) = match parse_consent_revocation(&body) {
        Ok(parsed) => parsed,
        Err(detail) => return invalid(detail),
    };
    let audit = person_token_audit_event(
        &realm,
        &session,
        "aauth.person_token_consent.revoked",
        serde_json::json!({
            "agent_id": agent_id,
            "resource": resource,
        }),
        now,
    );
    match state
        .repo
        .revoke_aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            &agent_id,
            &agent_key_thumbprint,
            &session.user_id,
            &resource,
            now,
            &audit,
        )
        .await
    {
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        Ok(false) => problem(StatusCode::NOT_FOUND, "not_found", None),
        Ok(true) => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "revoked": true,
                "agent_id": agent_id,
                "resource": resource,
            })),
        )
            .into_response(),
    }
}

fn parse_consent_revocation(body: &[u8]) -> Result<(String, String, String), &'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid JSON body")?;
    let Some(object) = value.as_object() else {
        return Err("body must be a JSON object");
    };
    let Some(agent_id) = object
        .get("agent_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return Err("agent_id is required");
    };
    let Some(agent_key_thumbprint) = object
        .get("agent_key_thumbprint")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return Err("agent_key_thumbprint is required");
    };
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return Err("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return Err("invalid resource origin");
    };
    Ok((
        agent_id.to_owned(),
        agent_key_thumbprint.to_owned(),
        resource,
    ))
}

pub(super) fn person_token_audit_event(
    realm: &qid_core::config::RealmConfig,
    session: &qid_core::models::Session,
    action: &str,
    metadata_json: serde_json::Value,
    now: u64,
) -> qid_core::models::AuditEvent {
    qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: action.to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json,
        created_at: now,
        previous_hash: None,
        event_hash: None,
    }
}
