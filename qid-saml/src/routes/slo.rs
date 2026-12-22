use super::sso::load_sso_signing_key;
use super::*;

pub(super) async fn slo<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Form(form): Form<SamlPostBindingForm>,
) -> Response {
    let realm_config = match slo_realm(&state, &realm) {
        Ok(realm_config) => realm_config,
        Err(response) => return response,
    };
    let expected_destination = slo_expected_destination(&state, &realm);
    let req = match parse_slo_logout_request(&form) {
        Ok(req) => req,
        Err(response) => return response,
    };
    let sp_config = match resolve_slo_service_provider(realm_config, &req) {
        Ok(sp_config) => sp_config,
        Err(response) => return response,
    };
    let sp = service_provider_from_config(sp_config);
    if let Err(response) = validate_slo_logout_request(&req, &sp, &expected_destination) {
        return response;
    }
    let private_key_pem = match load_sso_signing_key(&realm_config.protocols.saml) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let name_id = match require_slo_name_id(&req) {
        Ok(name_id) => name_id,
        Err(response) => return response,
    };
    let realm_id = qid_core::tenant::RealmId::from(realm.as_str());
    let selected_sessions =
        match select_slo_sessions(&state, &req, &sp, &private_key_pem, &realm).await {
            Ok(sessions) => sessions,
            Err(response) => return response,
        };
    if let Err(response) = verify_slo_subject(
        &state,
        &req,
        &sp,
        realm_config,
        &realm,
        &realm_id,
        name_id,
        &selected_sessions,
    )
    .await
    {
        return response;
    }
    let revoked_sessions = revoked_session_ids(selected_sessions);
    if let Err(response) = revoke_slo_sessions(&state, &revoked_sessions, &realm).await {
        return response;
    }
    if let Some(response) = build_slo_sp_response(&req, &sp, realm_config) {
        return response;
    }
    slo_received_response(&req, revoked_sessions)
}

#[allow(clippy::result_large_err)]
fn slo_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    if !realm_config.protocols.saml.enabled {
        return Err((StatusCode::NOT_FOUND, "saml disabled").into_response());
    }
    Ok(realm_config)
}

fn slo_expected_destination<R: Repository>(state: &SharedState<R>, realm: &str) -> String {
    format!(
        "{}/saml/{}/slo",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(realm)
    )
}

#[allow(clippy::result_large_err)]
fn parse_slo_logout_request(form: &SamlPostBindingForm) -> Result<SamlLogoutRequest, Response> {
    parse_post_binding_logout_request(form, &SamlRelayStatePolicy::default()).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_logout_request",
                "message": err.to_string(),
            })),
        )
            .into_response()
    })
}

#[allow(clippy::result_large_err)]
fn resolve_slo_service_provider<'a>(
    realm_config: &'a RealmConfig,
    req: &SamlLogoutRequest,
) -> Result<&'a SamlServiceProviderConfig, Response> {
    let Some(sp_config) = realm_config
        .protocols
        .saml
        .service_providers
        .iter()
        .find(|sp| sp.entity_id == req.issuer)
    else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "untrusted_saml_service_provider",
                "message": "SAML LogoutRequest issuer is not configured for this realm",
                "request_id": req.id,
                "issuer": req.issuer,
            })),
        )
            .into_response());
    };
    Ok(sp_config)
}

#[allow(clippy::result_large_err)]
fn validate_slo_logout_request(
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    expected_destination: &str,
) -> Result<(), Response> {
    if let Err(err) = validate_logout_request_for_sp(req, sp, Some(expected_destination)) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_saml_logout_request",
                "message": err.to_string(),
                "request_id": req.id,
                "issuer": req.issuer,
            })),
        )
            .into_response());
    }
    Ok(())
}

fn invalid_logout_subject() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "error": "invalid_saml_logout_subject",
            "message": "SAML LogoutRequest NameID must identify the selected sessions' subject",
        })),
    )
        .into_response()
}

#[allow(clippy::result_large_err)]
fn require_slo_name_id(req: &SamlLogoutRequest) -> Result<&str, Response> {
    let Some(name_id) = req.name_id.as_deref().filter(|name| !name.is_empty()) else {
        return Err(invalid_logout_subject());
    };
    Ok(name_id)
}

#[allow(clippy::result_large_err)]
async fn select_slo_sessions<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    private_key_pem: &[u8],
    realm: &str,
) -> Result<Vec<(String, String)>, Response> {
    // A persistent NameID is not invertible. Resolve the signed, SP-bound
    // SessionIndexes first so the subject comes from the selected sessions,
    // never from a scan of realm users or from the NameID text itself.
    let mut selected_sessions = Vec::new();
    for session_index in &req.session_indexes {
        let Some(session_id) =
            resolve_session_index_for_sp(session_index, &sp.entity_id, private_key_pem)
        else {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_saml_logout_session_index",
                    "message": "SAML SessionIndex must be bound to the requesting SP",
                })),
            )
                .into_response());
        };
        match state.repo.get_session(&session_id).await {
            Ok(Some(session)) if session.realm_id == realm => {
                if selected_sessions
                    .first()
                    .is_some_and(|(_, user_id): &(String, String)| *user_id != session.user_id)
                {
                    return Err(invalid_logout_subject());
                }
                selected_sessions.push((session_id, session.user_id));
            }
            Ok(_) => {}
            Err(err) => {
                return Err((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "saml_logout_lookup_failed",
                        "message": err.to_string(),
                    })),
                )
                    .into_response());
            }
        }
    }
    Ok(selected_sessions)
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
async fn verify_slo_subject<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    realm_config: &RealmConfig,
    realm: &str,
    realm_id: &qid_core::tenant::RealmId,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    if req.name_id_format.as_deref() == Some(crate::PERSISTENT_NAME_ID_FORMAT) {
        verify_slo_persistent_subject(realm_config, sp, name_id, selected_sessions)
    } else {
        verify_slo_user_subject(state, req, realm, realm_id, name_id, selected_sessions).await
    }
}

#[allow(clippy::result_large_err)]
fn verify_slo_persistent_subject(
    realm_config: &RealmConfig,
    sp: &SamlServiceProviderMetadata,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    // Every selected session belongs to one subject; its pairwise value
    // must equal the supplied NameID, compared without early exit.
    let Some((_, user_id)) = selected_sessions.first() else {
        return Err(invalid_logout_subject());
    };
    let expected = match persistent_name_id_value(
        &realm_config.issuer,
        user_id,
        &sp.entity_id,
        realm_config.pairwise_subject_secret.as_ref(),
    ) {
        Ok(expected) => expected,
        Err(err) => return Err(saml_config_error(&err.to_string())),
    };
    if !qid_core::util::constant_time_eq(name_id.as_bytes(), expected.as_bytes()) {
        return Err(invalid_logout_subject());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn verify_slo_user_subject<R: Repository>(
    state: &SharedState<R>,
    req: &SamlLogoutRequest,
    realm: &str,
    realm_id: &qid_core::tenant::RealmId,
    name_id: &str,
    selected_sessions: &[(String, String)],
) -> Result<(), Response> {
    // Email NameIDs carry email; unformatted NameIDs carry the user id.
    let user = match req.name_id_format.as_deref() {
        Some(EMAIL_NAME_ID_FORMAT) => state.repo.get_user_by_email(realm_id, name_id).await,
        None => state.repo.get_user_by_id_in_realm(realm_id, name_id).await,
        Some(_) => return Err(invalid_logout_subject()),
    };
    let user = match user {
        Ok(Some(user)) if user.realm_id == realm => user,
        Ok(_) => return Err(invalid_logout_subject()),
        Err(err) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_logout_lookup_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response());
        }
    };
    if selected_sessions
        .iter()
        .any(|(_, user_id)| *user_id != user.id)
    {
        return Err(invalid_logout_subject());
    }
    Ok(())
}

fn revoked_session_ids(selected_sessions: Vec<(String, String)>) -> Vec<String> {
    selected_sessions
        .into_iter()
        .map(|(session_id, _)| session_id)
        .collect()
}

#[allow(clippy::result_large_err)]
async fn revoke_slo_sessions<R: Repository>(
    state: &SharedState<R>,
    revoked_sessions: &[String],
    realm: &str,
) -> Result<(), Response> {
    for session_id in revoked_sessions {
        if let Err(err) = revoke_logout_session(state.repo.as_ref(), session_id, realm).await {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "saml_logout_failed",
                    "message": err.to_string(),
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

fn build_slo_sp_response(
    req: &SamlLogoutRequest,
    sp: &SamlServiceProviderMetadata,
    realm_config: &RealmConfig,
) -> Option<Response> {
    let slo_url = sp.slo_url.as_ref()?;
    let issued = match build_saml_logout_response(
        &realm_config.issuer,
        slo_url,
        &req.id,
        qid_core::util::now_seconds(),
    ) {
        Ok(issued) => issued,
        Err(err) => {
            return Some(
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "saml_logout_response_failed",
                        "message": err.to_string(),
                    })),
                )
                    .into_response(),
            );
        }
    };
    let post_response =
        build_saml_logout_post_response(&issued, slo_url, req.relay_state.as_deref());
    Some(
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            post_response.html,
        )
            .into_response(),
    )
}

fn slo_received_response(req: &SamlLogoutRequest, revoked_sessions: Vec<String>) -> Response {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "result": "logout_received",
            "request_id": req.id,
            "issuer": req.issuer,
            "name_id": req.name_id,
            "revoked_sessions": revoked_sessions,
            "response": "no_sp_slo_url",
        })),
    )
        .into_response()
}
