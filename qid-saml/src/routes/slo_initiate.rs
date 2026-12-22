use super::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(super) struct SloInitiateQuery {
    #[serde(default)]
    redirect_uri: Option<String>,
}

pub(super) async fn slo_initiate<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Query(query): Query<SloInitiateQuery>,
) -> Response {
    let realm_config = match slo_realm_config(&state, &realm) {
        Ok(realm_config) => realm_config,
        Err(response) => return response,
    };
    if let Err(response) = require_saml_enabled(realm_config) {
        return response;
    }
    let runtime_realm = match slo_runtime_realm(&state, &realm) {
        Ok(runtime_realm) => runtime_realm,
        Err(response) => return response,
    };
    let session_id = match slo_session_cookie_id(&headers, runtime_realm) {
        Ok(session_id) => session_id,
        Err(response) => return response,
    };
    if let Err(response) =
        validate_slo_redirect_uri(state.repo.as_ref(), &realm, query.redirect_uri.as_deref()).await
    {
        return response;
    }
    let session = match slo_session(state.repo.as_ref(), &session_id, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    if let Err(response) = revoke_slo_session(state.repo.as_ref(), &session.id, &realm).await {
        return response;
    }
    if let Some(response) = slo_requested_redirect(query.redirect_uri.as_deref()) {
        return response;
    }
    if let Some(response) = slo_sp_redirect(realm_config) {
        return response;
    }
    slo_logged_out_response(session)
}

/// Finds the configured realm for a SAML SLO initiation, or the 404 response.
#[allow(clippy::result_large_err)]
fn slo_realm_config<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    Ok(realm_config)
}

/// Rejects SLO initiation in a realm where SAML is disabled.
#[allow(clippy::result_large_err)]
fn require_saml_enabled(realm_config: &RealmConfig) -> Result<(), Response> {
    if !realm_config.protocols.saml.enabled {
        return Err((StatusCode::NOT_FOUND, "saml disabled").into_response());
    }
    Ok(())
}

/// Resolves the runtime realm, or the 404 response.
#[allow(clippy::result_large_err)]
fn slo_runtime_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RuntimeRealm, Response> {
    let Some(runtime_realm) = state.realm(realm) else {
        return Err((StatusCode::NOT_FOUND, "realm not found").into_response());
    };
    Ok(runtime_realm)
}

/// Reads the browser session cookie, or the 401 response when it is absent.
#[allow(clippy::result_large_err)]
fn slo_session_cookie_id(
    headers: &HeaderMap,
    runtime_realm: &RuntimeRealm,
) -> Result<String, Response> {
    match extract_cookie(headers, &runtime_realm.browser_session.cookie_name) {
        Some(cookie_session_id) => Ok(cookie_session_id),
        None => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_logout_required",
                "message": "SAML SLO initiation requires an authenticated browser session",
            })),
        )
            .into_response()),
    }
}

/// Checks a requested post logout redirect_uri against the realm's registered clients.
async fn validate_slo_redirect_uri<R: Repository>(
    repo: &R,
    realm: &str,
    redirect_uri: Option<&str>,
) -> Result<(), Response> {
    let Some(redirect_uri) = redirect_uri else {
        return Ok(());
    };
    match repo.list_clients(&realm.to_owned().into()).await {
        Ok(clients)
            if clients.iter().any(|client| {
                client
                    .post_logout_redirect_uris
                    .iter()
                    .any(|registered| registered == redirect_uri)
            }) =>
        {
            Ok(())
        }
        Ok(_) => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_redirect_uri",
                "message": "post logout redirect_uri is not registered",
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_client_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

/// Loads an unrevoked, unexpired session belonging to the realm, or the 401/500 response.
async fn slo_session<R: SessionRepository>(
    repo: &R,
    session_id: &str,
    realm: &str,
) -> Result<Session, Response> {
    match repo.get_session(session_id).await {
        Ok(Some(session))
            if session.realm_id == realm
                && !session.revoked
                && session.idle_expires_at > qid_core::util::now_seconds()
                && session.absolute_expires_at > qid_core::util::now_seconds() =>
        {
            Ok(session)
        }
        Ok(_) => Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "saml_logout_required",
                "message": "session is invalid or expired",
            })),
        )
            .into_response()),
        Err(err) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_session_lookup_failed",
                "message": err.to_string(),
            })),
        )
            .into_response()),
    }
}

/// Revokes the SLO session, or returns the 500 response on failure.
async fn revoke_slo_session<R: SessionRepository>(
    repo: &R,
    session_id: &str,
    realm: &str,
) -> Result<(), Response> {
    if let Err(err) = revoke_logout_session(repo, session_id, realm).await {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "saml_logout_failed",
                "message": err.to_string(),
            })),
        )
            .into_response());
    }
    Ok(())
}

/// Redirects to the caller's redirect_uri when one was supplied.
fn slo_requested_redirect(redirect_uri: Option<&str>) -> Option<Response> {
    redirect_uri.map(|redirect_uri| Redirect::to(redirect_uri).into_response())
}

/// Redirects to the first service provider SLO URL, when one is configured.
fn slo_sp_redirect(realm_config: &RealmConfig) -> Option<Response> {
    let slo_sp = realm_config
        .protocols
        .saml
        .service_providers
        .iter()
        .find(|sp| sp.slo_url.is_some());
    if let Some(sp) = slo_sp
        && let Some(slo_url) = &sp.slo_url
    {
        return Some(Redirect::to(slo_url).into_response());
    }
    None
}

/// Reports the completed logout.
fn slo_logged_out_response(session: Session) -> Response {
    Json(serde_json::json!({
        "result": "logged_out",
        "session_id": session.id,
        "user_id": session.user_id,
    }))
    .into_response()
}

pub(super) async fn artifact_resolve<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let Some(realm_config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !realm_config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }
    let body_str = match std::str::from_utf8(&body) {
        Ok(s) => s,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_utf8",
                    "message": "SOAP request body must be valid UTF-8"
                })),
            )
                .into_response();
        }
    };
    // Destination (when present) must match this external endpoint URL, never Host.
    let expected_destination = format!(
        "{}/saml/{}/artifact",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm)
    );
    let (resolve, sp) = match crate::artifact::authenticate_artifact_resolve(
        body_str,
        &realm_config.protocols.saml.service_providers,
        &expected_destination,
    ) {
        Ok(request) => request,
        Err(_) => {
            // Never reflect unverified IDs or return stored data on auth failure.
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
                artifact_error_soap(
                    "",
                    &realm_config.issuer,
                    "SAML ArtifactResolve request denied".into(),
                ),
            )
                .into_response();
        }
    };
    let saml_response = match crate::artifact::resolve_artifact(
        &resolve.artifact,
        &realm,
        &sp.entity_id,
        &realm_config.issuer,
    ) {
        Ok(response) => response,
        Err(e) => {
            let error_xml = artifact_error_soap(&resolve.id, &realm_config.issuer, e.to_string());
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
                error_xml,
            )
                .into_response();
        }
    };
    let soap =
        crate::artifact::build_artifact_response(&resolve.id, &realm_config.issuer, &saml_response);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        soap,
    )
        .into_response()
}

pub(super) async fn attribute_query<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    use crate::attribute_query::{
        attribute_query_error_soap, authenticate_attribute_query, build_attribute_query_response,
    };
    let Some(config) = state.config.realms.iter().find(|r| r.id == realm) else {
        return (StatusCode::NOT_FOUND, "realm not found").into_response();
    };
    if !config.protocols.saml.enabled {
        return (StatusCode::NOT_FOUND, "saml disabled").into_response();
    }
    // Errors are deliberately constant: no parser/storage detail or request
    // values (including IDs and subjects) are reflected on failure.
    let error = |http_status, code: &str, message| {
        (
            http_status,
            [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
            attribute_query_error_soap(
                "unknown",
                &config.issuer,
                &format!("urn:oasis:names:tc:SAML:2.0:status:{code}"),
                message,
            ),
        )
            .into_response()
    };
    let denied = || error(StatusCode::FORBIDDEN, "RequestDenied", "request denied");
    let authenticated = std::str::from_utf8(&body).ok().and_then(|xml| {
        authenticate_attribute_query(xml, &config.protocols.saml.service_providers).ok()
    });
    let Some((query, sp)) = authenticated else {
        return denied();
    };
    let realm_id = qid_core::tenant::RealmId(realm.clone());
    // Preserve lookup normalization while returning the exact verified NameID.
    let subject_lookup = query.name_id.trim();
    let user = if query.name_id_format.as_deref() == Some(PERSISTENT_NAME_ID_FORMAT) {
        // A persistent value cannot name a user by itself. Only the reverse
        // binding written at SSO can, and every check below fails closed with
        // the same constant denial: no value, realm, SP or subject is reflected.
        let Some(secret) = config.pairwise_subject_secret.as_ref().filter(|secret| {
            secret.as_bytes().len() >= qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
        }) else {
            return denied();
        };
        let lookup_key = persistent_lookup_key(&realm, &sp.entity_id, subject_lookup);
        let now = qid_core::util::now_seconds();
        let binding = match state
            .repo
            .get_saml_persistent_name_id(&realm_id, &sp.entity_id, &lookup_key, now)
            .await
        {
            Ok(Some(binding)) => binding,
            _ => return denied(),
        };
        let fingerprint = pairwise_secret_fingerprint(secret);
        if !qid_core::util::constant_time_eq(binding.name_id.as_bytes(), subject_lookup.as_bytes())
            || !qid_core::util::constant_time_eq(
                binding.pairwise_secret_fingerprint.as_bytes(),
                fingerprint.as_bytes(),
            )
            || binding.realm_id != realm
            || binding.sp_entity_id != sp.entity_id
            || binding.expires_at <= now
        {
            return denied();
        }
        let session = match state.repo.get_session(&binding.session_id).await {
            Ok(Some(session)) => session,
            _ => return denied(),
        };
        if session.realm_id != realm
            || session.user_id != binding.user_id
            || !session.is_active(now)
        {
            return denied();
        }
        match state
            .repo
            .get_user_by_id_in_realm(&realm_id, &binding.user_id)
            .await
        {
            Ok(Some(user)) if user.realm_id == realm => Ok(Some(user)),
            _ => return denied(),
        }
    } else if query.name_id_format.as_deref() == Some(EMAIL_NAME_ID_FORMAT) {
        state
            .repo
            .get_user_by_email(&realm_id, subject_lookup)
            .await
    } else {
        state
            .repo
            .get_user_by_id_in_realm(&realm_id, subject_lookup)
            .await
    };
    let user = match user {
        Ok(Some(user)) => user,
        Ok(None) => return error(StatusCode::OK, "UnknownPrincipal", "user not found"),
        Err(_) => {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Responder",
                "query failed",
            );
        }
    };
    // Preserve AttributeQuery's existing release policy (empty means all of
    // its supported attributes); this does not change SSO release semantics.
    let allowed = |name: &str| {
        sp.attribute_release_policy.is_empty()
            || sp.attribute_release_policy.iter().any(|item| item == name)
    };
    let mut attributes_xml = String::new();
    for (name, value) in [
        ("email", user.email.as_deref()),
        ("displayName", user.display_name.as_deref()),
    ] {
        if let Some(value) = value
            && allowed(name)
        {
            attributes_xml.push_str(&format!(
                r#"<saml:Attribute Name="{}"><saml:AttributeValue>{}</saml:AttributeValue></saml:Attribute>"#,
                crate::xml::xml_escape(name), crate::xml::xml_escape(value)));
        }
    }
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/xml; charset=utf-8")],
        build_attribute_query_response(
            &query.id,
            &config.issuer,
            &query.name_id,
            query.name_id_format.as_deref(),
            &attributes_xml,
        ),
    )
        .into_response()
}

pub(super) fn artifact_error_soap(
    in_response_to: &str,
    issuer: &str,
    error_message: String,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <samlp:ArtifactResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
        xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
        ID="_{}" Version="2.0"
        IssueInstant="{}"
        InResponseTo="{}">
      <saml:Issuer>{}</saml:Issuer>
      <samlp:Status>
        <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/>
        <samlp:StatusMessage>{}</samlp:StatusMessage>
      </samlp:Status>
    </samlp:ArtifactResponse>
  </soap:Body>
</soap:Envelope>"#,
        ulid::Ulid::new(),
        crate::artifact::iso_now_utc(),
        crate::xml::xml_escape_preserving_whitespace(in_response_to),
        crate::xml::xml_escape_preserving_whitespace(issuer),
        crate::xml::xml_escape_preserving_whitespace(&error_message),
    )
}
