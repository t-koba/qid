use super::*;

pub(super) async fn require_ssf_stream_admin<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> QidResult<()> {
    let decoded_access = ssf_admin_access_token(state, realm, headers, method, path).await?;
    let admin_id = &decoded_access.user_id;
    let admin = state
        .repo
        .get_admin_by_id(admin_id)
        .await?
        .ok_or_else(|| unauthorized("SSF stream management admin was not found"))?;
    let elevation = ssf_admin_elevation(state, headers, &admin).await?;
    let realm_tenant = state
        .repo
        .get_realm_tenant(&qid_core::tenant::RealmId(realm.id.clone()))
        .await?
        .or_else(|| realm.tenant_id.clone())
        .ok_or_else(|| unauthorized("SSF stream management realm tenant binding was not found"))?;
    if realm_tenant != admin.tenant_id {
        return Err(unauthorized(
            "SSF stream management admin tenant does not match realm tenant",
        ));
    }
    let security = &state.config.admin.security;
    let now = util::now_seconds();
    if elevation.elevation_expires_at <= now {
        return Err(unauthorized("SSF stream management elevation has expired"));
    }
    if elevation.elevation_expires_at.saturating_sub(now) > security.max_elevation_seconds {
        return Err(unauthorized(
            "SSF stream management elevation lifetime exceeds configured maximum",
        ));
    }
    if security.require_step_up {
        let acr_ok = elevation.acr.as_deref() == Some(security.required_acr.as_str());
        let amr_ok = elevation.amr.iter().any(|method| {
            security
                .required_amr
                .iter()
                .any(|required| required == method)
        });
        if !acr_ok || !amr_ok {
            return Err(unauthorized("SSF stream management requires admin step-up"));
        }
    }
    if !admin.roles.iter().any(|role| {
        matches!(
            role.as_str(),
            "security.admin" | "platform.admin" | "platform.security.admin"
        )
    }) {
        return Err(unauthorized(
            "SSF stream management requires a security admin role",
        ));
    }
    Ok(())
}
async fn ssf_admin_access_token<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> QidResult<qid_oauth::endpoints::DecodedAccessToken> {
    let token = qid_oauth::endpoints::extract_bearer_token(headers)?;
    let decoded_access = decode_access_token(state, token).await.map_err(|error| {
        unauthorized(format!(
            "invalid SSF stream management access token: {error}"
        ))
    })?;
    if decoded_access.realm_id != realm.id {
        return Err(unauthorized(
            "SSF stream management token realm does not match request",
        ));
    }
    let htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        path
    );
    qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        method,
        &htu,
        token,
        &decoded_access,
    )?;
    if !decoded_access.aud.iter().any(|aud| aud == "qid-ssf-admin") {
        return Err(unauthorized(
            "SSF stream management token audience is not allowed",
        ));
    }
    if !decoded_access
        .scope
        .split_whitespace()
        .any(|scope| matches!(scope, "ssf.manage" | "ssf.admin"))
    {
        return Err(unauthorized(
            "SSF stream management token requires ssf.manage scope",
        ));
    }
    let claims = state
        .signer
        .decode_signature_only(token)
        .map_err(|error| {
            unauthorized(format!(
                "invalid SSF stream management token claims: {error}"
            ))
        })?
        .claims;
    if claims.iss.as_deref() != Some(realm.issuer.as_str()) {
        return Err(unauthorized(
            "SSF stream management token issuer does not match realm",
        ));
    }
    if let Some(realm_id) = claims
        .extra
        .get("realm_id")
        .and_then(|value| value.as_str())
        && realm_id != realm.id
    {
        return Err(unauthorized(
            "SSF stream management token realm does not match request",
        ));
    }
    if claims
        .sub
        .as_deref()
        .is_none_or(|subject| subject.trim().is_empty())
    {
        return Err(unauthorized(
            "SSF stream management token subject is required",
        ));
    }
    let admin_id = &decoded_access.user_id;
    if claims.sub.as_deref() != Some(admin_id.as_str()) {
        return Err(unauthorized(
            "SSF stream management token subject does not match token record",
        ));
    }
    Ok(decoded_access)
}

async fn ssf_admin_elevation<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    admin: &qid_core::models::Admin,
) -> QidResult<qid_core::models::AdminElevation> {
    let elevation_id = qid_http::sole_header_value(headers, ADMIN_SESSION_ID_HEADER)
        .map_err(|_| unauthorized("SSF stream management requires one admin elevation session"))?
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| unauthorized("SSF stream management requires admin elevation session"))?;
    let elevation = state
        .repo
        .get_admin_elevation(elevation_id)
        .await?
        .ok_or_else(|| unauthorized("SSF stream management elevation was not found"))?;
    let invalid_source = || unauthorized("SSF stream management source session is invalid");
    let source_id = elevation
        .source_session_id
        .as_deref()
        .filter(|id| !id.trim().is_empty())
        .ok_or_else(invalid_source)?;
    let source = state
        .repo
        .get_session(source_id)
        .await?
        .ok_or_else(invalid_source)?;
    let user = state
        .repo
        .get_user_by_id(&source.user_id)
        .await?
        .ok_or_else(invalid_source)?;
    let source_tenant = state
        .repo
        .get_realm_tenant(&qid_core::tenant::RealmId(source.realm_id.clone()))
        .await?
        .or_else(|| {
            state
                .config
                .realms
                .iter()
                .find(|realm| realm.id == source.realm_id)
                .and_then(|realm| realm.tenant_id.clone())
        });
    if elevation.id != elevation_id
        || !elevation.source_session_is_valid(
            admin,
            &source,
            &user,
            source_tenant.as_deref(),
            util::now_seconds(),
        )
    {
        return Err(invalid_source());
    }
    Ok(elevation)
}
