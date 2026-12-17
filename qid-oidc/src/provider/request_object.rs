//! OIDC signed authorization request-object validation.

use super::*;
use qid_crypto::{Jwk, jwk::matching_jwk_candidates, jwt::verify_jwt_signature_with_jwk};

pub(super) async fn merge_request_object<R: Repository>(
    state: &SharedState<R>,
    merged: &mut AuthorizeParameters,
    request_object: &str,
    known_client: Option<&Client>,
) -> QidResult<Client> {
    qid_core::jwt::check_jwt_header(request_object)
        .map_err(|e| unauthorized(format!("invalid request object header: {e}")))?;
    let header = jsonwebtoken::decode_header(request_object)
        .map_err(|e| unauthorized(format!("invalid request object header: {e}")))?;
    let alg_name = match header.alg {
        jsonwebtoken::Algorithm::HS256 => "HS256",
        jsonwebtoken::Algorithm::HS384 => "HS384",
        jsonwebtoken::Algorithm::HS512 => "HS512",
        jsonwebtoken::Algorithm::RS256 => "RS256",
        jsonwebtoken::Algorithm::RS384 => "RS384",
        jsonwebtoken::Algorithm::RS512 => "RS512",
        jsonwebtoken::Algorithm::ES256 => "ES256",
        jsonwebtoken::Algorithm::ES384 => "ES384",
        jsonwebtoken::Algorithm::PS256 => "PS256",
        jsonwebtoken::Algorithm::PS384 => "PS384",
        jsonwebtoken::Algorithm::PS512 => "PS512",
        jsonwebtoken::Algorithm::EdDSA => "EdDSA",
    };
    let payload = parse_request_object_payload(request_object)?;
    // The request object names the client that signed it. A request that
    // already resolved its client resolves no further.
    let identity = request_object_string(&payload, "client_id")
        .or_else(|| request_object_string(&payload, "sub"))
        .or_else(|| request_object_string(&payload, "iss"));
    let client = match known_client {
        Some(client) if identity.as_deref() == Some(client.client_id.as_str()) => client.clone(),
        _ => find_request_object_client(state, &payload).await?,
    };
    enforce_allowed_request_object_alg(state, &client.realm_id, alg_name)?;
    verify_request_object_signature(request_object, &header, &client, alg_name)?;
    validate_request_object_audience(state, &client.realm_id, &payload)?;
    validate_request_object_registered_claims(&payload, &client.client_id)?;
    validate_request_object_time(&payload)?;
    if let Some(client_id) = request_object_string(&payload, "client_id")
        .or_else(|| request_object_string(&payload, "sub"))
        .or_else(|| request_object_string(&payload, "iss"))
    {
        merge_authorize_param(&mut merged.client_id, Some(client_id), "client_id")?;
    }
    merge_authorize_param(
        &mut merged.response_type,
        request_object_string(&payload, "response_type"),
        "response_type",
    )?;
    merge_authorize_param(
        &mut merged.redirect_uri,
        request_object_string(&payload, "redirect_uri"),
        "redirect_uri",
    )?;
    merge_optional_authorize_param(
        &mut merged.scope,
        request_object_string(&payload, "scope"),
        "scope",
    )?;
    merge_optional_authorize_param(
        &mut merged.state,
        request_object_string(&payload, "state"),
        "state",
    )?;
    merge_optional_authorize_param(
        &mut merged.response_mode,
        request_object_string(&payload, "response_mode"),
        "response_mode",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge,
        request_object_string(&payload, "code_challenge"),
        "code_challenge",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge_method,
        request_object_string(&payload, "code_challenge_method"),
        "code_challenge_method",
    )?;
    merge_optional_authorize_param(
        &mut merged.resource,
        request_object_string(&payload, "resource"),
        "resource",
    )?;
    merge_optional_json_authorize_param(
        &mut merged.authorization_details,
        payload.get("authorization_details").cloned(),
        "authorization_details",
    )?;
    merge_optional_authorize_param(
        &mut merged.nonce,
        request_object_string(&payload, "nonce"),
        "nonce",
    )?;
    merge_optional_authorize_param(
        &mut merged.prompt,
        request_object_string(&payload, "prompt"),
        "prompt",
    )?;
    merge_max_age_param(
        &mut merged.max_age,
        payload.get("max_age").and_then(|v| v.as_u64()),
    )?;
    merge_optional_authorize_param(
        &mut merged.acr_values,
        request_object_string(&payload, "acr_values"),
        "acr_values",
    )?;
    merge_claims_param(
        &mut merged.claims,
        payload.get("claims").map(|value| value.to_string()),
    )?;
    let request_dpop_jkt = match payload.get("dpop_jkt") {
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| bad_request("request object dpop_jkt must be a string"))?
                .to_string(),
        ),
        None => None,
    };
    merge_optional_authorize_param(&mut merged.dpop_jkt, request_dpop_jkt, "dpop_jkt")?;
    Ok(client)
}

fn request_object_string(claims: &serde_json::Value, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
}

pub(super) fn parse_request_object_payload(request_object: &str) -> QidResult<serde_json::Value> {
    let parts: Vec<&str> = request_object.split('.').collect();
    if parts.len() != 3 {
        return Err(unauthorized("invalid request object format"));
    }
    qid_core::jwt::decode_jwt_json_part(parts[1]).map_err(|e| {
        unauthorized(e.into_message(
            "invalid request object payload encoding",
            "invalid request object payload",
        ))
    })
}

async fn find_request_object_client<R: Repository>(
    state: &SharedState<R>,
    claims: &serde_json::Value,
) -> QidResult<Client> {
    let client_id = request_object_string(claims, "client_id")
        .or_else(|| request_object_string(claims, "sub"))
        .or_else(|| request_object_string(claims, "iss"))
        .ok_or_else(|| unauthorized("request object missing client identity"))?;
    let candidates = state
        .repo
        .find_clients_by_client_id(&configured_realm_ids(state), &client_id)
        .await?;
    let mut matching_audience: Vec<Client> = candidates
        .iter()
        .filter(|client| request_object_audience_matches_realm(state, &client.realm_id, claims))
        .cloned()
        .collect();
    if matching_audience.len() == 1 {
        return Ok(matching_audience.remove(0));
    }
    if candidates.len() == 1 && matching_audience.is_empty() {
        tracing::warn!(client_id = %client_id, "request object audience mismatch");
        return Err(unauthorized("invalid request object"));
    }
    if candidates.is_empty() {
        tracing::warn!(client_id = %client_id, "request object client is not registered");
        return Err(unauthorized("invalid request object"));
    }
    tracing::warn!(client_id = %client_id, "request object client realm is ambiguous");
    Err(unauthorized("invalid request object"))
}

fn verify_request_object_signature(
    request_object: &str,
    header: &jsonwebtoken::Header,
    client: &Client,
    alg: &str,
) -> QidResult<()> {
    let kid = header.kid.as_deref();
    let keys = client
        .jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| unauthorized("request object client jwks is missing keys"))?;
    if keys.is_empty() {
        return Err(unauthorized("request object client jwks has no keys"));
    }
    let candidates = matching_jwk_candidates(keys, kid);
    if candidates.is_empty() {
        tracing::warn!(client_id = %client.client_id, kid = ?kid, "request object kid is not registered for client");
        return Err(unauthorized("invalid request object"));
    }
    let mut last_error = None;
    for candidate in candidates {
        let mut jwk_value = candidate.clone();
        if let Some(object) = jwk_value.as_object_mut() {
            object
                .entry("kid".to_string())
                .or_insert_with(|| serde_json::Value::String(String::new()));
        }
        let jwk: Jwk = match serde_json::from_value(jwk_value) {
            Ok(jwk) => jwk,
            Err(err) => {
                last_error = Some(format!("registered request object JWK is invalid: {err}"));
                continue;
            }
        };
        if jwk.alg.as_deref().is_some_and(|jwk_alg| jwk_alg != alg) {
            last_error =
                Some("registered request object JWK alg does not match JWT alg".to_string());
            continue;
        }
        match verify_jwt_signature_with_jwk(request_object, &jwk, alg) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err.message().to_string()),
        }
    }
    Err(unauthorized(format!(
        "request object signature verification failed: {}",
        last_error.unwrap_or_else(|| "no usable client key".to_string())
    )))
}

fn validate_request_object_registered_claims(
    claims: &serde_json::Value,
    client_id: &str,
) -> QidResult<()> {
    for claim in ["client_id", "iss", "sub"] {
        if let Some(value) = request_object_string(claims, claim)
            && value != client_id
        {
            return Err(unauthorized(format!("request object {claim} mismatch")));
        }
    }
    Ok(())
}

fn validate_request_object_time(claims: &serde_json::Value) -> QidResult<()> {
    let now = qid_core::util::now_seconds();
    if let Some(exp) = claims.get("exp").and_then(|value| value.as_u64())
        && exp <= now
    {
        return Err(unauthorized("request object expired"));
    }
    if let Some(nbf) = claims.get("nbf").and_then(|value| value.as_u64())
        && nbf > now
    {
        return Err(unauthorized("request object is not yet valid"));
    }
    Ok(())
}

/// Whether the client's own realm requires a signed request object.
///
/// The requirement is a realm's own setting, so it is read from the realm
/// of the client the request resolved to. A request that names no client
/// names no realm, so it carries no requirement.
pub(super) fn realm_requires_signed_request_object<R: Repository>(
    state: &SharedState<R>,
    client: Option<&Client>,
) -> bool {
    client.is_some_and(|client| {
        state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == client.realm_id)
            .is_some_and(|realm| {
                realm.protocols.oidc.enabled
                    && realm
                        .protocols
                        .oidc
                        .authorization_code
                        .require_signed_request_object
            })
    })
}

/// Whether the client's own realm requires a pushed authorization request.
///
/// The requirement is a realm's own setting, so the realm is resolved
/// through the client-resolution contract rather than searched for across
/// the realms: a realm that requires a pushed authorization request does
/// not impose it on the clients of another realm. A client that sets the
/// RFC 9126 `require_pushed_authorization_requests` metadata requires a
/// pushed request for itself regardless of this setting.
pub(super) fn realm_requires_pushed_authorization_request<R: Repository>(
    state: &SharedState<R>,
    client: Option<&Client>,
) -> bool {
    client.is_some_and(|client| {
        state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == client.realm_id)
            .is_some_and(|realm| realm.protocols.oauth.require_pushed_authorization_requests)
    })
}

fn validate_request_object_audience<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    claims: &serde_json::Value,
) -> QidResult<()> {
    if request_object_audience_matches_realm(state, realm_id, claims) {
        return Ok(());
    }
    tracing::warn!(realm = %realm_id, "request object audience mismatch");
    Err(unauthorized("invalid request object"))
}

fn request_object_audience_matches_realm<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    claims: &serde_json::Value,
) -> bool {
    let Some(realm) = state.plan.realms.iter().find(|realm| realm.id == realm_id) else {
        return false;
    };
    let issuer = realm.issuer.as_str();
    let authorize_endpoint = format!("{}{}", issuer.trim_end_matches('/'), state.paths.authorize);
    match claims.get("aud") {
        Some(serde_json::Value::String(aud)) => aud == issuer || aud == &authorize_endpoint,
        Some(serde_json::Value::Array(values)) => values.iter().any(|aud| {
            aud.as_str()
                .is_some_and(|aud| aud == issuer || aud == authorize_endpoint)
        }),
        _ => false,
    }
}

fn enforce_allowed_request_object_alg<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    alg: &str,
) -> QidResult<()> {
    let allowed: Vec<String> = state
        .config
        .realms
        .iter()
        .filter(|realm| realm.id == realm_id)
        .flat_map(|realm| {
            realm
                .protocols
                .oidc
                .authorization_code
                .request_object_signing_alg_values
                .clone()
        })
        .collect();
    if allowed.iter().any(|value| value == alg) {
        Ok(())
    } else {
        Err(unauthorized(format!(
            "request object signing algorithm '{alg}' is not allowed"
        )))
    }
}
