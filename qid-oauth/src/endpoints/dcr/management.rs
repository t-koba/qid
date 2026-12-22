use super::admission::*;
use super::registration::*;
use super::*;

/// Ties a registration access token to the internal record it was issued for.
///
/// A public `client_id` can be registered again after its client is deleted; the
/// record id cannot, so management requests must present a token from the
/// registration that currently holds the id.
pub(super) const DCR_CLIENT_RECORD_ID_CLAIM: &str = "client_record_id";

/// A management request for a public id that no longer resolves is
/// unauthenticated, whether the id was absent or ambiguous.
pub(super) const DCR_MANAGEMENT_CLIENT_UNAUTHORIZED: &str =
    "DCR management client authentication failed";

pub(super) fn sign_dcr_registration_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: &str,
    client_record_id: &str,
    registration_client_uri: &str,
) -> QidResult<String> {
    let now = qid_core::util::now_seconds();
    let exp = now
        .checked_add(
            state
                .config
                .server
                .dcr_registration_access_token_ttl_seconds,
        )
        .ok_or_else(|| QidError::Internal {
            message: "DCR registration access token expiry is out of range".to_string(),
        })?;
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        DCR_CLIENT_RECORD_ID_CLAIM.to_string(),
        serde_json::Value::String(client_record_id.to_string()),
    );
    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: Some(client_id.to_string()),
        aud: Some(Audience::single(registration_client_uri.to_string())),
        exp: Some(exp as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(format!("rat_{}", ulid::Ulid::new())),
        extra,
    };
    state.signer.sign(&claims).map_err(|e| QidError::Crypto {
        message: format!("failed to sign DCR registration access token: {e}"),
    })
}

/// Both registered redirect URIs and post-logout return URIs become browser
/// navigation targets, so registration applies one shared syntax policy to both.
/// The checked URL is returned so callers can apply policy without reparsing.
pub(super) fn validate_registered_redirect_uri(uri: &str, field: &str) -> QidResult<url::Url> {
    match qid_core::oauth::validate_redirect_uri_url(uri) {
        Ok(parsed) => Ok(parsed),
        Err(qid_core::oauth::RedirectUriError::Wildcard) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must not contain wildcards"),
        }),
        Err(qid_core::oauth::RedirectUriError::InvalidUrl(_)) => Err(QidError::BadRequest {
            message: format!("{field} {uri} is not a valid URL"),
        }),
        Err(qid_core::oauth::RedirectUriError::Fragment) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must not contain a fragment"),
        }),
        Err(qid_core::oauth::RedirectUriError::InsecureScheme) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must use https except loopback http"),
        }),
    }
}

pub(super) fn validate_pairwise_membership<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
) -> QidResult<()> {
    let realm = crate::endpoints::token::oauth_realm_config(state, &client.realm_id)?;
    crate::endpoints::trusted_pairwise_sector(realm, client)
        .map(|_| ())
        .map_err(|reason| QidError::BadRequest {
            message: reason.to_string(),
        })
}

/// OIDC Core §8.1 requires a sector URI for pairwise clients with redirect
/// URIs on several hosts. qid only checks local syntax: it never fetches the
/// sector document, so no redirect-URI inclusion or host control is claimed.
pub(super) fn validate_sector_identifier_uri(uri: &str) -> QidResult<()> {
    let parsed = url::Url::parse(uri).map_err(|_| QidError::BadRequest {
        message: "sector_identifier_uri is not a valid URL".to_string(),
    })?;
    if parsed.scheme() != "https" {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri must use https".to_string(),
        });
    }
    if parsed.host().is_none() {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri must have a host".to_string(),
        });
    }
    Ok(())
}

pub(super) fn validate_dynamic_client_metadata(
    req: &DynamicClientRegistrationRequest,
) -> QidResult<DynamicClientMetadata> {
    if req.introspection_signed_response_alg.is_some() {
        return Err(QidError::BadRequest {
            message: "introspection_signed_response_alg is set by realm introspection policy, not client registration".to_string(),
        });
    }
    let mut redirect_hosts = BTreeSet::new();
    for redirect_uri in &req.redirect_uris {
        redirect_hosts.insert(
            validate_registered_redirect_uri(redirect_uri, "redirect_uri")?
                .host_str()
                .unwrap_or_default()
                .to_owned(),
        );
    }
    for redirect_uri in &req.post_logout_redirect_uris {
        validate_registered_redirect_uri(redirect_uri, "post_logout_redirect_uri")?;
    }
    if let Some(uri) = req.frontchannel_logout_uri.as_deref() {
        validate_registered_redirect_uri(uri, "frontchannel_logout_uri")?;
    }
    let auth_method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "client_secret_basic".to_string());
    if !matches!(
        auth_method.as_str(),
        "none"
            | "client_secret_basic"
            | "client_secret_post"
            | "private_key_jwt"
            | "tls_client_auth"
            | "self_signed_tls_client_auth"
    ) {
        return Err(QidError::BadRequest {
            message: "unsupported token_endpoint_auth_method".to_string(),
        });
    }
    let client_type = if auth_method == "none" {
        ClientType::Public
    } else {
        ClientType::Confidential
    };
    let grant_types = if req.grant_types.is_empty() {
        vec!["authorization_code".to_string()]
    } else {
        req.grant_types.clone()
    };
    if grant_types
        .iter()
        .any(|g| g == "implicit" || g == "password")
    {
        return Err(QidError::BadRequest {
            message: "implicit and password grants are forbidden for new clients".to_string(),
        });
    }
    if client_type == ClientType::Public && grant_types.iter().any(|g| g == "client_credentials") {
        return Err(QidError::BadRequest {
            message: "public clients cannot use client_credentials".to_string(),
        });
    }
    if grant_types.iter().any(|g| !is_supported_grant_type(g)) {
        return Err(QidError::BadRequest {
            message: "unsupported grant_type".to_string(),
        });
    }
    if matches!(
        auth_method.as_str(),
        "tls_client_auth" | "self_signed_tls_client_auth"
    ) && req.mtls_certificate_thumbprints.is_empty()
    {
        return Err(QidError::BadRequest {
            message: "mTLS clients require mtls_certificate_thumbprints".to_string(),
        });
    }
    if auth_method == "private_key_jwt" {
        validate_client_jwks(&req.jwks)?;
    }
    if let Some(ref subject_type) = req.subject_type
        && subject_type != "public"
        && subject_type != "pairwise"
    {
        return Err(QidError::BadRequest {
            message: "unsupported subject_type".to_string(),
        });
    }
    if let Some(uri) = req.sector_identifier_uri.as_deref() {
        validate_sector_identifier_uri(uri)?;
    } else if req.subject_type.as_deref() == Some("pairwise") && redirect_hosts.len() > 1 {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri is required for pairwise clients with multiple redirect URI hosts".to_string(),
        });
    }
    Ok(DynamicClientMetadata {
        client_type,
        auth_method,
        grant_types,
    })
}

pub(super) fn validate_client_jwks(jwks: &serde_json::Value) -> QidResult<()> {
    let keys = jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::BadRequest {
            message: "private_key_jwt clients require jwks.keys".to_string(),
        })?;
    if keys.is_empty() {
        return Err(QidError::BadRequest {
            message: "private_key_jwt clients require at least one JWK".to_string(),
        });
    }
    for (idx, key) in keys.iter().enumerate() {
        let object = key.as_object().ok_or_else(|| QidError::BadRequest {
            message: format!("jwks.keys[{idx}] must be an object"),
        })?;
        match object.get("kty").and_then(|value| value.as_str()) {
            Some("RSA") => {
                let n_bits = object
                    .get("n")
                    .and_then(|v| v.as_str())
                    .map(rsa_modulus_bit_len)
                    .transpose()?
                    .unwrap_or(0);
                if n_bits < 2048 {
                    return Err(QidError::BadRequest {
                        message: format!(
                            "jwks.keys[{idx}] RSA key size {n_bits} is too small, minimum 2048 bits"
                        ),
                    });
                }
            }
            Some("EC") => match object.get("crv").and_then(|v| v.as_str()) {
                Some("P-256" | "P-384" | "P-521") => {}
                Some(other) => {
                    return Err(QidError::BadRequest {
                        message: format!(
                            "jwks.keys[{idx}] EC curve {other} is unsupported, minimum P-256"
                        ),
                    });
                }
                None => {
                    return Err(QidError::BadRequest {
                        message: format!("jwks.keys[{idx}] EC missing crv"),
                    });
                }
            },
            Some("OKP") => {}
            Some(other) => {
                return Err(QidError::BadRequest {
                    message: format!("jwks.keys[{idx}].kty is unsupported: {other}"),
                });
            }
            None => {
                return Err(QidError::BadRequest {
                    message: format!("jwks.keys[{idx}] missing kty"),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn rsa_modulus_bit_len(encoded: &str) -> QidResult<usize> {
    let modulus = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| QidError::BadRequest {
            message: format!("RSA JWK modulus is not valid base64url: {err}"),
        })?;
    let first_non_zero = modulus
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(modulus.len());
    let significant = &modulus[first_non_zero..];
    let Some(first) = significant.first() else {
        return Ok(0);
    };
    Ok((significant.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
}

pub(super) fn dcr_management_unauthorized() -> QidError {
    QidError::Unauthorized {
        message: DCR_MANAGEMENT_CLIENT_UNAUTHORIZED.to_string(),
    }
}

pub(super) async fn authenticate_dcr_management_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    client_id: &str,
) -> QidResult<(Client, String, String)> {
    let bearer = extract_bearer_token(headers).map_err(|_| dcr_management_unauthorized())?;
    if let Some(token) = bearer {
        let client = crate::endpoints::find_client_across_realms(state, client_id)
            .await
            .map_err(|error| match error {
                QidError::Unauthorized { .. } => dcr_management_unauthorized(),
                other => other,
            })?;
        validate_dcr_registration_access_token(state, token, client_id, &client.id)
            .map_err(|_| dcr_management_unauthorized())?;
        let issuer = state.require_realm(&client.realm_id)?.issuer.clone();
        let realm_id = client.realm_id.clone();
        return Ok((client, realm_id, issuer));
    }
    let basic = extract_basic_client_auth(headers)
        .map_err(|_| dcr_management_unauthorized())?
        .ok_or_else(dcr_management_unauthorized)?;
    if basic.client_id != client_id {
        return Err(dcr_management_unauthorized());
    }
    let client = crate::endpoints::find_client_across_realms(state, client_id)
        .await
        .map_err(|error| match error {
            QidError::Unauthorized { .. } => dcr_management_unauthorized(),
            other => other,
        })?;
    if client.client_type != ClientType::Confidential {
        return Err(dcr_management_unauthorized());
    }
    verify_client_secret(&client, Some(basic.client_secret.as_str()))
        .map_err(|_| dcr_management_unauthorized())?;
    let issuer = state.require_realm(&client.realm_id)?.issuer.clone();
    let realm_id = client.realm_id.clone();
    Ok((client, realm_id, issuer))
}

pub(super) fn extract_bearer_token(headers: &HeaderMap) -> QidResult<Option<&str>> {
    bearer_token(headers).map_err(|_| QidError::Unauthorized {
        message: "ambiguous Authorization header".to_string(),
    })
}

pub(super) fn validate_dcr_registration_access_token<R: Repository>(
    state: &SharedState<R>,
    token: &str,
    client_id: &str,
    client_record_id: &str,
) -> QidResult<()> {
    let claims = state
        .signer
        .decode_signature_only(token)
        .map_err(|e| QidError::Unauthorized {
            message: format!("invalid registration access token: {e}"),
        })?;
    let claims = claims.claims;
    if claims.sub.as_deref() != Some(client_id) {
        return Err(QidError::Unauthorized {
            message: "registration access token subject mismatch".to_string(),
        });
    }
    let expected_audience = dcr_registration_client_uri(state, client_id);
    if !claims.aud_contains(&expected_audience) {
        return Err(QidError::Unauthorized {
            message: "registration access token audience mismatch".to_string(),
        });
    }
    let now = qid_core::util::now_seconds();
    if claims.exp.is_none_or(|exp| exp as u64 <= now) {
        return Err(QidError::Unauthorized {
            message: "registration access token expired".to_string(),
        });
    }
    if claims.nbf.is_some_and(|nbf| nbf as u64 > now + 60) {
        return Err(QidError::Unauthorized {
            message: "registration access token is not yet valid".to_string(),
        });
    }
    if claims
        .extra
        .get(DCR_CLIENT_RECORD_ID_CLAIM)
        .and_then(|id| id.as_str())
        != Some(client_record_id)
    {
        return Err(QidError::Unauthorized {
            message: "registration access token client record mismatch".to_string(),
        });
    }
    Ok(())
}

/// Build the management response from the client authenticated for this request.
///
/// The public client id can be re-registered while this request is in flight;
/// metadata must come from the record the token or client secret authenticated.
pub(super) fn build_management_get_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client: Client,
) -> QidResult<DynamicClientRegistrationResponse> {
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_record_id: client.id.clone(),
            client_id: client.client_id.clone(),
            client_id_issued_at: None,
            client_secret: None,
            redirect_uris: client.redirect_uris,
            grant_types: client.grant_types,
            token_endpoint_auth_method: client.token_endpoint_auth_method,
            mtls_certificate_thumbprints: client.mtls_certificate_thumbprints,
            jwks: client.jwks,
            client_name: client.client_name,
            client_uri: client.client_uri,
            logo_uri: client.logo_uri,
            contacts: client.contacts,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
            default_max_age: client.default_max_age,
            require_auth_time: client.require_auth_time,
            sector_identifier_uri: client.sector_identifier_uri,
            subject_type: client.subject_type,
            backchannel_logout_uri: client.backchannel_logout_uri,
            frontchannel_logout_uri: client.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: client
                .backchannel_client_notification_endpoint,
            require_pushed_authorization_requests: client.require_pushed_authorization_requests,
        },
    )
}

/// Update the authenticated record by its immutable id, never by public client id.
pub(super) async fn apply_management_update<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: String,
    existing: Client,
    req: DynamicClientRegistrationRequest,
    metadata: DynamicClientMetadata,
) -> QidResult<DynamicClientRegistrationResponse> {
    let generated_secret = (metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        )
        && existing.client_secret_hash.is_none())
    .then(|| format!("secret_{}", ulid::Ulid::new()));
    let client_secret_hash = if metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        ) {
        generated_secret
            .as_deref()
            .map(qid_core::util::client_secret_hash)
            .or(existing.client_secret_hash)
    } else {
        None
    };
    let updated = Client {
        id: existing.id,
        realm_id: existing.realm_id,
        client_id: existing.client_id,
        client_type: metadata.client_type,
        token_endpoint_auth_method: metadata.auth_method.clone(),
        client_secret_hash,
        mtls_certificate_thumbprints: req.mtls_certificate_thumbprints.clone(),
        jwks: req.jwks.clone(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types: metadata.grant_types.clone(),
        client_name: req.client_name.clone(),
        client_uri: req.client_uri.clone(),
        logo_uri: req.logo_uri.clone(),
        contacts: req.contacts.clone(),
        post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        default_max_age: req.default_max_age,
        require_auth_time: req.require_auth_time,
        sector_identifier_uri: req.sector_identifier_uri.clone(),
        subject_type: req.subject_type.clone(),
        backchannel_logout_uri: req.backchannel_logout_uri.clone(),
        frontchannel_logout_uri: req.frontchannel_logout_uri.clone(),
        backchannel_client_notification_endpoint: req
            .backchannel_client_notification_endpoint
            .clone(),
        require_pushed_authorization_requests: req.require_pushed_authorization_requests,
    };
    validate_pairwise_membership(state, &updated)?;
    state
        .repo
        .update_client(&updated)
        .await
        .map_err(|error| match error {
            QidError::NotFound { .. } => QidError::Unauthorized {
                message: DCR_MANAGEMENT_CLIENT_UNAUTHORIZED.to_string(),
            },
            other => other,
        })?;
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_record_id: updated.id,
            client_id,
            client_id_issued_at: None,
            client_secret: generated_secret,
            redirect_uris: req.redirect_uris,
            grant_types: metadata.grant_types,
            token_endpoint_auth_method: metadata.auth_method,
            mtls_certificate_thumbprints: req.mtls_certificate_thumbprints,
            jwks: req.jwks,
            client_name: req.client_name,
            client_uri: req.client_uri,
            logo_uri: req.logo_uri,
            contacts: req.contacts,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            default_max_age: req.default_max_age,
            require_auth_time: req.require_auth_time,
            sector_identifier_uri: req.sector_identifier_uri,
            subject_type: req.subject_type,
            backchannel_logout_uri: req.backchannel_logout_uri,
            frontchannel_logout_uri: req.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: req.backchannel_client_notification_endpoint,
            require_pushed_authorization_requests: req.require_pushed_authorization_requests,
        },
    )
}

/// Delete the authenticated record by its immutable id, never by public client id.
pub(super) async fn delete_management_client<R: Repository>(
    state: &SharedState<R>,
    realm_id: &RealmId,
    client: &Client,
) -> QidResult<()> {
    state.repo.delete_client(realm_id, &client.id).await
}

pub async fn dynamic_client_registration_get<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let (client, realm_id, issuer) = crate::endpoints::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    match build_management_get_response(&state, &issuer, client) {
        Ok(response) => Json(response).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn dynamic_client_registration_update<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    JsonObject(req): JsonObject<DynamicClientRegistrationRequest>,
) -> Response {
    if req
        .client_id
        .as_deref()
        .is_some_and(|body_client_id| body_client_id != client_id)
    {
        return qid_http::error_response(QidError::BadRequest {
            message: "client_id in request body must match management path".to_string(),
        });
    }
    let metadata =
        crate::endpoints::error_response_or_return!(validate_dynamic_client_metadata(&req));
    let (existing, realm_id, issuer) = crate::endpoints::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    if let Some(response) = validate_callback_destinations(&state, &realm_id, &req) {
        return response;
    }
    if req.require_pushed_authorization_requests
        && !oauth_feature_enabled(&state, &realm_id, |oauth| oauth.par.enabled)
    {
        return unsupported_par_client_metadata_response();
    }
    match apply_management_update(&state, &issuer, client_id, existing, req, metadata).await {
        Ok(response) => Json(response).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn dynamic_client_registration_delete<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let (client, realm_id, _) = crate::endpoints::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    let client_realm_id = RealmId::from(realm_id);
    match delete_management_client(&state, &client_realm_id, &client).await {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(e) => qid_http::error_response(e),
    }
}
