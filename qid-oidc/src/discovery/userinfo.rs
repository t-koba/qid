use super::protected_resource::{extract_userinfo_token, userinfo_resource_metadata_url};
use super::*;

pub(super) async fn userinfo<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !userinfo_enabled(&state) {
        return qid_http::error_response(bad_request("OIDC UserInfo is disabled"));
    }
    let resource_metadata = userinfo_resource_metadata_url(&state);
    let invalid_token = |description: &str| {
        qid_http::oauth_error_response_with_bearer_and_metadata(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            description,
            resource_metadata.as_deref(),
        )
    };
    let (token, is_dpop_scheme) = match extract_userinfo_token(&headers) {
        Ok(parsed) => parsed,
        Err(_) => return invalid_token("missing bearer access token"),
    };
    let decoded = match qid_oauth::endpoints::decode_access_token(&state, token).await {
        Ok(data) => data,
        Err(_) => return invalid_token("failed to verify access token"),
    };
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == decoded.realm_id)
    else {
        return invalid_token("token realm is not configured");
    };
    let dpop_binding = decoded.cnf.as_ref().and_then(|cnf| cnf.get("jkt"));
    if is_dpop_scheme && dpop_binding.is_none() {
        return invalid_token("DPoP scheme requires a sender-constrained access token");
    }
    if !is_dpop_scheme && dpop_binding.is_some() {
        return invalid_token("sender-constrained access token requires the DPoP scheme");
    }
    if !realm.protocols.oidc.enabled || !realm.protocols.oidc.userinfo {
        return qid_http::error_response(bad_request("OIDC UserInfo is disabled for token realm"));
    }
    let htu = format!(
        "{}{}",
        state.plan.public_base_url.trim_end_matches('/'),
        state.paths.userinfo
    );
    if !userinfo_resource_eligible(&decoded, realm, &htu) {
        return invalid_token("access token is not valid for UserInfo");
    }
    if let Some(response) = enforce_userinfo_dpop(&state, &headers, &htu, token, &decoded, realm) {
        return response;
    }
    let user_id = decoded.user_id.clone();
    let sub = match qid_oauth::endpoints::userinfo_subject(
        &state,
        realm,
        &decoded.client_id,
        &user_id,
        decoded.pairwise_subject.as_deref(),
    )
    .await
    {
        Ok(subject) => subject,
        Err(_) => return invalid_token("access token client is not valid for UserInfo"),
    };

    let mut result = serde_json::Map::new();
    result.insert("sub".to_string(), serde_json::Value::String(sub));

    let scopes: Vec<&str> = decoded.scope.split(' ').collect();
    // Opt-in verified_claims for UserInfo only. The presented access token
    // stays bound to its refresh family; absence omits silently and never
    // changes the existing error behavior. Selectors and envelopes never
    // enter introspection, audit, or logs.
    if let Some(envelope) = userinfo_verified_claims(&state, realm, &decoded).await {
        result.insert("verified_claims".to_string(), envelope);
    }
    if scopes.contains(&"email")
        && let Ok(Some(user)) = state.repo.get_user_by_id(&user_id).await
        && let Some(email) = user.email
    {
        result.insert("email".to_string(), serde_json::Value::String(email));
    }
    if scopes.contains(&"profile")
        && let Ok(Some(user)) = state.repo.get_user_by_id(&user_id).await
        && let Some(name) = user.display_name
    {
        result.insert("name".to_string(), serde_json::Value::String(name));
    }

    Json(result).into_response()
}
fn userinfo_enabled<R: Repository>(state: &SharedState<R>) -> bool {
    state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oidc.enabled && realm.protocols.oidc.userinfo)
}

fn userinfo_resource_eligible(
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
    realm: &qid_core::config::RealmConfig,
    htu: &str,
) -> bool {
    let htu = htu.to_string();
    let servers = &realm.protocols.oauth.resource_servers;
    let is_userinfo = |server: &&OAuthResourceServerConfig| {
        server.audience == htu || server.resources.contains(&htu)
    };
    let mut mappings = servers.iter().filter(is_userinfo);
    let mapping = mappings.next();
    let mapping_is_unique = mappings.next().is_none();
    if !decoded.resource.is_empty() {
        mapping_is_unique
            && mapping.is_some_and(|server| {
                decoded.resource.contains(&htu) && decoded.aud.contains(&server.audience)
            })
    } else {
        // An ambiguous UserInfo mapping prevents resource-target authorization, but does not
        // revoke the ordinary OIDC client audience, which does not rely on that mapping.
        let has_userinfo_audience = mapping_is_unique
            && mapping.is_some_and(|server| decoded.aud.contains(&server.audience));
        (has_userinfo_audience || decoded.aud == [decoded.client_id.clone()])
            && decoded.aud.iter().all(|audience| {
                (audience == &decoded.client_id
                    || (mapping_is_unique
                        && mapping.is_some_and(|server| audience == &server.audience)))
                    && !servers
                        .iter()
                        .any(|server| audience == &server.audience && !is_userinfo(&server))
            })
    }
}

fn enforce_userinfo_dpop<R: Repository>(
    state: &SharedState<R>,
    headers: &axum::http::HeaderMap,
    htu: &str,
    token: &str,
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
    realm: &qid_core::config::RealmConfig,
) -> Option<Response> {
    let resource_metadata = userinfo_resource_metadata_url(state);
    let dpop_binding = decoded.cnf.as_ref().and_then(|cnf| cnf.get("jkt"));
    let invalid_token = |description: &str| {
        qid_http::oauth_error_response_with_bearer_and_metadata(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            description,
            resource_metadata.as_deref(),
        )
    };
    // RFC 9449 section 9: when the token realm requires a DPoP nonce, a
    // DPoP-bound presentation without a usable nonce answers 401 with a DPoP
    // `use_dpop_nonce` challenge and a fresh `DPoP-Nonce` instead of user claims.
    // Other validation failures keep the existing `invalid_token` response,
    // and certificate-only presentations are unchanged.
    if realm.protocols.oauth.dpop.nonce && dpop_binding.is_some() {
        let proof_token = match qid_oauth::dpop::extract_dpop_header(headers) {
            Ok(header) => match header
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(proof) => match qid_oauth::dpop::extract_dpop_jkt(proof) {
                    Ok(token) => Some(token),
                    Err(error) => return Some(invalid_token(&error.to_string())),
                },
                None => None,
            },
            Err(error) => return Some(invalid_token(&error.to_string())),
        };
        match proof_token {
            None => {
                if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
                    state,
                    headers,
                    &Method::GET,
                    htu,
                    token,
                    decoded,
                ) {
                    return Some(invalid_token(&error.to_string()));
                }
            }
            Some(proof) => {
                let required_nonce = match qid_oauth::dpop::dpop_nonce_from_proof(&proof) {
                    Ok(nonce) => nonce,
                    Err(error) => return Some(invalid_token(&error.to_string())),
                };
                match required_nonce {
                    None => {
                        let fresh = state
                            .dpop_state
                            .issue_nonce(util::now_seconds())
                            .ok();
                        return Some(qid_http::dpop_nonce_challenge_response(
                            "DPoP proof nonce is required",
                            fresh.as_deref(),
                        ));
                    }
                    Some(required) => {
                        match qid_oauth::endpoints::enforce_sender_constrained_access_token_with_nonce(
                            state,
                            headers,
                            &Method::GET,
                            htu,
                            token,
                            decoded,
                            Some(&required),
                        ) {
                            Ok(()) => {}
                            Err(qid_core::error::QidError::DpopNonce { message }) => {
                                let fresh = state
                                    .dpop_state
                                    .issue_nonce(util::now_seconds())
                                    .ok();
                                return Some(qid_http::dpop_nonce_challenge_response(
                                    &message,
                                    fresh.as_deref(),
                                ));
                            }
                            Err(error) => return Some(invalid_token(&error.to_string())),
                        }
                    }
                }
            }
        }
    } else if let Err(error) = qid_oauth::endpoints::enforce_sender_constrained_access_token(
        state,
        headers,
        &Method::GET,
        htu,
        token,
        decoded,
    ) {
        return Some(invalid_token(&error.to_string()));
    }
    None
}

/// Project the family-bound `userinfo` selector for the presented access token.
/// Returns `None` (omit silently) when the family, policy, attestation, or
/// consent state does not permit release. Storage errors omit as well so the
/// existing UserInfo behavior is unchanged.
async fn userinfo_verified_claims<R: Repository>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    decoded: &qid_oauth::endpoints::DecodedAccessToken,
) -> Option<Value> {
    let family_id = decoded.family_id.as_deref()?;
    let family = state.repo.get_token_family(family_id).await.ok()??;
    if family.revoked
        || family.realm_id != decoded.realm_id
        || family.realm_id != realm.id
        || family.user_id != decoded.user_id
        || family.client_id != decoded.client_id
    {
        return None;
    }
    let deadline = family.refresh_expires_at?;
    let now = util::now_seconds();
    if now >= deadline {
        return None;
    }
    let selector = family.userinfo_verified_claims.clone()?;
    if !family.scopes.iter().any(|s| s == "openid")
        || !decoded.scope.split(' ').any(|s| s == "openid")
    {
        return None;
    }
    let client = state
        .repo
        .get_client_by_client_id(&RealmId::from(realm.id.clone()), &decoded.client_id)
        .await
        .ok()?
        .filter(|client| client.realm_id == realm.id && client.client_id == decoded.client_id)?;
    if !qid_core::oauth::client_registration_matches(
        family.client_registration_id.as_deref(),
        &client,
    ) {
        return None;
    }
    let policy =
        qid_core::identity_assurance::release_policy(realm, &client, &family.scopes, false)?;
    let narrowed = qid_core::identity_assurance::select(selector.0, policy)?;
    let snapshot = state
        .repo
        .current_ciam_attestation(&RealmId::from(realm.id.clone()), &decoded.user_id, now)
        .await
        .ok()??;
    let grants = state
        .repo
        .list_ciam_consent_grants(
            &RealmId::from(realm.id.clone()),
            &decoded.user_id,
            Some(decoded.client_id.as_str()),
        )
        .await
        .ok()?
        .into_iter()
        .filter(|grant| {
            qid_core::oauth::client_registration_matches(
                grant.client_registration_id.as_deref(),
                &client,
            )
        })
        .collect::<Vec<_>>();
    let allowed_frameworks: Vec<&str> = policy
        .allowed_frameworks
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_claims: Vec<&str> = policy.allowed_claims.iter().map(String::as_str).collect();
    let context = qid_core::identity_assurance::Release {
        realm_id: &realm.id,
        user_id: &decoded.user_id,
        client_id: &decoded.client_id,
        allowed_frameworks: &allowed_frameworks,
        allowed_claims: &allowed_claims,
        grants: &grants,
        now_epoch_seconds: now,
    };
    qid_core::identity_assurance::release(&Value::Object(narrowed.0), Some(&snapshot), &context)
}
