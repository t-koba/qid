use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::{QidError, config::RealmConfig, state::SharedState, web::parse_strict_json_value};
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::broker::extract_oidc_subject;
use crate::{ExternalIdentityClaims, HomeRealmDiscoveryRequest, InboundIdentityProvider};

use super::{
    OidcCallbackQuery, authorization_response_iss_supported, broker_login_error_response,
    broker_login_plan_error_response, exec_broker_login_plan, plan_broker_login,
    providers_from_config, transaction, verify_authorization_response_issuer,
};

fn provider_http_client() -> Result<reqwest::Client, QidError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| QidError::Internal {
            message: format!("OIDC HTTP client initialization failed: {error}"),
        })
}

/// Read a provider token/UserInfo body with an early `Content-Length`
/// rejection followed by streaming `chunk` reads bounded by `max`.
async fn read_bounded_provider_body(
    response: reqwest::Response,
    max_response_bytes: u64,
    kind: &str,
) -> Result<Vec<u8>, QidError> {
    if let Some(declared) = response.content_length()
        && declared > max_response_bytes
    {
        return Err(QidError::BadRequest {
            message: format!("{kind} response exceeds {max_response_bytes} bytes"),
        });
    }
    let max = usize::try_from(max_response_bytes).unwrap_or(usize::MAX);
    let mut body: Vec<u8> = Vec::new();
    let mut stream = response;
    loop {
        let chunk = stream.chunk().await.map_err(|e| QidError::BadRequest {
            message: format!("{kind} response read failed: {e}"),
        })?;
        let Some(bytes) = chunk else { break };
        if body.len().saturating_add(bytes.len()) > max {
            return Err(QidError::BadRequest {
                message: format!("{kind} response exceeds {max_response_bytes} bytes"),
            });
        }
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}

/// Exchange an authorization code for tokens at the external provider's token endpoint.
///
/// `provider_response_max_bytes` bounds the response body with an early
/// `Content-Length` rejection and streaming `chunk` reads. The client keeps
/// the shared 30-second timeout and refuses to follow redirects.
pub async fn exchange_code_for_tokens(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    provider_response_max_bytes: u64,
) -> Result<serde_json::Value, QidError> {
    let client = provider_http_client()?;
    let params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    let resp = client
        .post(token_url)
        .form(&params)
        .send()
        .await
        .map_err(|e| QidError::BadRequest {
            message: format!("token exchange request failed: {e}"),
        })?;
    let status = resp.status();
    let bytes =
        read_bounded_provider_body(resp, provider_response_max_bytes, "token exchange").await?;
    let body = parse_response_body(&bytes).map_err(|e| QidError::BadRequest {
        message: format!("token exchange response parse failed: {e}"),
    })?;
    if !status.is_success() {
        return Err(QidError::BadRequest {
            message: format!(
                "token exchange returned {status}: {}",
                body.get("error_description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown error")
            ),
        });
    }
    Ok(body)
}

/// Fetch user claims from the userinfo endpoint using an access token.
///
/// `provider_response_max_bytes` bounds the response body with an early
/// `Content-Length` rejection and streaming `chunk` reads. The client keeps
/// the shared 30-second timeout and refuses to follow redirects.
pub async fn fetch_userinfo(
    userinfo_url: &str,
    access_token: &str,
    provider_response_max_bytes: u64,
) -> Result<serde_json::Value, QidError> {
    let client = provider_http_client()?;
    let resp = client
        .get(userinfo_url)
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(|e| QidError::BadRequest {
            message: format!("userinfo request failed: {e}"),
        })?;
    let status = resp.status();
    let bytes = read_bounded_provider_body(resp, provider_response_max_bytes, "userinfo").await?;
    let body = parse_response_body(&bytes).map_err(|e| QidError::BadRequest {
        message: format!("userinfo response parse failed: {e}"),
    })?;
    if !status.is_success() {
        return Err(QidError::BadRequest {
            message: format!("userinfo returned {status}"),
        });
    }
    Ok(body)
}

fn parse_response_body(bytes: &[u8]) -> Result<serde_json::Value, String> {
    parse_strict_json_value(bytes).map_err(|e| e.to_string())
}

/// Extract claims from the userinfo endpoint when no ID token is present.
async fn extract_claims_from_userinfo(
    token_response: &serde_json::Value,
    userinfo_url: Option<&str>,
    expected_issuer: &str,
    provider_response_max_bytes: u64,
) -> Result<ExternalIdentityClaims, QidError> {
    let access_token = token_response
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| QidError::BadRequest {
            message: "token response missing access_token".to_string(),
        })?;
    let userinfo_url = userinfo_url.ok_or_else(|| QidError::BadRequest {
        message: "userinfo_url required when ID token is not available".to_string(),
    })?;
    let userinfo = fetch_userinfo(userinfo_url, access_token, provider_response_max_bytes).await?;
    let sub = extract_oidc_subject(&userinfo, "userinfo")?;
    let claims = userinfo
        .as_object()
        .map(|object| {
            object
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()
        })
        .unwrap_or_default();
    Ok(ExternalIdentityClaims {
        issuer: expected_issuer.to_string(),
        subject: sub,
        claims,
    })
}

/// Outcome of resolving claims from a token response.
///
/// `Verification` means an ID token was present and its signature/audience
/// checks failed; callers must return before any identity effects and must
/// not fall back to userinfo. `Extraction` covers the userinfo path (or a
/// verified token whose `sub` is unusable).
pub(crate) enum ResolveClaimsError {
    Verification(QidError),
    Extraction(QidError),
}

/// Shared async resolution/verification for the OIDC and social callbacks.
///
/// When the token response carries an ID token, the provider JWKS is resolved
/// (inline `jwks` wins; otherwise the configured `jwks_uri` is fetched through
/// the shared cache) and the token is verified with the existing
/// asymmetric-`alg`/`iss`/`aud`/`exp` plus audience-trust checks. The verified
/// claims are returned directly with no userinfo fallback. When no ID token
/// is present, claims come from the userinfo endpoint instead. Fetching
/// happens only when an ID token is present and inline JWKS is absent.
pub(crate) async fn resolve_claims_from_token_response<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    provider: &InboundIdentityProvider,
    token_response: &serde_json::Value,
    jwks_fetch: &qid_core::config::FederationJwksFetchConfig,
    provider_response_max_bytes: u64,
) -> Result<ExternalIdentityClaims, ResolveClaimsError> {
    if let Some(id_token_value) = token_response.get("id_token") {
        let id_token = id_token_value.as_str().ok_or_else(|| {
            ResolveClaimsError::Verification(QidError::BadRequest {
                message: "ID token must be a string".to_string(),
            })
        })?;
        let client_id = provider.client_id.as_deref().ok_or_else(|| {
            ResolveClaimsError::Verification(QidError::BadRequest {
                message: "client_id_not_configured".to_string(),
            })
        })?;
        let verified = crate::jwks::verify_id_token_for_provider(
            state, realm_id, provider, id_token, client_id, jwks_fetch,
        )
        .await
        .map_err(ResolveClaimsError::Verification)?;
        return crate::jwks::external_claims_from_verified_token(verified, &provider.issuer)
            .map_err(ResolveClaimsError::Extraction);
    }
    // No ID token: fall back to userinfo with the access token.
    extract_claims_from_userinfo(
        token_response,
        provider.userinfo_url.as_deref(),
        &provider.issuer,
        provider_response_max_bytes,
    )
    .await
    .map_err(ResolveClaimsError::Extraction)
}

/// Shared callback: the verified proof selects the provider.
pub async fn oidc_inbound_callback<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path(realm): Path<String>,
    Query(params): Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    oidc_inbound_callback_inner(state, realm, params, headers, None).await
}

/// Provider-specific callback: the path is an alternative issuer binding for
/// upstreams that omit the front-channel `iss`.
pub async fn oidc_inbound_callback_for_provider<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, provider)): Path<(String, String)>,
    Query(params): Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    oidc_inbound_callback_inner(state, realm, params, headers, Some(&provider)).await
}

/// Realm configuration for the inbound callback, or the exact response for an
/// unknown realm or a realm without federation.
#[allow(clippy::result_large_err)]
fn callback_realm_config<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    let realm_config = match state.config.realms.iter().find(|r| r.id == realm) {
        Some(cfg) => cfg,
        None => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "realm_not_found"})),
            )
                .into_response());
        }
    };
    if !realm_config.protocols.federation.enabled {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "federation_disabled"})),
        )
            .into_response());
    }
    Ok(realm_config)
}

/// The enabled provider the verified proof selects, bound to the callback path.
#[allow(clippy::result_large_err)]
fn callback_provider(
    providers: &[InboundIdentityProvider],
    proof: &transaction::FederationTransaction,
    path_provider: Option<&str>,
) -> Result<InboundIdentityProvider, Response> {
    // The verified proof, not the raw state parameter, selects the provider.
    let provider_id = proof.provider.as_str();
    let provider = match providers.iter().find(|p| p.id == provider_id && p.enabled) {
        Some(p) => p.clone(),
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "provider_not_found",
                    "message": format!("provider {provider_id} not found")
                })),
            )
                .into_response());
        }
    };

    // Only providers that complete an authorization code flow through this
    // callback family may be selected here, whichever callback path was used.
    if !provider.kind.uses_oidc_code_callback() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "provider_kind_mismatch",
                "message": format!(
                    "provider {provider_id} kind {} does not use the OIDC code callback",
                    provider.kind.as_str()
                )
            })),
        )
            .into_response());
    }

    // Bind the upstream response to the provider selected by the verified proof
    // before any credential lookup, exchange, claim extraction or identity write.
    if let Some(path) = path_provider.filter(|path| *path != provider.id) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "provider_mismatch",
                "message": format!("provider {provider_id} does not match callback {path}")
            })),
        )
            .into_response());
    }
    Ok(provider)
}

/// Verify the upstream `iss` against the selected provider before any exchange.
#[allow(clippy::result_large_err)]
fn verify_callback_issuer(
    params: &OidcCallbackQuery,
    providers: &[InboundIdentityProvider],
    provider: &InboundIdentityProvider,
    path_provider: Option<&str>,
    realm_config: &RealmConfig,
) -> Result<(), Response> {
    let ambiguous_target = providers
        .iter()
        .filter(|p| p.enabled && p.kind.uses_oidc_code_callback())
        .count()
        > 1;
    let supported = authorization_response_iss_supported(
        &realm_config.protocols.federation.inbound_providers,
        &provider.id,
    );
    if let Err(error) = verify_authorization_response_issuer(
        params.iss.as_deref(),
        &provider.issuer,
        // A matching provider-specific path binds the response when `iss` is absent.
        ambiguous_target && path_provider.is_none(),
        supported,
    ) {
        return Err(error.into_response());
    }
    Ok(())
}

/// The provider's client credentials and token endpoint, or the exact response
/// naming the first missing setting.
#[allow(clippy::result_large_err)]
fn provider_client_settings(
    provider: &InboundIdentityProvider,
) -> Result<(&str, &str, String), Response> {
    let client_id = match &provider.client_id {
        Some(cid) => cid.as_str(),
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "client_id_not_configured"})),
            )
                .into_response());
        }
    };
    let client_secret = match &provider.client_secret {
        Some(cs) => cs.as_str(),
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "client_secret_not_configured"})),
            )
                .into_response());
        }
    };
    let token_url = match &provider.token_url {
        Some(tu) => tu.clone(),
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "token_url_not_configured"})),
            )
                .into_response());
        }
    };
    Ok((client_id, client_secret, token_url))
}

async fn oidc_inbound_callback_inner<R: Repository>(
    state: Arc<SharedState<R>>,
    realm: String,
    params: OidcCallbackQuery,
    headers: HeaderMap,
    path_provider: Option<&str>,
) -> Response {
    // Spend the browser-bound proof before token exchange, lookups or writes.
    let proof = match transaction::verify(&state, &headers, &realm, params.state.as_deref(), None) {
        Ok(proof) => proof,
        Err(error) => return error.into_response(),
    };

    let realm_config = match callback_realm_config(&state, &realm) {
        Ok(config) => config,
        Err(response) => return response,
    };
    let providers = providers_from_config(&realm_config.protocols.federation.inbound_providers);
    let provider = match callback_provider(&providers, &proof, path_provider) {
        Ok(provider) => provider,
        Err(response) => return response,
    };
    if let Err(response) =
        verify_callback_issuer(&params, &providers, &provider, path_provider, realm_config)
    {
        return response;
    }
    let (client_id, client_secret, token_url) = match provider_client_settings(&provider) {
        Ok(settings) => settings,
        Err(response) => return response,
    };

    let callback_path = match path_provider {
        Some(provider) => format!("oidc/{}", urlencoding::encode(provider)),
        None => "oidc".to_string(),
    };
    let redirect_uri = format!(
        "{}/federation/{}/{}/callback",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(&realm),
        callback_path
    );

    let token_resp = match exchange_code_for_tokens(
        &token_url,
        client_id,
        client_secret,
        &params.code,
        &redirect_uri,
        realm_config
            .protocols
            .federation
            .provider_response_max_bytes,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(
                    serde_json::json!({"error": "token_exchange_failed", "message": e.to_string()}),
                ),
            )
                .into_response();
        }
    };

    // Resolve and verify the ID token when present (inline JWKS wins,
    // otherwise the remote jwks_uri is fetched through the shared cache).
    // Verification failures return before any identity effects and never
    // fall back to userinfo.
    let claims = match resolve_claims_from_token_response(
        &state,
        &realm,
        &provider,
        &token_resp,
        &realm_config.protocols.federation.jwks_fetch,
        realm_config
            .protocols
            .federation
            .provider_response_max_bytes,
    )
    .await
    {
        Ok(claims) => claims,
        Err(ResolveClaimsError::Verification(e)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "id_token_verification_failed", "message": e.to_string()})),
            )
                .into_response();
        }
        Err(ResolveClaimsError::Extraction(e)) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({"error": "claim_extraction_failed", "message": e.to_string()})),
            )
                .into_response();
        }
    };

    let login_plan = match plan_broker_login(
        state.repo.as_ref(),
        &realm,
        &provider.id,
        &providers,
        &HomeRealmDiscoveryRequest {
            login_hint: None,
            domain: None,
            idp_hint: Some(provider.id.clone()),
            social_provider: None,
        },
        &claims,
    )
    .await
    {
        Ok(plan) => plan,
        Err(error) => return broker_login_plan_error_response(error),
    };

    let local_user_id = exec_broker_login_plan(
        state.repo.as_ref(),
        &realm,
        &provider.id,
        &claims,
        &login_plan,
    )
    .await;

    match local_user_id {
        Ok(uid) => Json(serde_json::json!({
            "status": "linked",
            "provider": provider.id,
            "provider_kind": provider.kind.as_str(),
            "local_user_id": uid,
        }))
        .into_response(),
        Err(e) => broker_login_error_response(e, "login_plan_execution_failed"),
    }
}

#[cfg(test)]
mod tests;
