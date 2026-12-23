use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use qid_core::{
    config::{FederationJwksFetchConfig, RealmConfig},
    error::QidError,
    state::SharedState,
};
use qid_storage::prelude::*;
use std::sync::Arc;

use crate::{
    BrokerLoginPlan, ExternalIdentityClaims, HomeRealmDiscoveryRequest, InboundIdentityProvider,
    InboundProviderKind,
};

use super::oidc::{
    ResolveClaimsError, exchange_code_for_tokens, resolve_claims_from_token_response,
};
use super::{
    OidcCallbackQuery, authorization_response_iss_supported, broker_login_error_response,
    broker_login_plan_error_response, exec_broker_login_plan, plan_broker_login,
    providers_from_config, transaction, verify_authorization_response_issuer,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SocialCallbackPath {
    Alias,
    Canonical,
}

pub async fn social_login_callback<R: Repository>(
    state: State<Arc<SharedState<R>>>,
    path: Path<(String, String)>,
    params: Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    social_login_callback_inner(state, path, SocialCallbackPath::Alias, params, headers).await
}

pub async fn social_login_callback_for_provider<R: Repository>(
    state: State<Arc<SharedState<R>>>,
    path: Path<(String, String)>,
    params: Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    social_login_callback_inner(state, path, SocialCallbackPath::Canonical, params, headers).await
}

async fn social_login_callback_inner<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Path((realm, provider_name)): Path<(String, String)>,
    path_kind: SocialCallbackPath,
    Query(params): Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let outcome: Result<Response, Response> = async {
        // Spend the browser-bound proof before token exchange, lookups or writes.
        let proof = verify_callback_transaction(
            &state,
            &headers,
            &realm,
            params.state.as_deref(),
            &provider_name,
        )?;
        let realm_config = federation_realm(&state, &realm)?;
        ensure_federation_enabled(realm_config)?;
        let providers = providers_from_config(&realm_config.protocols.federation.inbound_providers);
        // The verified proof, not the callback path alias, selects the provider.
        let provider = select_social_provider(&providers, &proof)?;
        validate_callback_target(path_kind, &provider_name, &proof, &provider)?;
        let ambiguous_target = callback_target_is_ambiguous(&providers, path_kind, &provider_name);
        verify_callback_issuer(realm_config, &provider, &params, ambiguous_target)?;
        let request = home_realm_discovery_request(&provider);
        let client_id = provider_client_id(&provider)?;
        let client_secret = provider_client_secret(&provider)?;
        let token_url = provider_token_url(&provider)?;
        let redirect_uri = callback_redirect_uri(&state, &realm, &provider_name, path_kind);
        let token_response = exchange_callback_code(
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
        .await?;
        let claims = resolve_callback_claims(
            &state,
            &realm,
            &provider,
            &token_response,
            &realm_config.protocols.federation.jwks_fetch,
            realm_config
                .protocols
                .federation
                .provider_response_max_bytes,
        )
        .await?;
        let login_plan =
            plan_callback_login(&state, &realm, &provider, &providers, &request, &claims).await?;
        let local_user_id =
            execute_callback_login(&state, &realm, &provider, &claims, &login_plan).await;
        Ok(broker_login_response(provider.id, claims, local_user_id))
    }
    .await;
    match outcome {
        Ok(response) | Err(response) => response,
    }
}

#[allow(clippy::result_large_err)]
fn verify_callback_transaction<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm: &str,
    state_token: Option<&str>,
    provider_name: &str,
) -> Result<transaction::FederationTransaction, Response> {
    transaction::verify(state, headers, realm, state_token, Some(provider_name))
        .map_err(|error| error.into_response())
}

#[allow(clippy::result_large_err)]
fn federation_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm: &str,
) -> Result<&'a RealmConfig, Response> {
    match state.config.realms.iter().find(|r| r.id == realm) {
        Some(config) => Ok(config),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "realm_not_found"})),
        )
            .into_response()),
    }
}

#[allow(clippy::result_large_err)]
fn ensure_federation_enabled(realm_config: &RealmConfig) -> Result<(), Response> {
    if !realm_config.protocols.federation.enabled {
        return Err((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "federation_disabled"})),
        )
            .into_response());
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn select_social_provider(
    providers: &[InboundIdentityProvider],
    proof: &transaction::FederationTransaction,
) -> Result<InboundIdentityProvider, Response> {
    let provider_id = proof.provider.as_str();
    match providers
        .iter()
        .find(|p| p.id == provider_id && p.enabled && p.kind == InboundProviderKind::Social)
    {
        Some(provider) => Ok(provider.clone()),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "provider_not_found",
                "message": format!("provider {provider_id} is not an enabled social provider")
            })),
        )
            .into_response()),
    }
}

// Canonical ids and aliases are separate namespaces, so a shared alias
// can never take away the provider's distinct canonical callback path.
fn callback_path_matches(
    path_kind: SocialCallbackPath,
    provider_name: &str,
    provider: &InboundIdentityProvider,
) -> bool {
    match path_kind {
        SocialCallbackPath::Alias => provider
            .social_provider
            .as_deref()
            .is_some_and(|alias| alias.eq_ignore_ascii_case(provider_name)),
        SocialCallbackPath::Canonical => provider.id == provider_name,
    }
}

#[allow(clippy::result_large_err)]
fn validate_callback_target(
    path_kind: SocialCallbackPath,
    provider_name: &str,
    proof: &transaction::FederationTransaction,
    provider: &InboundIdentityProvider,
) -> Result<(), Response> {
    let provider_id = proof.provider.as_str();
    if path_kind == SocialCallbackPath::Canonical && proof.provider != provider_name {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "social_provider_mismatch",
                "message": format!("provider {} does not match callback {provider_name}", proof.provider)
            })),
        )
            .into_response());
    }
    if !callback_path_matches(path_kind, provider_name, provider) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "social_provider_mismatch",
                "message": format!("provider {provider_id} does not match callback {provider_name}")
            })),
        )
            .into_response());
    }
    Ok(())
}

// The path is provider-specific only when exactly one enabled social
// provider matches it by canonical id or alias. A canonical id that is
// another provider's alias is a shared target, even for that provider.
fn callback_target_is_ambiguous(
    providers: &[InboundIdentityProvider],
    path_kind: SocialCallbackPath,
    provider_name: &str,
) -> bool {
    providers
        .iter()
        .filter(|p| {
            p.enabled
                && p.kind == InboundProviderKind::Social
                && callback_path_matches(path_kind, provider_name, p)
        })
        .count()
        > 1
}

#[allow(clippy::result_large_err)]
fn verify_callback_issuer(
    realm_config: &RealmConfig,
    provider: &InboundIdentityProvider,
    params: &OidcCallbackQuery,
    ambiguous_target: bool,
) -> Result<(), Response> {
    let supported = authorization_response_iss_supported(
        &realm_config.protocols.federation.inbound_providers,
        &provider.id,
    );
    verify_authorization_response_issuer(
        params.iss.as_deref(),
        &provider.issuer,
        ambiguous_target,
        supported,
    )
    .map_err(|error| error.into_response())
}

fn home_realm_discovery_request(provider: &InboundIdentityProvider) -> HomeRealmDiscoveryRequest {
    HomeRealmDiscoveryRequest {
        login_hint: None,
        domain: None,
        idp_hint: Some(provider.id.clone()),
        social_provider: None,
    }
}

#[allow(clippy::result_large_err)]
fn provider_client_id(provider: &InboundIdentityProvider) -> Result<&str, Response> {
    match &provider.client_id {
        Some(client_id) => Ok(client_id.as_str()),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "client_id_not_configured"})),
        )
            .into_response()),
    }
}

#[allow(clippy::result_large_err)]
fn provider_client_secret(provider: &InboundIdentityProvider) -> Result<&str, Response> {
    match &provider.client_secret {
        Some(client_secret) => Ok(client_secret.as_str()),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "client_secret_not_configured"})),
        )
            .into_response()),
    }
}

#[allow(clippy::result_large_err)]
fn provider_token_url(provider: &InboundIdentityProvider) -> Result<String, Response> {
    match &provider.token_url {
        Some(token_url) => Ok(token_url.clone()),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "token_url_not_configured"})),
        )
            .into_response()),
    }
}

fn callback_redirect_uri<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    provider_name: &str,
    path_kind: SocialCallbackPath,
) -> String {
    let callback_path = match path_kind {
        SocialCallbackPath::Alias => format!("social/{}", urlencoding::encode(provider_name)),
        SocialCallbackPath::Canonical => {
            format!("social/id/{}", urlencoding::encode(provider_name))
        }
    };
    format!(
        "{}/federation/{}/{}/callback",
        state.plan.public_base_url.trim_end_matches('/'),
        urlencoding::encode(realm),
        callback_path,
    )
}

async fn exchange_callback_code(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
    provider_response_max_bytes: u64,
) -> Result<serde_json::Value, Response> {
    exchange_code_for_tokens(
        token_url,
        client_id,
        client_secret,
        code,
        redirect_uri,
        provider_response_max_bytes,
    )
    .await
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            Json(
                serde_json::json!({"error": "token_exchange_failed", "message": error.to_string()}),
            ),
        )
            .into_response()
    })
}

// Resolve and verify the ID token when present (inline JWKS wins,
// otherwise the remote jwks_uri is fetched through the shared cache).
// Verification failures return before any identity effects and never
// fall back to userinfo.
async fn resolve_callback_claims<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    provider: &InboundIdentityProvider,
    token_response: &serde_json::Value,
    jwks_fetch: &FederationJwksFetchConfig,
    provider_response_max_bytes: u64,
) -> Result<ExternalIdentityClaims, Response> {
    match resolve_claims_from_token_response(
        state,
        realm,
        provider,
        token_response,
        jwks_fetch,
        provider_response_max_bytes,
    )
    .await
    {
        Ok(claims) => Ok(claims),
        Err(ResolveClaimsError::Verification(error)) => Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "id_token_verification_failed", "message": error.to_string()})),
        )
            .into_response()),
        Err(ResolveClaimsError::Extraction(error)) => Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "claim_extraction_failed", "message": error.to_string()})),
        )
            .into_response()),
    }
}

async fn plan_callback_login<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    provider: &InboundIdentityProvider,
    providers: &[InboundIdentityProvider],
    request: &HomeRealmDiscoveryRequest,
    claims: &ExternalIdentityClaims,
) -> Result<BrokerLoginPlan, Response> {
    plan_broker_login(
        state.repo.as_ref(),
        realm,
        &provider.id,
        providers,
        request,
        claims,
    )
    .await
    .map_err(broker_login_plan_error_response)
}

async fn execute_callback_login<R: Repository>(
    state: &SharedState<R>,
    realm: &str,
    provider: &InboundIdentityProvider,
    claims: &ExternalIdentityClaims,
    login_plan: &BrokerLoginPlan,
) -> Result<String, QidError> {
    exec_broker_login_plan(state.repo.as_ref(), realm, &provider.id, claims, login_plan).await
}

fn broker_login_response(
    provider_id: String,
    claims: ExternalIdentityClaims,
    local_user_id: Result<String, QidError>,
) -> Response {
    match local_user_id {
        Ok(uid) => Json(serde_json::json!({
            "status": "linked",
            "provider": provider_id,
            "claims": claims,
            "local_user_id": uid,
        }))
        .into_response(),
        Err(error) => broker_login_error_response(error, "login_plan_execution_failed"),
    }
}

#[cfg(test)]
#[path = "social/tests/mod.rs"]
mod tests;
