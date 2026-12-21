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
mod tests {
    use super::*;
    use crate::test_support::callback_headers;
    use axum::{
        Router,
        extract::State as AxumState,
        http::{HeaderMap, HeaderValue, header},
        routing::{any, get, post},
    };
    use http_body_util::BodyExt;
    use qid_core::tenant::RealmId;
    use serde_json::Value;

    use super::super::transaction::test_support as tx_test;

    fn redirect_response(status: StatusCode, location: String) -> (StatusCode, HeaderMap) {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::LOCATION,
            HeaderValue::from_str(&location).expect("redirect location"),
        );
        (status, headers)
    }

    async fn record_redirect_target(
        AxumState(hits): AxumState<Arc<std::sync::atomic::AtomicUsize>>,
    ) -> axum::Json<Value> {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        axum::Json(serde_json::json!({
            "access_token": "redirected-token",
            "sub": "redirected-subject"
        }))
    }

    #[tokio::test]
    async fn inbound_provider_requests_do_not_follow_credential_bearing_redirects() {
        let target_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("redirect target listener");
        let target_address = target_listener
            .local_addr()
            .expect("redirect target address");
        let target_app = Router::new()
            .route("/capture", any(record_redirect_target))
            .with_state(Arc::clone(&target_hits));
        let target_task = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });
        let target_url = format!("http://{target_address}/capture");

        let token_location = target_url.clone();
        let userinfo_location = target_url;
        let app = Router::new()
            .route(
                "/token",
                post(move || {
                    let location = token_location.clone();
                    async move { redirect_response(StatusCode::TEMPORARY_REDIRECT, location) }
                }),
            )
            .route(
                "/userinfo",
                get(move || async move {
                    redirect_response(StatusCode::PERMANENT_REDIRECT, userinfo_location)
                }),
            );
        let provider_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("provider listener");
        let provider_address = provider_listener.local_addr().expect("provider address");
        let provider_task = tokio::spawn(async move {
            let _ = axum::serve(provider_listener, app).await;
        });
        let provider_url = format!("http://{provider_address}");

        assert!(
            exchange_code_for_tokens(
                &format!("{provider_url}/token"),
                "client-id",
                "client-secret",
                "authorization-code",
                "http://qid.test/callback",
                1_048_576,
            )
            .await
            .is_err(),
            "a token endpoint 307 must fail instead of forwarding its request body"
        );
        assert!(
            fetch_userinfo(
                &format!("{provider_url}/userinfo"),
                "access-token",
                1_048_576
            )
            .await
            .is_err(),
            "a UserInfo 308 must fail instead of forwarding its bearer token"
        );

        provider_task.abort();
        target_task.abort();
        assert_eq!(
            target_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "redirect target must never receive a code-exchange body or bearer token"
        );
    }

    async fn oversized_json_stub(
        path: &str,
        padding_len: usize,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let body = serde_json::json!({
            "access_token": "stub-access-token",
            "sub": "user-123",
            "padding": "p".repeat(padding_len),
        });
        let route = path.to_string();
        let app = if route == "/token" {
            Router::new().route(
                "/token",
                post(move || {
                    let body = body.clone();
                    async move { axum::Json(body) }
                }),
            )
        } else {
            Router::new().route(
                "/userinfo",
                get(move || {
                    let body = body.clone();
                    async move { axum::Json(body) }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("oversized stub listener");
        let address = listener.local_addr().expect("oversized stub address");
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{address}"), task)
    }

    /// Small raw loopback server that answers with a `Transfer-Encoding:
    /// chunked` body and no `Content-Length`, so the bound can only be
    /// enforced while streaming `chunk`s.
    async fn chunked_stub(chunks: Vec<Vec<u8>>) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("chunked stub listener");
        let address = listener.local_addr().expect("chunked stub address");
        let task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut request = vec![0u8; 8192];
            let _ = socket.read(&mut request).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n",
                )
                .await;
            for chunk in chunks {
                let header = format!("{:X}\r\n", chunk.len());
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&chunk).await;
                let _ = socket.write_all(b"\r\n").await;
            }
            let _ = socket.write_all(b"0\r\n\r\n").await;
        });
        (format!("http://{address}"), task)
    }

    #[tokio::test]
    async fn provider_token_response_over_bound_fails_before_parsing() {
        let (base_url, server) = oversized_json_stub("/token", 512).await;
        let error = exchange_code_for_tokens(
            &format!("{base_url}/token"),
            "client-id",
            "client-secret",
            "authorization-code",
            "http://qid.test/callback",
            64,
        )
        .await
        .expect_err("an oversized token body must fail");
        assert!(
            error.to_string().contains("exceeds 64 bytes"),
            "oversize must report its bound: {error}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn provider_userinfo_response_over_bound_fails_before_parsing() {
        let (base_url, server) = oversized_json_stub("/userinfo", 512).await;
        let error = fetch_userinfo(&format!("{base_url}/userinfo"), "access-token", 64)
            .await
            .expect_err("an oversized UserInfo body must fail");
        assert!(
            error.to_string().contains("exceeds 64 bytes"),
            "oversize must report its bound: {error}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn provider_chunked_token_response_over_bound_fails_while_streaming() {
        let prefix = br#"{"access_token":"#.to_vec();
        let filler = vec![b'p'; 48];
        let suffix = br#"","sub":"user-123"}"#.to_vec();
        let (base_url, server) = chunked_stub(vec![prefix, filler, suffix]).await;
        let error = exchange_code_for_tokens(
            &format!("{base_url}/token"),
            "client-id",
            "client-secret",
            "authorization-code",
            "http://qid.test/callback",
            64,
        )
        .await
        .expect_err("a chunked token body over the bound must fail while streaming");
        assert!(
            error.to_string().contains("exceeds 64 bytes"),
            "streamed oversize must report its bound: {error}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn provider_chunked_userinfo_response_over_bound_fails_while_streaming() {
        let prefix = br#"{"sub":"#.to_vec();
        let filler = vec![b'u'; 48];
        let suffix = br#""}"#.to_vec();
        let (base_url, server) = chunked_stub(vec![prefix, filler, suffix]).await;
        let error = fetch_userinfo(&format!("{base_url}/userinfo"), "access-token", 16)
            .await
            .expect_err("a chunked UserInfo body over the bound must fail while streaming");
        assert!(
            error.to_string().contains("exceeds 16 bytes"),
            "streamed oversize must report its bound: {error}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_oversized_token_response_before_identity_effects() {
        let (base_url, server) = tx_test::provider_stub().await;
        let mut fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
        Arc::get_mut(&mut fixture.state)
            .expect("fixture state is unique")
            .config
            .realms[0]
            .protocols
            .federation
            .provider_response_max_bytes = 1;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "token_exchange_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    /// Retarget shared fixtures at specific inbound provider kinds without
    /// changing the fixture factory used by other route tests.
    fn set_provider_kinds(fixture: &mut tx_test::Fixture, kinds: &[&str]) {
        let state = Arc::get_mut(&mut fixture.state).expect("fixture state is unique");
        let providers = &mut state.config.realms[0]
            .protocols
            .federation
            .inbound_providers;
        assert_eq!(providers.len(), kinds.len());
        for (provider, kind) in providers.iter_mut().zip(kinds) {
            provider.kind = (*kind).to_string();
        }
    }

    async fn callback(
        state: &Arc<SharedState<qid_storage::FileRepository>>,
        proof: Option<&str>,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        callback_with_iss(state, proof, cookie, None).await
    }

    async fn callback_with_iss(
        state: &Arc<SharedState<qid_storage::FileRepository>>,
        proof: Option<&str>,
        cookie: Option<&str>,
        issuer: Option<&str>,
    ) -> (StatusCode, Value) {
        let response = oidc_inbound_callback(
            State(state.clone()),
            Path("test".to_string()),
            Query(OidcCallbackQuery {
                code: "provider-code".to_string(),
                state: proof.map(str::to_string),
                iss: issuer.map(str::to_string),
            }),
            callback_headers(cookie),
        )
        .await;
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// Drive the registered route so the new callback path is covered too.
    async fn routed_callback(
        state: &Arc<SharedState<qid_storage::FileRepository>>,
        path: &str,
        proof: Option<&str>,
        cookie: Option<&str>,
        issuer: Option<&str>,
    ) -> (StatusCode, Value) {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let mut uri = format!("/federation/test{path}?code=provider-code");
        if let Some(proof) = proof {
            uri.push_str(&format!("&state={}", urlencoding::encode(proof)));
        }
        if let Some(issuer) = issuer {
            uri.push_str(&format!("&iss={}", urlencoding::encode(issuer)));
        }
        let mut request = Request::builder().uri(uri);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let app = super::super::federation_routes::<qid_storage::FileRepository>()
            .with_state(state.clone());
        let response = app
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("route response");
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn oidc_callback_completes_with_a_valid_transaction_and_spends_it() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "linked");
        assert_eq!(body["provider"], "corp-oidc");

        let realm = RealmId("test".to_string());
        let users = fixture.repo.list_users(&realm).await.unwrap();
        assert_eq!(users.len(), 1);
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
                .await
                .unwrap()
                .is_some()
        );
        let audit = fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap();
        assert_eq!(audit.len(), 2);

        let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_transaction");
        assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
        assert_eq!(
            fixture
                .repo
                .list_audit_events(Some(&realm), 100)
                .await
                .unwrap()
                .len(),
            2
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_proof_failures_before_identity_effects() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture =
            tx_test::fixture_with_providers(&["corp-oidc", "other-oidc"], "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (other_proof, other_cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "other-oidc").await;

        struct ProofCase<'a> {
            proof: Option<&'a str>,
            cookie: Option<&'a str>,
            issuer: Option<&'a str>,
            expected_error: &'a str,
        }
        let cases = [
            ProofCase {
                proof: None,
                cookie: Some(&cookie),
                issuer: None,
                expected_error: "invalid_transaction",
            },
            ProofCase {
                proof: Some(""),
                cookie: Some(&cookie),
                issuer: None,
                expected_error: "invalid_transaction",
            },
            ProofCase {
                proof: Some(&proof),
                cookie: None,
                issuer: None,
                expected_error: "invalid_transaction",
            },
            ProofCase {
                proof: Some(&proof),
                cookie: Some("__Host-qid-federation-tx=foreign-secret"),
                issuer: None,
                expected_error: "invalid_transaction",
            },
            // A valid proof for another configured provider selects that provider,
            // whose missing client configuration stops the exchange before writes.
            ProofCase {
                proof: Some(&other_proof),
                cookie: Some(&other_cookie),
                issuer: Some("https://provider.example.com"),
                expected_error: "client_id_not_configured",
            },
        ];
        for case in cases {
            let (status, body) =
                callback_with_iss(&fixture.state, case.proof, case.cookie, case.issuer).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body["error"], case.expected_error);
        }
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
        tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_issuer_mismatch_before_identity_effects() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = callback_with_iss(
            &fixture.state,
            Some(&proof),
            Some(&cookie),
            Some("https://other.example"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer mismatch"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        // A fresh proof with the exact configured issuer still completes.
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            Some(&proof),
            Some(&cookie),
            Some("https://provider.example.com"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], "corp-oidc");

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_requires_iss_for_provider_advertising_rfc9207() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture =
            tx_test::fixture_with_issuer_support("corp-oidc", "oidc", &base_url, true).await;

        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) =
            callback_with_iss(&fixture.state, Some(&proof), Some(&cookie), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer required by provider configuration"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            Some(&proof),
            Some(&cookie),
            Some("https://provider.example.com"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], "corp-oidc");
        let realm = RealmId("test".to_string());
        assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
                .await
                .unwrap()
                .is_some()
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_requires_matching_issuer_for_a_shared_target() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture_with_issuers(
            &["corp-oidc", "other-oidc"],
            &["https://corp.example", "https://other.example"],
            "oidc",
            &base_url,
        )
        .await;

        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = callback(&fixture.state, Some(&proof), Some(&cookie)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer required"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
        tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

        // Another provider's issuer is not accepted for the selected provider.
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            Some(&proof),
            Some(&cookie),
            Some("https://other.example"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer mismatch"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        // The selected provider's issuer binds correctly and completes.
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = callback_with_iss(
            &fixture.state,
            Some(&proof),
            Some(&cookie),
            Some("https://corp.example"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], "corp-oidc");

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_shared_target_without_issuer_is_rejected_before_exchange() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture_with_issuers(
            &["corp-oidc", "other-oidc"],
            &["https://corp.example", "https://other.example"],
            "oidc",
            &base_url,
        )
        .await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer required"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
        tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_provider_path_without_issuer_completes_for_selected_provider() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture_with_issuers(
            &["corp-oidc", "other-oidc"],
            &["https://corp.example", "https://other.example"],
            "oidc",
            &base_url,
        )
        .await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/corp-oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "linked");
        assert_eq!(body["provider"], "corp-oidc");

        let realm = qid_core::tenant::RealmId("test".to_string());
        assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "other-oidc", "user-123")
                .await
                .unwrap()
                .is_none()
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_provider_path_for_another_provider_rejects_before_exchange() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture_with_issuers(
            &["corp-oidc", "other-oidc"],
            &["https://corp.example", "https://other.example"],
            "oidc",
            &base_url,
        )
        .await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/other-oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "provider_mismatch");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
        tx_test::assert_no_identity_effects(&fixture, "other-oidc").await;

        // A matching path still requires an exact issuer when one is supplied.
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;
        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/corp-oidc/callback",
            Some(&proof),
            Some(&cookie),
            Some("https://other.example"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer mismatch"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_mixed_oidc_kinds_requires_issuer_on_shared_target() {
        let (base_url, server) = tx_test::provider_stub().await;
        let mut fixture = tx_test::fixture_with_issuers(
            &["corp-entra", "corp-oidc"],
            &["https://entra.example", "https://corp.example"],
            "oidc",
            &base_url,
        )
        .await;
        set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("authorization response issuer required"),
            "{body}"
        );
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;
        tx_test::assert_no_identity_effects(&fixture, "corp-entra").await;

        // A matching issuer still binds the entra_id provider on the shared path.
        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            Some("https://entra.example"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], "corp-entra");

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_provider_path_without_issuer_completes_for_entra_id_provider() {
        let (base_url, server) = tx_test::provider_stub().await;
        let mut fixture = tx_test::fixture_with_issuers(
            &["corp-entra", "corp-oidc"],
            &["https://entra.example", "https://corp.example"],
            "oidc",
            &base_url,
        )
        .await;
        set_provider_kinds(&mut fixture, &["entra_id", "oidc"]);

        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-entra").await;
        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/corp-entra/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "linked");
        assert_eq!(body["provider"], "corp-entra");
        assert_eq!(body["provider_kind"], "entra_id");

        let realm = RealmId("test".to_string());
        assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "corp-entra", "user-123")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(&realm, "corp-oidc", "user-123")
                .await
                .unwrap()
                .is_none()
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_provider_path_redirect_uri_survives_url_parsing() {
        // An accepted id that needs percent-encoding must still produce a
        // callback URL that parses back to the exact provider path.
        const PROVIDER_ID: &str = "corp+oidc";
        assert!(qid_core::config::is_stable_provider_id(PROVIDER_ID));

        let (base_url, redirect_uri, server) = tx_test::recording_provider_stub().await;
        let fixture = tx_test::fixture(PROVIDER_ID, "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", PROVIDER_ID).await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/corp%2Boidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["provider"], PROVIDER_ID);

        let redirect_uri = redirect_uri
            .lock()
            .expect("redirect mutex")
            .clone()
            .expect("callback posts redirect_uri to the token endpoint");
        let url = url::Url::parse(&redirect_uri).expect("absolute redirect_uri");
        assert_eq!(
            url.path(),
            "/federation/test/oidc/corp%2Boidc/callback",
            "callback path: {redirect_uri}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_social_provider_selection_before_exchange() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture("corp-social", "social", &base_url).await;
        let (proof, cookie) =
            tx_test::issue_transaction(&fixture.state, "test", "corp-social").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "provider_kind_mismatch");
        tx_test::assert_no_identity_effects(&fixture, "corp-social").await;

        server.abort();
    }

    #[tokio::test]
    async fn non_string_id_token_fails_instead_of_falling_back_to_userinfo() {
        let (base_url, server) = tx_test::provider_stub().await;
        let fixture = tx_test::fixture("corp-oidc", "oidc", &base_url).await;
        let provider = providers_from_config(
            &fixture.state.config.realms[0]
                .protocols
                .federation
                .inbound_providers,
        )
        .into_iter()
        .next()
        .expect("configured test provider");
        let result = resolve_claims_from_token_response(
            &fixture.state,
            "test",
            &provider,
            &serde_json::json!({"id_token": null, "access_token": "stub-access-token"}),
            &fixture.state.config.realms[0]
                .protocols
                .federation
                .jwks_fetch,
            fixture.state.config.realms[0]
                .protocols
                .federation
                .provider_response_max_bytes,
        )
        .await;
        assert!(
            matches!(result, Err(ResolveClaimsError::Verification(_))),
            "a malformed ID token must not fall back to the available userinfo endpoint"
        );
        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_verifies_loopback_id_token_and_links_subject() {
        let (base_url, jwks, server) =
            tx_test::id_token_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "linked");
        assert_eq!(body["provider"], "corp-oidc");
        let local_user_id = body["local_user_id"]
            .as_str()
            .expect("linked response carries a local user id");
        assert!(!local_user_id.is_empty());

        let realm = RealmId("test".to_string());
        let users = fixture.repo.list_users(&realm).await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, local_user_id);
        let link = fixture
            .repo
            .get_ciam_identity_link_by_external_subject(
                &realm,
                "corp-oidc",
                tx_test::LOOPBACK_ID_TOKEN_SUB,
            )
            .await
            .unwrap()
            .expect("valid ID token links the expected subject");
        assert_eq!(link.user_id, local_user_id);
        let audit = fixture
            .repo
            .list_audit_events(Some(&realm), 100)
            .await
            .unwrap();
        assert_eq!(audit.len(), 2);

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_verifies_remote_jwks_without_inline_jwks() {
        let (base_url, server) =
            tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        assert!(
            fixture.state.config.realms[0]
                .protocols
                .federation
                .inbound_providers[0]
                .jwks
                .is_none(),
            "remote path must run without inline JWKS"
        );
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "linked");
        assert_eq!(body["provider"], "corp-oidc");
        let realm = RealmId("test".to_string());
        assert_eq!(fixture.repo.list_users(&realm).await.unwrap().len(), 1);
        assert!(
            fixture
                .repo
                .get_ciam_identity_link_by_external_subject(
                    &realm,
                    "corp-oidc",
                    tx_test::LOOPBACK_ID_TOKEN_SUB
                )
                .await
                .unwrap()
                .is_some(),
            "valid remote JWKS links the expected subject"
        );

        // The fetched set is cached under the realm/provider key with a
        // digest binding to the configured jwks_uri.
        let key = crate::jwks::jwks_cache_key("test", "corp-oidc");
        let cached = fixture
            .state
            .shared_cache
            .get(&key)
            .expect("remote JWKS is cached");
        let envelope: serde_json::Value =
            serde_json::from_slice(&cached).expect("cached envelope is JSON");
        assert_eq!(
            envelope["uri_digest"].as_str(),
            Some(crate::jwks::jwks_uri_digest(&format!("{base_url}/jwks")).as_str())
        );
        assert!(envelope["jwks"]["keys"].as_array().is_some());
        assert_eq!(envelope["cache_ttl_seconds"], 300);

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_remote_unknown_kid_before_identity_effects() {
        let (base_url, server) = tx_test::remote_jwks_provider_stub("unknown-kid").await;
        let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_malformed_remote_jwks_before_identity_effects() {
        let (base_url, server) =
            tx_test::malformed_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_oversized_remote_jwks_before_identity_effects() {
        let (base_url, server) =
            tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        Arc::get_mut(&mut fixture.state)
            .expect("fixture state is unique")
            .config
            .realms[0]
            .protocols
            .federation
            .jwks_fetch
            .max_response_bytes = 1;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_does_not_follow_remote_jwks_redirects() {
        let (base_url, server) =
            tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        Arc::get_mut(&mut fixture.state)
            .expect("fixture state is unique")
            .config
            .realms[0]
            .protocols
            .federation
            .inbound_providers[0]
            .jwks_uri = Some(format!("{base_url}/redirect-jwks"));
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_failing_remote_jwks_before_identity_effects() {
        let (base_url, server) =
            tx_test::failing_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_does_not_cache_remote_jwks_when_ttl_is_zero() {
        let (base_url, server) =
            tx_test::remote_jwks_provider_stub(tx_test::LOOPBACK_ID_TOKEN_KID).await;
        let mut fixture = tx_test::fixture_with_remote_jwks("corp-oidc", "oidc", &base_url).await;
        let state = Arc::get_mut(&mut fixture.state).expect("fixture state is unique");
        state.config.realms[0]
            .protocols
            .federation
            .jwks_fetch
            .cache_ttl_seconds = 0;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let key = crate::jwks::jwks_cache_key("test", "corp-oidc");
        assert!(
            fixture.state.shared_cache.get(&key).is_none(),
            "zero TTL must not populate the shared cache"
        );

        server.abort();
    }

    #[tokio::test]
    async fn oidc_callback_rejects_bad_kid_id_token_before_identity_effects() {
        let (base_url, jwks, server) = tx_test::id_token_provider_stub("unknown-kid").await;
        let fixture = tx_test::fixture_with_jwks("corp-oidc", "oidc", &base_url, jwks).await;
        let (proof, cookie) = tx_test::issue_transaction(&fixture.state, "test", "corp-oidc").await;

        let (status, body) = routed_callback(
            &fixture.state,
            "/oidc/callback",
            Some(&proof),
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"], "id_token_verification_failed");
        tx_test::assert_no_identity_effects(&fixture, "corp-oidc").await;

        server.abort();
    }

    #[test]
    fn oidc_subject_extraction_rejects_missing_non_string_and_empty_subjects() {
        for (name, source) in [
            (
                "missing",
                serde_json::json!({"iss": "https://provider.example.com"}),
            ),
            ("non-string", serde_json::json!({"sub": 123})),
            ("empty", serde_json::json!({"sub": ""})),
        ] {
            let err = extract_oidc_subject(&source, "ID token").unwrap_err();
            assert!(
                err.message().contains("subject (sub)"),
                "{name} subject must fail closed"
            );
        }
    }

    #[test]
    fn oidc_subject_extraction_accepts_valid_subject() {
        let claims = serde_json::json!({"sub": "user-123"});
        assert_eq!(
            extract_oidc_subject(&claims, "ID token").unwrap(),
            "user-123"
        );
    }

    #[test]
    fn remote_oidc_response_rejects_duplicate_members() {
        for body in [
            br#"{"access_token":"first","access_token":"second"}"#.as_slice(),
            br#"{"sub":"user","nested":{"role":"user","role":"admin"}}"#.as_slice(),
        ] {
            let err = parse_response_body(body).expect_err("duplicate members must fail closed");
            assert!(
                err.contains("duplicate JSON member name"),
                "unexpected error: {err}"
            );
        }
        let value =
            parse_response_body(br#"{"access_token":"valid"}"#).expect("valid response must parse");
        assert_eq!(value["access_token"], "valid");
    }
}
