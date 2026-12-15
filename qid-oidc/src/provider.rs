//! OIDC Provider core logic.

use base64::Engine;

use axum::{
    Extension, Form,
    extract::{Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
use qid_core::{
    error::{QidError, QidResult},
    jwt::{Audience, JwtClaims},
    models::{AuthorizationCode, Client},
    pkce::valid_code_challenge,
    plan::RuntimeRealm,
    state::SharedState,
    tenant::RealmId,
};
use qid_crypto::{Jwk, jwk::matching_jwk_candidates, jwt::verify_jwt_signature_with_jwk};
use qid_http::{combined_cookie_header, parse_cookie};

use qid_session::{
    PasswordAttemptLimiter,
    auth::{Authenticator, PasswordPolicy},
    session_is_active,
};
use qid_storage::prelude::*;
use serde::{Deserialize, Serialize};

#[path = "push.rs"]
pub(crate) mod push;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::{bad_request, discovery::escape_html_attr, not_found, unauthorized};

pub use qid_core::oauth::AuthorizeRequest;
use qid_oauth::client_metadata;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthorizeParameters {
    #[serde(default)]
    cimd: bool,
    client_id: String,
    response_type: String,
    redirect_uri: String,
    scope: Option<String>,
    state: Option<String>,
    response_mode: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    authorization_details: Option<serde_json::Value>,
    nonce: Option<String>,
    prompt: Option<String>,
    /// DPoP proof JWT (RFC 9449) extracted from the `DPoP` HTTP header on
    /// the original authorization request. It is used only as a best-effort
    /// source for the JARM `apv` hint; the proof is not validated here and
    /// no key binding to the later token request is asserted.
    #[serde(skip)]
    pub dpop_proof: Option<String>,
    #[serde(default)]
    dpop_apv: Option<String>,
    request_uri: Option<String>,
    max_age: Option<u64>,
    acr_values: Option<String>,
    claims: Option<String>,
    /// RFC 9449 section 10 key thumbprint bound to the code issued for this
    /// request. Direct authorize carries it as `dpop_jkt`; PAR may also
    /// derive it from a validated DPoP proof header.
    #[serde(default)]
    dpop_jkt: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginForm {
    pub email: String,
    pub password: String,
}

/// Handle GET /oauth2/authorize by rendering a login challenge.
pub async fn authorize_get<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(req): Query<AuthorizeRequest>,
) -> Response {
    let dpop_proof = match qid_oauth::dpop::extract_dpop_header(&headers) {
        Ok(proof) => proof,
        Err(e) => return qid_http::error_response(e),
    };
    match resolve_and_validate_authorize_request(&state, &req, false).await {
        Ok((mut resolved, client)) => {
            let realm = match state.require_realm(&client.realm_id) {
                Ok(realm) => realm,
                Err(e) => return qid_http::error_response(e),
            };
            resolved.dpop_proof = dpop_proof;
            if !prompt_requires_login(resolved.prompt.as_deref()) {
                match authorize_with_browser_session(&state, &headers, &mut resolved, &client).await
                {
                    Ok(Some(response)) => {
                        return response;
                    }
                    Ok(None) => {}
                    Err(e) => return qid_http::error_response(e),
                }
            }
            if resolved
                .prompt
                .as_deref()
                .is_some_and(|p| p.split_ascii_whitespace().any(|v| v == "none"))
            {
                return authorization_error_response(
                    &state,
                    &resolved,
                    &client,
                    "login_required",
                    "current authentication is required",
                );
            }
            login_challenge_response(resolved, realm)
        }
        Err(e) => qid_http::error_response(e),
    }
}

async fn authorize_with_browser_session<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    resolved: &mut AuthorizeParameters,
    client: &Client,
) -> QidResult<Option<Response>> {
    let realm = state
        .realm(&client.realm_id)
        .ok_or_else(|| not_found(format!("realm {}", client.realm_id)))?;
    let Some(session_id) = combined_cookie_header(headers)
        .and_then(|cookie| parse_cookie(&cookie, &realm.browser_session.cookie_name))
    else {
        return Ok(None);
    };

    let Some(session) = state.repo.get_session(&session_id).await? else {
        return Ok(None);
    };
    let now = qid_core::util::now_seconds();
    if session.realm_id != client.realm_id || !session_is_active(&session, now) {
        return Ok(None);
    }
    // max_age: re-authenticate if session exceeds the requested max age
    if let Some(max_age) = resolved.max_age
        && (max_age == 0 || now.saturating_sub(session.auth_time) >= max_age)
    {
        return Ok(None);
    }
    let session_acr = session
        .acr
        .clone()
        .unwrap_or_else(|| "urn:qid:acr:password".to_string());
    // Essential requirements gate session reuse too (login fallback);
    // voluntary `acr_values` alone do not block it.
    if unmet_essential_acr(resolved.claims.as_deref(), &session_acr).is_some() {
        return Ok(None);
    }
    let Some(user) = state.repo.get_user_by_id(&session.user_id).await? else {
        return Ok(None);
    };

    if user.realm_id != client.realm_id
        || !qid_session::auth::push_factor_satisfied(
            state.repo.as_ref(),
            &client.realm_id.clone().into(),
            &user.id,
            &session.amr,
        )
        .await?
    {
        return Ok(None);
    }
    if let Some(request_uri) = &resolved.request_uri {
        state.repo.mark_par_request_used(request_uri).await?;
    }

    let auth_result = qid_session::auth::AuthResult {
        user,
        acr: session_acr,
        amr: if session.amr.is_empty() {
            vec!["pwd".to_string()]
        } else {
            session.amr.clone()
        },
        session_id: Some(session_id.clone()),
    };
    let code =
        issue_authorization_code(state, client, &auth_result, session.auth_time, resolved).await?;
    Ok(Some(
        authorization_response_redirect(
            state,
            resolved,
            client,
            &code,
            resolved.dpop_proof.as_deref(),
        )
        .await?,
    ))
}

fn login_challenge_response(resolved: AuthorizeParameters, realm: &RuntimeRealm) -> Response {
    // Advisory presentation order only; authentication handlers enforce factor policy.
    let mut methods = Vec::new();
    if realm.accepts_password_authentication() {
        methods.push("password");
    }
    if realm.passkeys.enabled {
        methods.push("webauthn");
    }
    if realm.passkeys.preferred {
        methods.reverse();
    }
    if realm.email_magic_link.enabled {
        methods.push("email_magic_link");
    }
    let mut body = serde_json::json!({
        "challenge": "login_required",
        "authentication_methods": methods,
        "client_id": resolved.client_id,
        "redirect_uri": resolved.redirect_uri,
    });
    if let Some(state_param) = resolved.state {
        body["state"] = serde_json::Value::String(state_param);
    }
    (axum::http::StatusCode::OK, axum::Json(body)).into_response()
}

fn prompt_requires_login(prompt: Option<&str>) -> bool {
    prompt
        .map(|prompt| {
            prompt
                .split_ascii_whitespace()
                .any(|value| value == "login")
        })
        .unwrap_or(false)
}

/// Handle POST /oauth2/authorize by accepting credentials and redirecting.
pub async fn authorize_post<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(limiter): Extension<Arc<PasswordAttemptLimiter>>,
    Query(req): Query<AuthorizeRequest>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let dpop_proof = match qid_oauth::dpop::extract_dpop_header(&headers) {
        Ok(proof) => proof,
        Err(e) => return qid_http::error_response(e),
    };
    let (mut resolved, client) =
        match resolve_and_validate_authorize_request(&state, &req, true).await {
            Ok(result) => result,
            Err(e) => return qid_http::error_response(e),
        };
    resolved.dpop_proof = dpop_proof;

    let realm_config = match state.require_realm(&client.realm_id) {
        Ok(config) => config,
        Err(e) => return qid_http::error_response(e),
    };
    if !realm_config.accepts_password_authentication() {
        return authorization_error_response(
            &state,
            &resolved,
            &client,
            "access_denied",
            "password authentication is disabled for this realm",
        );
    }

    let policy = PasswordPolicy::from_config(&realm_config.password);
    // A login is admitted before the credential lookup and before any
    // Argon2id work. The account's admission count and the realm's own
    // count are the counts of the limiter the authorization endpoint and
    // the session routes share, so both paths refuse the same logins. The
    // count follows the address the caller named, so a refusal says
    // nothing about whether an account carries it, and it issues no code.
    let Some(admission) = limiter.admit(&client.realm_id, &form.email, &policy) else {
        metrics::counter!("qid_authn_rate_limited_total", "method" => "password").increment(1);
        return authorization_error_response(
            &state,
            &resolved,
            &client,
            "temporarily_unavailable",
            "too many password attempts, try again later",
        );
    };
    let credentials = match qid_crypto::realm_password_context(&state, &client.realm_id) {
        Ok(credentials) => credentials,
        Err(error) => return qid_http::error_response(error),
    };
    let authenticator =
        Authenticator::new(state.repo.clone(), policy, state.failure_budget.clone())
            .with_credentials(credentials);
    let auth_result = match authenticator
        .authenticate_password(
            &RealmId::from(client.realm_id.clone()),
            &form.email,
            &form.password,
        )
        .await
    {
        Ok(a) => {
            // A successful login refunds exactly the admission it spent
            // on its account and on its realm.
            limiter.succeeded(admission);
            a
        }
        Err(e) => {
            // A realm that has spent its budget of failed password logins
            // is a temporary condition of the realm, not of the account
            // the caller named: the authorization server cannot handle
            // the request now. A locked account stays a refusal of the
            // password, so the answer says nothing about the account.
            if matches!(e, QidError::AttemptBudgetSpent { .. }) {
                return authorization_error_response(
                    &state,
                    &resolved,
                    &client,
                    "temporarily_unavailable",
                    "too many password attempts, try again later",
                );
            }
            return authorization_error_response(
                &state,
                &resolved,
                &client,
                "access_denied",
                "invalid credentials",
            );
        }
    };

    // `acr_values` alone stays a failed request here (stricter than the
    // voluntary OIDC Core §5.5.1.1 semantics); essential `claims` are shared.
    let session_acr = auth_result.acr.as_str();
    if let Some(ref acr_values) = resolved.acr_values {
        let requested: Vec<&str> = acr_values.split_whitespace().collect();
        if !requested.is_empty() && !requested.contains(&session_acr) {
            let msg = format!(
                "requested acr_values {acr_values} does not match session ACR {session_acr}"
            );
            return authorization_error_response(
                &state,
                &resolved,
                &client,
                "unmet_authentication_requirements",
                &msg,
            );
        }
    }
    if let Some(message) = unmet_essential_acr(resolved.claims.as_deref(), session_acr) {
        return authorization_error_response(
            &state,
            &resolved,
            &client,
            "unmet_authentication_requirements",
            &message,
        );
    }

    match qid_session::auth::push_factor_satisfied(
        state.repo.as_ref(),
        &client.realm_id.clone().into(),
        &auth_result.user.id,
        &auth_result.amr,
    )
    .await
    {
        Ok(false) => {
            return match push::start(&state, resolved, &client, &auth_result).await {
                Ok(response) => response,
                Err(e) => qid_http::error_response(e),
            };
        }
        Ok(true) => {}
        Err(e) => return qid_http::error_response(e),
    }
    let auth_time = qid_core::util::now_seconds();
    let code =
        match issue_authorization_code(&state, &client, &auth_result, auth_time, &resolved).await {
            Ok(c) => c,
            Err(e) => return qid_http::error_response(e),
        };

    match authorization_response_redirect(
        &state,
        &resolved,
        &client,
        &code,
        resolved.dpop_proof.as_deref(),
    )
    .await
    {
        Ok(response) => response,
        Err(e) => qid_http::error_response(e),
    }
}

/// Unmet essential `/id_token/acr` requirement, if any (`value`/`values`).
fn unmet_essential_acr(claims_json: Option<&str>, session_acr: &str) -> Option<String> {
    let claims_value = serde_json::from_str::<serde_json::Value>(claims_json?).ok()?;
    let acr_claim = claims_value.pointer("/id_token/acr")?;
    let essential = acr_claim
        .get("essential")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    if !essential {
        return None;
    }
    let mut requested: Vec<&str> = Vec::new();
    if let Some(value) = acr_claim.get("value").and_then(|v| v.as_str()) {
        requested.push(value);
    }
    if let Some(values) = acr_claim.get("values").and_then(|v| v.as_array()) {
        requested.extend(values.iter().filter_map(|v| v.as_str()));
    }
    if !requested.is_empty() && !requested.contains(&session_acr) {
        return Some(format!(
            "essential acr claim requires {requested:?}, session ACR is {session_acr}"
        ));
    }
    None
}

/// Whether two `claims` parameter documents conflict. Compared semantically so
/// key order and whitespace do not cause false conflicts; unparseable inputs
/// fall back to a string comparison.
fn claims_documents_conflict(first: &str, second: &str) -> bool {
    match (
        qid_core::web::parse_strict_json_value(first.as_bytes()),
        qid_core::web::parse_strict_json_value(second.as_bytes()),
    ) {
        (Ok(a), Ok(b)) => a != b,
        _ => first != second,
    }
}

/// Merge a `claims` document: absent takes it, equal keeps it, else fail.
fn merge_claims_param(target: &mut Option<String>, source: Option<String>) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    match target.as_deref() {
        None => *target = Some(source),
        Some(current) if !claims_documents_conflict(current, &source) => {}
        Some(_) => {
            return Err(bad_request("claims conflicts with request_uri payload"));
        }
    }
    Ok(())
}

/// Merge a `max_age` value: absent takes it, equal keeps it, else fail.
fn merge_max_age_param(target: &mut Option<u64>, source: Option<u64>) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    if target.is_none_or(|existing| existing == source) {
        *target = Some(source);
        Ok(())
    } else {
        Err(bad_request("max_age conflicts with request_uri payload"))
    }
}

async fn resolve_and_validate_authorize_request<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeRequest,
    consume_par: bool,
) -> QidResult<(AuthorizeParameters, Client)> {
    let (mut resolved, client) = resolve_authorize_request(state, req, consume_par).await?;
    // OIDC Core: the client's registered default max_age applies when the
    // authorization request does not carry one. An explicit value (including
    // 0) keeps precedence; both direct and PAR paths pass through here.
    if resolved.max_age.is_none() {
        resolved.max_age = client.default_max_age;
    }
    validate_authorize_request(&state.config, &resolved, &client)?;
    Ok((resolved, client))
}

async fn resolve_authorize_request<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeRequest,
    consume_par: bool,
) -> QidResult<(AuthorizeParameters, Client)> {
    let mut merged = AuthorizeParameters {
        cimd: false,
        client_id: req.client_id.clone().unwrap_or_default(),
        response_type: req.response_type.clone().unwrap_or_default(),
        redirect_uri: req.redirect_uri.clone().unwrap_or_default(),
        scope: req.scope.clone(),
        state: req.state.clone(),
        response_mode: req.response_mode.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method: req.code_challenge_method.clone(),
        resource: req.resource.clone(),
        authorization_details: req.authorization_details.clone(),
        nonce: req.nonce.clone(),
        prompt: req.prompt.clone(),
        request_uri: req.request_uri.clone(),
        max_age: req.max_age,
        acr_values: req.acr_values.clone(),
        claims: req.claims.clone(),
        dpop_proof: None,
        dpop_apv: None,
        dpop_jkt: req.dpop_jkt.clone(),
    };

    // The client of the request is resolved once. A request object names
    // the client that signed it, and the merged client id names it
    // otherwise, so the realm requirements below and the validation read
    // one client instead of resolving it again for each of them.
    let mut client = match req.request.as_deref() {
        Some(request_object) => {
            Some(merge_request_object(state, &mut merged, request_object, None).await?)
        }
        None => None,
    };

    if req.request_uri.is_none() {
        if client.is_none() {
            client = discover_client(state, &merged.client_id).await?;
            merged.cimd = client.is_some();
            if !merged.cimd {
                client = resolve_client_by_id(state, &merged.client_id).await?;
            }
        }

        // FAPI 2.0 Security Profile §5.2.3: when the realm requires a
        // signed request object, the request must carry the `request`
        // parameter (or a `request_uri` referencing a previously-pushed
        // JAR) before the merged parameters are accepted.
        if req.request.is_none() && realm_requires_signed_request_object(state, client.as_ref()) {
            return Err(bad_request(
                "signed request object is required for this realm",
            ));
        }

        // RFC 9126 client metadata sits beside the realm-wide setting:
        // the client's own flag requires a pushed request for that client
        // only, while the client's own realm setting requires it for every
        // client of that realm and no other.
        if client
            .as_ref()
            .is_some_and(|client| client.require_pushed_authorization_requests)
        {
            return Err(bad_request(
                "pushed authorization request is required for this client",
            ));
        }
        if realm_requires_pushed_authorization_request(state, client.as_ref()) {
            return Err(bad_request(
                "pushed authorization request is required for this realm",
            ));
        }
        require_authorize_fields(&merged)?;
        let client = client.ok_or_else(|| bad_request("client_id required"))?;
        return Ok((merged, client));
    }
    let request_uri = req
        .request_uri
        .as_deref()
        .ok_or_else(|| bad_request("missing request_uri"))?;
    if !request_uri.starts_with("urn:ietf:params:oauth:request_uri:") {
        return Err(bad_request("invalid request_uri"));
    }
    let par = state
        .repo
        .get_par_request(request_uri)
        .await?
        .ok_or_else(|| unauthorized("unknown request_uri"))?;
    let now = qid_core::util::now_seconds();
    if par.used {
        return Err(unauthorized("request_uri already used"));
    }
    if par.expires_at <= now {
        return Err(unauthorized("request_uri expired"));
    }
    let par_params: AuthorizeRequest = serde_json::from_value(par.params_json)
        .map_err(|e| bad_request(format!("invalid PAR payload: {e}")))?;
    if let Some(request_object) = par_params.request.as_deref() {
        client =
            Some(merge_request_object(state, &mut merged, request_object, client.as_ref()).await?);
    }
    merge_authorize_param(&mut merged.client_id, par_params.client_id, "client_id")?;
    merge_authorize_param(
        &mut merged.response_type,
        par_params.response_type,
        "response_type",
    )?;
    merge_authorize_param(
        &mut merged.redirect_uri,
        par_params.redirect_uri,
        "redirect_uri",
    )?;
    merge_optional_authorize_param(&mut merged.scope, par_params.scope, "scope")?;
    merge_optional_authorize_param(&mut merged.state, par_params.state, "state")?;
    merge_optional_authorize_param(
        &mut merged.response_mode,
        par_params.response_mode,
        "response_mode",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge,
        par_params.code_challenge,
        "code_challenge",
    )?;
    merge_optional_authorize_param(
        &mut merged.code_challenge_method,
        par_params.code_challenge_method,
        "code_challenge_method",
    )?;
    merge_optional_authorize_param(&mut merged.resource, par_params.resource, "resource")?;
    merge_optional_json_authorize_param(
        &mut merged.authorization_details,
        par_params.authorization_details,
        "authorization_details",
    )?;
    merge_optional_authorize_param(&mut merged.nonce, par_params.nonce, "nonce")?;
    merge_optional_authorize_param(&mut merged.prompt, par_params.prompt, "prompt")?;
    merge_optional_authorize_param(&mut merged.acr_values, par_params.acr_values, "acr_values")?;
    merge_claims_param(&mut merged.claims, par_params.claims)?;
    merge_max_age_param(&mut merged.max_age, par_params.max_age)?;
    merge_optional_authorize_param(&mut merged.dpop_jkt, par_params.dpop_jkt, "dpop_jkt")?;

    if merged.client_id != par.client_id {
        return Err(unauthorized("request_uri client mismatch"));
    }

    require_authorize_fields(&merged)?;
    let client = match client {
        Some(client) => client,
        None => resolve_client_by_id(state, &merged.client_id)
            .await?
            .ok_or_else(|| bad_request("client_id required"))?,
    };
    if !qid_core::oauth::client_registration_matches(par.client_registration_id.as_deref(), &client)
    {
        return Err(unauthorized("request_uri client mismatch"));
    }
    if consume_par {
        state.repo.mark_par_request_used(request_uri).await?;
    }
    Ok((merged, client))
}

async fn merge_request_object<R: Repository>(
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

fn parse_request_object_payload(request_object: &str) -> QidResult<serde_json::Value> {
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
fn realm_requires_signed_request_object<R: Repository>(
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
fn realm_requires_pushed_authorization_request<R: Repository>(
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

fn merge_optional_json_authorize_param(
    target: &mut Option<serde_json::Value>,
    source: Option<serde_json::Value>,
    name: &str,
) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    match target {
        Some(current) if current != &source => Err(bad_request(format!(
            "{name} conflicts with request_uri payload"
        ))),
        Some(_) => Ok(()),
        None => {
            *target = Some(source);
            Ok(())
        }
    }
}

fn require_authorize_fields(req: &AuthorizeParameters) -> QidResult<()> {
    if req.client_id.is_empty() {
        return Err(bad_request("client_id required"));
    }
    if req.response_type.is_empty() {
        return Err(bad_request("response_type required"));
    }
    if req.redirect_uri.is_empty() {
        return Err(bad_request("redirect_uri required"));
    }
    Ok(())
}

fn merge_authorize_param(target: &mut String, source: Option<String>, name: &str) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    if target.is_empty() {
        *target = source;
        return Ok(());
    }
    if target != &source {
        return Err(bad_request(format!(
            "{name} conflicts with request_uri payload"
        )));
    }
    Ok(())
}

fn merge_optional_authorize_param(
    target: &mut Option<String>,
    source: Option<String>,
    name: &str,
) -> QidResult<()> {
    let Some(source) = source else {
        return Ok(());
    };
    match target {
        Some(current) if current != &source => Err(bad_request(format!(
            "{name} conflicts with request_uri payload"
        ))),
        Some(_) => Ok(()),
        None => {
            *target = Some(source);
            Ok(())
        }
    }
}

impl AuthorizeParameters {
    fn explicit_scopes(&self) -> Option<Vec<String>> {
        self.scope
            .as_deref()
            .map(|s| s.split(' ').map(String::from).collect())
    }
}

async fn discover_client<R: Repository>(
    state: &SharedState<R>,
    id: &str,
) -> QidResult<Option<Client>> {
    client_metadata::resolve(state, id)
        .await
        .map_err(|error| match error {
            client_metadata::ResolutionError::Storage(e) => e,
            client_metadata::ResolutionError::Metadata(_) => {
                unauthorized("client metadata unavailable")
            }
        })
}

fn validate_authorize_request(
    config: &qid_core::config::QidConfig,
    req: &AuthorizeParameters,
    client: &Client,
) -> QidResult<()> {
    let realm = config
        .realms
        .iter()
        .find(|r| r.id == client.realm_id)
        .ok_or_else(|| {
            tracing::warn!(realm = %client.realm_id, "client references missing realm");
            QidError::Config {
                message: "authorization request is not available".to_string(),
            }
        })?;
    let oidc = &realm.protocols.oidc;
    let oauth = &realm.protocols.oauth;
    if !oidc.enabled || !oidc.authorization_code.enabled {
        return Err(bad_request("OIDC authorization code flow is disabled"));
    }

    if req.response_type != "code" {
        return Err(bad_request("unsupported response_type"));
    }
    if !matches!(
        req.response_mode.as_deref(),
        None | Some("query") | Some("form_post") | Some("jwt")
    ) {
        return Err(bad_request("unsupported response_mode"));
    }
    if oauth.jarm.enabled && req.response_mode.as_deref() != Some("jwt") {
        return Err(bad_request("JARM response_mode=jwt is required"));
    }

    if !client.redirect_uris.contains(&req.redirect_uri) {
        tracing::warn!(
            client_id = %client.client_id,
            realm = %client.realm_id,
            "authorization request redirect_uri is not registered"
        );
        return Err(unauthorized("authorization request is not allowed"));
    }
    // Storage and import paths can predate shared validation. Re-check the
    // exact registered URI here so a reserved query name cannot collide with
    // the response parameters appended below.
    if qid_core::oauth::validate_redirect_uri(&req.redirect_uri).is_err() {
        tracing::warn!(
            client_id = %client.client_id,
            realm = %client.realm_id,
            "authorization request redirect_uri failed validation"
        );
        return Err(unauthorized("authorization request is not allowed"));
    }

    if !client
        .grant_types
        .contains(&"authorization_code".to_string())
    {
        return Err(unauthorized("grant type not allowed"));
    }

    if let (Some(challenge), Some("S256")) = (
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) && !valid_code_challenge(Some("S256"), challenge)
    {
        return Err(bad_request("invalid S256 PKCE challenge"));
    }
    if req.cimd {
        let scopes = req.explicit_scopes().unwrap_or_default();
        if !client_metadata::supported(realm)
            || req.authorization_details.is_some()
            || !oauth
                .cimd_admission(&client.client_id)
                .is_some_and(|admission| admission.allows(req.resource.as_slice(), &scopes))
        {
            return Err(bad_request("invalid client metadata authorization target"));
        }
    } else if config.realms.iter().any(|r| {
        r.protocols
            .oauth
            .cimd_admission(&client.client_id)
            .is_some()
    }) {
        // A stored collision cannot enter through PAR, JAR or a continuation.
        return Err(unauthorized("authorization request is not allowed"));
    }
    if (oidc.authorization_code.pkce_required || req.cimd)
        && (req.code_challenge.as_deref().unwrap_or("").is_empty()
            || req.code_challenge_method.as_deref() != Some("S256"))
    {
        return Err(bad_request("S256 PKCE is required"));
    }
    if let Some(details) = &req.authorization_details {
        qid_core::oauth::validate_authorization_details(details)?;
    }
    if let Some(jkt) = req.dpop_jkt.as_deref() {
        qid_oauth::dpop::validate_dpop_jkt(jkt)?;
        if !oauth.dpop.enabled {
            return Err(bad_request("DPoP is disabled for client realm"));
        }
    }

    Ok(())
}

/// The client the request names, when it names one.
///
/// A request that carries no client id names no client, so the request is
/// refused for the missing parameter rather than for an unknown client.
async fn resolve_client_by_id<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> QidResult<Option<Client>> {
    if client_id.is_empty() {
        return Ok(None);
    }
    Ok(Some(find_client_across_realms(state, client_id).await?))
}

/// The realms the deployment configures.
///
/// Only these realms can serve a request, so a lookup across realms names
/// them and reads no other realm.
fn configured_realm_ids<R: Repository>(state: &SharedState<R>) -> Vec<RealmId> {
    state
        .config
        .realms
        .iter()
        .map(|realm_config| RealmId::from(realm_config.id.clone()))
        .collect()
}

async fn find_client_across_realms<R: Repository>(
    state: &SharedState<R>,
    client_id: &str,
) -> QidResult<Client> {
    // One read answers the client id in every configured realm.
    match qid_storage::lookup_client_across_realms(
        state.repo.as_ref(),
        &configured_realm_ids(state),
        client_id,
    )
    .await?
    {
        qid_storage::ClientLookup::Found(client) => Ok(*client),
        qid_storage::ClientLookup::Unknown => {
            tracing::warn!(client_id = %client_id, "authorization request client is unknown");
            Err(unauthorized("authorization request is not allowed"))
        }
        qid_storage::ClientLookup::Ambiguous => {
            tracing::warn!(client_id = %client_id, "authorization request client realm is ambiguous");
            Err(unauthorized("authorization request is not allowed"))
        }
    }
}

async fn issue_authorization_code<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    auth_result: &qid_session::auth::AuthResult,
    auth_time: u64,
    req: &AuthorizeParameters,
) -> QidResult<String> {
    let prefix = if req.cimd {
        client_metadata::CODE_PREFIX
    } else {
        "ac_"
    };
    let code = format!("{prefix}{}", ulid::Ulid::new());
    let code_hash = qid_core::util::sha256_base64url(&code);

    let realm = state
        .config
        .realms
        .iter()
        .find(|r| r.id == client.realm_id)
        .ok_or_else(|| bad_request("unknown realm"))?;
    let ttl = realm.protocols.oauth.tokens.auth_code_ttl_seconds;
    let scopes = req.explicit_scopes();
    let policy = qid_core::identity_assurance::release_policy(
        realm,
        client,
        scopes.as_deref().unwrap_or_default(),
        req.cimd,
    );
    let document = policy
        .and(req.claims.as_deref())
        .and_then(|raw| qid_core::web::parse_strict_json_value(raw.as_bytes()).ok());
    let selector = |destination: &str| {
        let fields = document
            .as_ref()?
            .get(destination)?
            .get("verified_claims")?
            .as_object()?;
        qid_core::identity_assurance::select(fields.clone(), policy?)
    };
    // Stored expiries are `i64` epoch seconds: fail closed before storage
    // when `now + ttl` leaves the signed range.
    let now = qid_core::util::now_seconds();
    let expires_at = now
        .checked_add(ttl)
        .filter(|expiry| i64::try_from(*expiry).is_ok())
        .ok_or_else(|| QidError::Internal {
            message: "authorization code expiry is out of range".to_string(),
        })?;
    let auth_code = AuthorizationCode {
        id_token_verified_claims: selector("id_token"),
        userinfo_verified_claims: selector("userinfo"),
        code_hash,
        client_id: client.client_id.clone(),
        client_registration_id: (!req.cimd).then(|| client.id.clone()),
        user_id: auth_result.user.id.clone(),
        realm_id: client.realm_id.clone(),
        redirect_uri: req.redirect_uri.clone(),
        state: req.state.clone(),
        nonce: req.nonce.clone(),
        auth_time: Some(auth_time),
        acr: Some(auth_result.acr.clone()),
        amr: auth_result.amr.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method: req.code_challenge_method.clone(),
        scopes: scopes.unwrap_or_else(|| vec![realm.protocols.oidc.default_scope.clone()]),
        resource: req.resource.iter().cloned().collect(),
        authorization_details: req.authorization_details.clone(),
        expires_at,
        used: false,
        created_at: now,
        session_id: auth_result.session_id.clone(),
        dpop_jkt: req.dpop_jkt.clone(),
    };

    if req.cimd {
        state
            .repo
            .create_cimd_authorization_code(&auth_code)
            .await?;
    } else {
        state.repo.create_authorization_code(&auth_code).await?;
    }
    Ok(code)
}

fn form_post_response(redirect_uri: &str, params: &[(&str, &str)]) -> Response {
    let fields: String = params
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<input type="hidden" name="{}" value="{}" />"#,
                escape_html_attr(k),
                escape_html_attr(v)
            )
        })
        .collect();
    let html = format!(
        r#"<!doctype html><html><body><form method="POST" action="{}">{fields}</form><script>document.forms[0].submit();</script></body></html>"#,
        escape_html_attr(redirect_uri)
    );
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
}

/// Append response parameters to a registered redirect URI without parsing
/// or normalizing it: registration uses exact string matching.
fn redirect_with_query(redirect_uri: &str, query: &str) -> String {
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{query}")
}

fn authorization_issuer<'a, R: Repository>(state: &'a SharedState<R>, client: &Client) -> &'a str {
    state
        .realm(&client.realm_id)
        .map(|realm| realm.issuer.as_str())
        .unwrap_or(&state.plan.public_base_url)
}

fn authorization_error_response<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    error: &str,
    description: &str,
) -> Response {
    if req.response_mode.as_deref() == Some("jwt") {
        match sign_jarm_response(
            state,
            req,
            client,
            vec![
                (
                    "error".to_string(),
                    serde_json::Value::String(error.to_string()),
                ),
                (
                    "error_description".to_string(),
                    serde_json::Value::String(description.to_string()),
                ),
            ],
        ) {
            Ok(response) => {
                let redirect_url = redirect_with_query(
                    &req.redirect_uri,
                    &format!("response={}", urlencoding::encode(&response)),
                );
                return Redirect::temporary(&redirect_url).into_response();
            }
            Err(e) => return qid_http::error_response(e),
        }
    }
    let mut params = vec![("error", error), ("error_description", description)];
    if let Some(state_param) = req.state.as_deref() {
        params.push(("state", state_param));
    }
    params.push(("iss", authorization_issuer(state, client)));
    if req.response_mode.as_deref() == Some("form_post") {
        return form_post_response(&req.redirect_uri, &params);
    }
    let query = params
        .iter()
        .map(|(key, value)| format!("{key}={}", urlencoding::encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    Redirect::temporary(&redirect_with_query(&req.redirect_uri, &query)).into_response()
}

fn sign_jarm_response<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    entries: Vec<(String, serde_json::Value)>,
) -> QidResult<String> {
    let issuer = authorization_issuer(state, client).to_string();
    let now = qid_core::util::now_seconds();
    let mut extra = HashMap::new();
    for (key, value) in entries {
        extra.insert(key, value);
    }
    if let Some(state_param) = &req.state {
        extra.insert(
            "state".to_string(),
            serde_json::Value::String(state_param.clone()),
        );
    }
    let response = state
        .signer
        .sign(&JwtClaims {
            iss: Some(issuer.clone()),
            sub: None,
            aud: Some(Audience::single(req.client_id.clone())),
            exp: Some((now + 60) as usize),
            nbf: Some(now as usize),
            iat: Some(now as usize),
            jti: Some(format!("jarm_{}", ulid::Ulid::new())),
            extra,
        })
        .map_err(|e| QidError::Crypto {
            message: format!("failed to sign authorization response: {e}"),
        })?;
    Ok(response)
}

async fn authorization_response_redirect<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeParameters,
    client: &Client,
    code: &str,
    dpop_header: Option<&str>,
) -> QidResult<Response> {
    if req.response_mode.as_deref() == Some("jwt") {
        let mut entries = vec![(
            "code".to_string(),
            serde_json::Value::String(code.to_string()),
        )];
        // Embed a best-effort `apv` hint when one was resolved from the
        // authorize/PAR request's DPoP header or registered JWK. The header
        // value is not proof-verified here, and the hint is not bound to the
        // key used at the token endpoint; clients must not treat it as a
        // sender-constraint assertion. docs/standards.md remains authoritative
        // for what qid does and does not claim.
        if let Some(apv) = req
            .dpop_apv
            .clone()
            .or_else(|| dpop_apv_for_request(client, dpop_header))
        {
            entries.push(("apv".to_string(), serde_json::Value::String(apv)));
        }
        let response = sign_jarm_response(state, req, client, entries)?;
        // JARM carries all response parameters, including `iss`, inside the
        // signed JWT. RFC 9207 §2.4 treats the JWT `iss` claim as satisfying
        // issuer identification, so no extra external `iss` is appended.
        let redirect_url = redirect_with_query(
            &req.redirect_uri,
            &format!("response={}", urlencoding::encode(&response)),
        );
        return Ok(Redirect::temporary(&redirect_url).into_response());
    }

    let issuer = authorization_issuer(state, client);

    if req.response_mode.as_deref() == Some("form_post") {
        let mut params = vec![("code", code), ("iss", issuer)];
        if let Some(state) = &req.state {
            params.push(("state", state));
        }
        return Ok(form_post_response(&req.redirect_uri, &params));
    }

    let mut redirect_url = redirect_with_query(
        &req.redirect_uri,
        &format!("code={}", urlencoding::encode(code)),
    );
    // RFC 9207 §2.1: include the same issuer identifier as discovery and errors.
    redirect_url.push_str(&format!("&iss={}", urlencoding::encode(issuer)));
    if let Some(state_param) = &req.state {
        redirect_url.push_str(&format!("&state={}", urlencoding::encode(state_param)));
    }
    Ok(Redirect::temporary(&redirect_url).into_response())
}

/// Build a best-effort JWK thumbprint hint for the JARM `apv` claim.
///
/// This is not a sender-constraint check: the DPoP header's signature,
/// htm/htu, nonce and freshness are not verified here, and the result is
/// not compared with any key presented later at the token endpoint. A
/// client must not infer that `apv` proves the response was produced for
/// the same key that will prove possession of the authorization code.
///
/// The hint uses two sources, in priority order:
///   1. The JWK in the `DPoP` header of the authorize or PAR request,
///      hashed without validating the proof (RFC 9449 §4.1 defines the
///      header; §10 defines code binding, which qid does not implement).
///   2. The first JWK in registered client metadata, as a static fallback.
///
/// No FAPI message-signing conformance is claimed; see docs/standards.md.
fn dpop_apv_for_request(client: &Client, dpop_header: Option<&str>) -> Option<String> {
    if let Some(proof) = dpop_header
        && let Some(jwt_thumbprint) = extract_dpop_jkt_from_proof(proof)
    {
        return Some(jwt_thumbprint);
    }
    if let Some(jwks) = client.jwks.as_object()
        && let Some(keys) = jwks.get("keys").and_then(|v| v.as_array())
    {
        for key in keys {
            if let Some(thumbprint) = jwk_thumbprint(key) {
                return Some(thumbprint);
            }
        }
    }
    None
}

fn extract_dpop_jkt_from_proof(proof: &str) -> Option<String> {
    use qid_oauth::dpop::dpop_jkt_from_proof;
    dpop_jkt_from_proof(proof).ok()
}

fn jwk_thumbprint(key: &serde_json::Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    let kty = key.get("kty")?.as_str()?;
    let mut members: BTreeMap<&str, String> = BTreeMap::new();
    members.insert("kty", kty.to_string());
    match kty {
        "EC" => {
            for member in ["crv", "x", "y"] {
                if let Some(v) = key.get(member).and_then(|v| v.as_str()) {
                    members.insert(member, v.to_string());
                } else {
                    return None;
                }
            }
        }
        "RSA" => {
            for member in ["e", "n"] {
                if let Some(v) = key.get(member).and_then(|v| v.as_str()) {
                    members.insert(member, v.to_string());
                } else {
                    return None;
                }
            }
        }
        "OKP" => {
            for member in ["crv", "x"] {
                if let Some(v) = key.get(member).and_then(|v| v.as_str()) {
                    members.insert(member, v.to_string());
                } else {
                    return None;
                }
            }
        }
        _ => return None,
    }
    let canonical = serde_json::to_string(&members).ok()?;
    let digest = Sha256::digest(canonical.as_bytes());
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest))
}

#[cfg(test)]
mod tests {
    use super::parse_request_object_payload;
    use base64::Engine;

    #[test]
    fn cimd_requires_explicit_target_and_s256_even_when_optional() {
        use serde_json::json;
        let mut config = qid_core::test_helpers::test_config();
        let realm = &mut config.realms[0];
        realm.protocols.oidc.authorization_code.pkce_required = false;
        let id = "https://app.example.com/client.json";
        let uri = "https://app.example.com/callback";
        let resource = "https://api.example.com/";
        realm.protocols.oauth.cimd_clients.push(
            serde_json::from_value(json!({
                "client_id":id,"resource":resource,"allowed_scopes":["read"],
                "timeout_seconds":1,"max_bytes":1024,"address":"8.8.8.8"
            }))
            .unwrap(),
        );
        let client = serde_json::from_value(json!({
            "id":id,"client_id":id,"realm_id":realm.id,"client_type":"public",
            "token_endpoint_auth_method":"none","redirect_uris":[uri],"grant_types":["authorization_code"]
        })).unwrap();
        let params = json!({"client_id":id,"cimd":true,"response_type":"code","redirect_uri":uri,
            "code_challenge":"a".repeat(43),"code_challenge_method":"S256","scope":"read","resource":resource});
        let validate = |p| {
            super::validate_authorize_request(&config, &serde_json::from_value(p).unwrap(), &client)
        };
        validate(params.clone()).unwrap();
        for (key, value) in [
            ("scope", json!(null)),
            ("scope", json!("read write")),
            ("resource", json!(null)),
            ("code_challenge", json!(null)),
            ("code_challenge_method", json!("plain")),
            ("authorization_details", json!([{"type":"payment"}])),
            ("redirect_uri", json!(format!("{uri}/"))),
            ("cimd", json!(false)),
        ] {
            let mut invalid = params.clone();
            invalid[key] = value;
            assert!(validate(invalid).is_err(), "{key}");
        }
    }

    #[test]
    fn cimd_boundary_admits_suffix_and_blocks_lookalikes() {
        use serde_json::json;
        let mut config = qid_core::test_helpers::test_config();
        let realm = &mut config.realms[0];
        realm.protocols.oidc.authorization_code.pkce_required = false;
        realm.protocols.oauth.resource_servers.push(
            serde_json::from_value(json!({
                "audience": "api://profile",
                "resources": ["https://api.example.com/"],
                "scopes": ["read"]
            }))
            .unwrap(),
        );
        realm.protocols.oauth.cimd_boundary = Some(
            serde_json::from_value(json!({
                "allowed_host_suffixes": ["example.com"],
                "timeout_seconds": 1,
                "max_bytes": 1024,
                "resource": "https://api.example.com/",
                "allowed_scopes": ["read"]
            }))
            .unwrap(),
        );
        assert!(qid_oauth::client_metadata::supported(realm));
        let realm_id = realm.id.clone();
        let uri = "https://sub.example.com/cb";
        let resource = "https://api.example.com/";
        for id in [
            "https://example.com/client",
            "https://sub.example.com/client",
        ] {
            let client = serde_json::from_value(json!({
                "id": id, "client_id": id, "realm_id": realm_id, "client_type": "public",
                "token_endpoint_auth_method": "none", "redirect_uris": [uri],
                "grant_types": ["authorization_code"]
            }))
            .unwrap();
            let params = json!({"client_id": id, "cimd": true, "response_type": "code",
                "redirect_uri": uri, "code_challenge": "a".repeat(43),
                "code_challenge_method": "S256", "scope": "read", "resource": resource});
            super::validate_authorize_request(
                &config,
                &serde_json::from_value(params).unwrap(),
                &client,
            )
            .unwrap();
        }
        for id in [
            "https://evil-example.com/client",
            "https://example.com.evil.com/client",
        ] {
            let client = serde_json::from_value(json!({
                "id": id, "client_id": id, "realm_id": realm_id, "client_type": "public",
                "token_endpoint_auth_method": "none", "redirect_uris": [uri],
                "grant_types": ["authorization_code"]
            }))
            .unwrap();
            let params = json!({"client_id": id, "cimd": true, "response_type": "code",
                "redirect_uri": uri, "code_challenge": "a".repeat(43),
                "code_challenge_method": "S256", "scope": "read", "resource": resource});
            assert!(
                super::validate_authorize_request(
                    &config,
                    &serde_json::from_value(params).unwrap(),
                    &client,
                )
                .is_err(),
                "{id}"
            );
        }
        // Stored path is blocked for any admitted ID.
        let stored: qid_core::models::Client = serde_json::from_value(json!({
            "id": "stored", "client_id": "https://sub.example.com/client",
            "realm_id": realm_id, "client_type": "confidential",
            "token_endpoint_auth_method": "client_secret_basic",
            "redirect_uris": [uri], "grant_types": ["authorization_code"]
        }))
        .unwrap();
        let params = json!({"client_id": "https://sub.example.com/client", "cimd": false,
            "response_type": "code", "redirect_uri": uri,
            "code_challenge": "a".repeat(43), "code_challenge_method": "S256"});
        assert!(
            super::validate_authorize_request(
                &config,
                &serde_json::from_value(params).unwrap(),
                &stored,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_duplicate_request_object_payload_members() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            br#"{"client_id":"client","redirect_uri":"https://one.example/callback","redirect_uri":"https://two.example/callback"}"#,
        );
        let error = parse_request_object_payload(&format!("header.{payload}.signature"))
            .expect_err("a duplicate payload member is rejected");
        assert!(
            error.message().contains("invalid request object payload"),
            "unexpected error: {}",
            error.message()
        );
    }
}
