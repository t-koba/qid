use super::*;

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

pub(super) async fn authorize_with_browser_session<R: Repository>(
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
    if session.realm_id != client.realm_id || !session.is_active(now) {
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
        state
            .repo
            .mark_par_request_used(request_uri, qid_core::util::now_seconds())
            .await?;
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

pub(super) fn login_challenge_response(
    resolved: AuthorizeParameters,
    realm: &RuntimeRealm,
) -> Response {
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

pub(super) fn prompt_requires_login(prompt: Option<&str>) -> bool {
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
