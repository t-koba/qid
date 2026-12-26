use super::*;

pub(super) async fn resolve_and_validate_authorize_request<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeRequest,
    consume_par: bool,
) -> QidResult<(AuthorizeParameters, Client)> {
    let (mut resolved, client) = resolve_authorize_request(state, req).await?;
    // OIDC Core: the client's registered default max_age applies when the
    // authorization request does not carry one. An explicit value (including
    // 0) keeps precedence; both direct and PAR paths pass through here.
    if resolved.max_age.is_none() {
        resolved.max_age = client.default_max_age;
    }
    validate_authorize_request(&state.config, &resolved, &client)?;
    if consume_par && let Some(request_uri) = &resolved.request_uri {
        state
            .repo
            .mark_par_request_used(request_uri, qid_core::util::now_seconds())
            .await?;
    }
    Ok((resolved, client))
}

pub(super) async fn resolve_authorize_request<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeRequest,
) -> QidResult<(AuthorizeParameters, Client)> {
    let Some(request_uri) = req.request_uri.as_deref() else {
        let (mut params, signer) = authorization_parameters(state, req, None).await?;
        let client = direct_authorize_client(state, req, &mut params, signer).await?;
        return Ok((params, client));
    };
    if req.request.is_some() || !request_uri.starts_with("urn:ietf:params:oauth:request_uri:") {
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
    if !par.is_live_at(now) {
        return Err(unauthorized("request_uri expired"));
    }
    let par_params: AuthorizeRequest = serde_json::from_value(par.params_json)
        .map_err(|e| bad_request(format!("invalid PAR payload: {e}")))?;
    if par_params.request_uri.is_some() {
        return Err(bad_request("nested request_uri"));
    }
    let (mut merged, signer) = authorization_parameters(state, &par_params, Some(req)).await?;
    merged.request_uri = Some(request_uri.to_owned());
    require_authorize_fields(&merged)?;
    let client = match signer {
        Some(client) => client,
        None => resolve_client_by_id(state, &merged.client_id)
            .await?
            .ok_or_else(|| bad_request("client_id required"))?,
    };
    if merged.client_id != par.client_id
        || client.realm_id != par.realm_id
        || !qid_core::oauth::client_registration_matches(
            par.client_registration_id.as_deref(),
            &client,
        )
    {
        return Err(unauthorized("request_uri client mismatch"));
    }
    if par_params.request.is_none() && realm_requires_signed_request_object(state, Some(&client)) {
        return Err(bad_request(
            "signed request object is required for this realm",
        ));
    }
    Ok((merged, client))
}

pub(super) async fn authorization_parameters<R: Repository>(
    state: &SharedState<R>,
    source: &AuthorizeRequest,
    browser: Option<&AuthorizeRequest>,
) -> QidResult<(AuthorizeParameters, Option<Client>)> {
    let signed;
    let (req, signer) = if let Some(jwt) = source.request.as_deref() {
        let (mut params, client) = verify_request_object(state, jwt).await?;
        // PAR can also bind the key via a validated DPoP proof header.
        if browser.is_some() && params.dpop_jkt.is_none() {
            params.dpop_jkt = source.dpop_jkt.clone();
        }
        check_repetitions(source, &params)?;
        signed = params;
        (&signed, Some(client))
    } else {
        (source, None)
    };
    if let Some(outer) = browser {
        check_repetitions(outer, req)?;
    }
    Ok((
        AuthorizeParameters {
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
        },
        signer,
    ))
}

pub(super) async fn direct_authorize_client<R: Repository>(
    state: &SharedState<R>,
    req: &AuthorizeRequest,
    merged: &mut AuthorizeParameters,
    mut client: Option<Client>,
) -> QidResult<Client> {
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
    require_authorize_fields(merged)?;
    client.ok_or_else(|| bad_request("client_id required"))
}
