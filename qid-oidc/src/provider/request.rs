use super::*;

pub(super) async fn resolve_and_validate_authorize_request<R: Repository>(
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

pub(super) async fn resolve_authorize_request<R: Repository>(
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
        let client = direct_authorize_client(state, req, &mut merged, client).await?;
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
    if !par.is_live_at(now) {
        return Err(unauthorized("request_uri expired"));
    }
    let par_params: AuthorizeRequest = serde_json::from_value(par.params_json)
        .map_err(|e| bad_request(format!("invalid PAR payload: {e}")))?;
    if let Some(request_object) = par_params.request.as_deref() {
        client =
            Some(merge_request_object(state, &mut merged, request_object, client.as_ref()).await?);
    }
    merge_par_parameters(&mut merged, par_params, &par.client_id)?;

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
        state
            .repo
            .mark_par_request_used(request_uri, qid_core::util::now_seconds())
            .await?;
    }
    Ok((merged, client))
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
