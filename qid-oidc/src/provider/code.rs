use super::*;

pub(super) async fn issue_authorization_code<R: Repository>(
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
        redemption: None,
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
