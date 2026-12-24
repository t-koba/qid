use super::*;

pub async fn authorization_code_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    redeem_code(state, req, client, cnf, false).await
}

pub(crate) async fn redeem_code<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
    cimd: bool,
) -> QidResult<TokenResponse> {
    let (code, redirect_uri) = code_and_redirect_uri(req)?;
    let auth_code = load_authorization_code(state, code).await?;
    validate_code_identity(state, client, code, redirect_uri, &auth_code, cimd)?;
    let (realm, scopes) = authorize_client_admission(state, req, client, &auth_code, cimd)?;
    check_dpop_binding(state, cnf, &auth_code).await?;
    verify_pkce(state, req, client, &auth_code).await?;
    let audiences = resolve_audiences(realm, &auth_code, &scopes, cnf, cimd);
    consume_authorization_code(state, &auth_code).await?;
    let user = load_authorization_user(state, &auth_code).await?;
    let audiences = audiences?;
    let (issuer, sub_override) = issuance_identity(realm, client, &user)?;
    let claims = token_issue_claims(&auth_code, code, &audiences, cnf);
    if cimd {
        let (access_token, access_expires_at) = issue_cimd_access_token(
            state,
            &issuer,
            &user,
            &auth_code,
            &scopes,
            claims,
            sub_override.as_deref(),
        )
        .await?;
        log_token_issued(&auth_code.realm_id, &user.id);
        return Ok(cimd_token_response(
            access_token,
            access_expires_at,
            cnf,
            &scopes,
        ));
    }
    let id_token_verified_claims =
        release_id_token_verified_claims(state, realm, client, &auth_code, &scopes, cimd).await;
    let pair = issue_token_pair_for_code(
        state,
        &issuer,
        &user,
        &auth_code,
        &client.id,
        &scopes,
        claims,
        sub_override.as_deref(),
        release_userinfo_verified_claims(realm, client, &auth_code, &scopes, cimd),
    )
    .await?;
    log_token_issued(&auth_code.realm_id, &user.id);
    let id_token = issue_id_token_for_code(
        state,
        &issuer,
        &user,
        &auth_code,
        &scopes,
        code,
        cnf,
        &pair.access_token,
        id_token_verified_claims.as_ref(),
        sub_override.as_deref(),
    )?;
    Ok(redemption_response(pair, id_token, cnf, &scopes))
}

fn code_and_redirect_uri(req: &TokenRequest) -> QidResult<(&str, Option<&str>)> {
    let code = req.code.as_deref().ok_or_else(|| QidError::BadRequest {
        message: "code required".to_string(),
    })?;
    Ok((code, req.redirect_uri.as_deref()))
}

async fn load_authorization_code<R: Repository>(
    state: &SharedState<R>,
    code: &str,
) -> QidResult<AuthorizationCode> {
    let code_hash = qid_core::util::sha256_base64url(code);
    state
        .repo
        .get_authorization_code(&code_hash)
        .await?
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid code".to_string(),
        })
}

fn validate_code_identity<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    code: &str,
    redirect_uri: Option<&str>,
    auth_code: &AuthorizationCode,
    cimd: bool,
) -> QidResult<()> {
    // A supplied redirect_uri must equal the code's. Omitting it is
    // the OAuth 2.1 draft redemption shape (draft-ietf-oauth-v2-1
    // section 4.1.3/10.2), accepted only for clients the operator
    // configured for it; PKCE alone cannot distinguish draft clients
    // from RFC 6749 clients, so every other client's codes keep the RFC
    // 6749 requirement. Draft-style omission also requires the code's
    // S256 challenge, as OAuth 2.1 requires PKCE.
    let oauth2_1_client = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == auth_code.realm_id)
        .is_some_and(|realm| {
            realm
                .protocols
                .oauth
                .oauth2_1_code_redemption_client_ids
                .iter()
                .any(|id| id == &client.client_id)
        });
    let redirect_uri_matches = match redirect_uri {
        Some(supplied) => supplied == auth_code.redirect_uri,
        None => {
            oauth2_1_client
                && auth_code.code_challenge.is_some()
                && auth_code.code_challenge_method.as_deref() == Some("S256")
        }
    };
    let identity_matches = if cimd {
        auth_code.client_registration_id.is_none()
    } else {
        qid_core::oauth::client_registration_matches(
            auth_code.client_registration_id.as_deref(),
            client,
        )
    };
    if code.starts_with(crate::client_metadata::CODE_PREFIX) != cimd
        || auth_code.used
        || auth_code.expires_at <= qid_core::util::now_seconds()
        || !redirect_uri_matches
        || auth_code.client_id != client.client_id
        || auth_code.realm_id != client.realm_id
        || !identity_matches
    {
        return Err(QidError::Unauthorized {
            message: "invalid code".to_string(),
        });
    }
    Ok(())
}

fn authorize_client_admission<'a, R: Repository>(
    state: &'a SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    auth_code: &AuthorizationCode,
    cimd: bool,
) -> QidResult<(&'a RealmConfig, Vec<String>)> {
    let scopes = auth_code.scopes.clone();
    let realm = state
        .config
        .realms
        .iter()
        .find(|r| r.id == auth_code.realm_id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("realm {}", auth_code.realm_id),
        })?;
    let admission = realm.protocols.oauth.cimd_admission(&client.client_id);
    if cimd != admission.is_some()
        || admission.is_some_and(|admission| {
            !client.redirect_uris.contains(&auth_code.redirect_uri)
                || !admission.allows(&auth_code.resource, &scopes)
                || auth_code.authorization_details.is_some()
                || req.authorization_details.is_some()
                || auth_code.code_challenge.is_none()
                || auth_code.code_challenge_method.as_deref() != Some("S256")
                || req.client_id.as_deref() != Some(client.client_id.as_str())
                || req.audience.is_some()
                || req
                    .resource
                    .as_ref()
                    .is_some_and(|r| r != admission.resource())
                || req.scope.as_ref().is_some_and(|s| s != &scopes.join(" "))
        })
    {
        return Err(QidError::Unauthorized {
            message: "invalid code".into(),
        });
    }
    Ok((realm, scopes))
}

async fn check_dpop_binding<R: Repository>(
    state: &SharedState<R>,
    cnf: Option<&serde_json::Value>,
    auth_code: &AuthorizationCode,
) -> QidResult<()> {
    // RFC 9449 section 10: a DPoP-bound code requires a token-endpoint
    // proof with the same key. Like a failed PKCE guess, a missing or
    // mismatched proof spends the code so it cannot be retried with a
    // different key. Diagnostics stay generic (`invalid_grant` on the wire).
    if let Some(expected) = auth_code.dpop_jkt.as_deref() {
        let presented = cnf
            .and_then(|value| value.get("jkt"))
            .and_then(|value| value.as_str());
        let matches = presented.is_some_and(|candidate| {
            qid_core::util::constant_time_eq(candidate.as_bytes(), expected.as_bytes())
        });
        if !matches {
            consume_authorization_code(state, auth_code).await?;
            if presented.is_none() {
                return Err(QidError::Unauthorized {
                    message: "DPoP proof is required for this authorization code".to_string(),
                });
            }
            return Err(QidError::Unauthorized {
                message: "DPoP proof key does not match authorization code".to_string(),
            });
        }
    }
    Ok(())
}

async fn verify_pkce<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    auth_code: &AuthorizationCode,
) -> QidResult<()> {
    if auth_code.code_challenge.is_none() && client.client_type == ClientType::Public {
        return Err(QidError::Unauthorized {
            message: "invalid code".to_string(),
        });
    }
    if auth_code.code_challenge.is_none()
        && (auth_code.code_challenge_method.is_some() || req.code_verifier.is_some())
    {
        return Err(QidError::Unauthorized {
            message: "invalid code_verifier".to_string(),
        });
    }
    if !verify_code_verifier(
        auth_code.code_challenge.as_deref(),
        auth_code.code_challenge_method.as_deref(),
        req.code_verifier.as_deref().unwrap_or(""),
    ) {
        // A failed guess spends the code. An interceptor that already holds
        // the code could redeem it outright, so burning it here removes the
        // ability to repeat guesses without adding a new attack.
        consume_authorization_code(state, auth_code).await?;
        return Err(QidError::Unauthorized {
            message: "invalid code_verifier".to_string(),
        });
    }
    Ok(())
}

fn resolve_audiences(
    realm: &RealmConfig,
    auth_code: &AuthorizationCode,
    scopes: &[String],
    cnf: Option<&serde_json::Value>,
    cimd: bool,
) -> QidResult<Vec<String>> {
    let audiences =
        qid_core::oauth::resolve_token_audience(realm, &[], &auth_code.resource, scopes, cnf);
    // Check the discovered client's current target before consumption, but
    // keep the existing spend-on-policy-failure behavior for registrations.
    if cimd && let Err(error) = audiences {
        return Err(error);
    }
    audiences
}

async fn consume_authorization_code<R: Repository>(
    state: &SharedState<R>,
    auth_code: &AuthorizationCode,
) -> QidResult<()> {
    let repo = &*state.repo;
    #[cfg(test)]
    let repo = tests::ObservedAuthCode(repo);
    repo.mark_authorization_code_used(auth_code).await
}

async fn load_authorization_user<R: Repository>(
    state: &SharedState<R>,
    auth_code: &AuthorizationCode,
) -> QidResult<User> {
    let user = state
        .repo
        .get_user_by_id(&auth_code.user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "user".to_string(),
        })?;
    if user.realm_id != auth_code.realm_id {
        return Err(QidError::Unauthorized {
            message: "authorization code user realm mismatch".to_string(),
        });
    }
    Ok(user)
}

fn issuance_identity(
    realm: &RealmConfig,
    client: &Client,
    user: &User,
) -> QidResult<(String, Option<String>)> {
    let issuer = realm.issuer.clone();
    let sub_override = crate::endpoints::token::pairwise_sub_override(realm, client, &user.id)?;
    Ok((issuer, sub_override))
}

fn token_issue_claims<'a>(
    auth_code: &'a AuthorizationCode,
    code: &'a str,
    audiences: &'a [String],
    cnf: Option<&'a serde_json::Value>,
) -> TokenIssueClaims<'a> {
    TokenIssueClaims {
        audience: Some(audiences),
        resource: Some(&auth_code.resource),
        authorization_details: auth_code.authorization_details.as_ref(),
        cnf,
        auth_time: auth_code.auth_time,
        acr: auth_code.acr.as_deref(),
        amr: Some(&auth_code.amr),
        nonce: auth_code.nonce.as_deref(),
        act: None,
        authorization_code: Some(code),
        access_token: None,
        access_expires_at: None,
        session_id: auth_code.session_id.as_deref(),
        verified_claims: None,
    }
}

async fn issue_cimd_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    auth_code: &AuthorizationCode,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    sub_override: Option<&str>,
) -> QidResult<(String, u64)> {
    issue_access_token(
        state,
        issuer,
        user,
        &auth_code.client_id,
        &auth_code.realm_id,
        scopes,
        claims,
        sub_override,
        None,
    )
    .await
}

fn cimd_token_response(
    access_token: String,
    access_expires_at: u64,
    cnf: Option<&serde_json::Value>,
    scopes: &[String],
) -> TokenResponse {
    TokenResponse {
        access_token,
        expires_in: access_expires_at.saturating_sub(qid_core::util::now_seconds()),
        token_type: access_token_type_for_cnf(cnf).into(),
        refresh_token: None,
        refresh_token_timeout: None,
        authorization_expires_in: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: None,
    }
}

async fn release_id_token_verified_claims<R: Repository>(
    state: &SharedState<R>,
    realm: &RealmConfig,
    client: &Client,
    auth_code: &AuthorizationCode,
    scopes: &[String],
    cimd: bool,
) -> Option<serde_json::Value> {
    // Opt-in verified_claims for the ID Token only. The stored selector is
    // narrowed against the current policy, then projected against a current
    // attestation and active exact consent grants. Absence, withdrawal and
    // lookup errors omit silently: optional claims must never fail an otherwise
    // valid redemption. Selectors and envelopes never enter access, refresh,
    // introspection, audit, or logs.
    let selector = auth_code.id_token_verified_claims.clone()?;
    let policy = qid_core::identity_assurance::release_policy(realm, client, scopes, cimd)?;
    let narrowed = qid_core::identity_assurance::select(selector.0, policy)?;
    let now = qid_core::util::now_seconds();
    let realm_id = RealmId::from(realm.id.clone());
    let snapshot = state
        .repo
        .current_ciam_attestation(&realm_id, &auth_code.user_id, now)
        .await
        .ok()??;
    let grants = state
        .repo
        .list_ciam_consent_grants(
            &realm_id,
            &auth_code.user_id,
            Some(auth_code.client_id.as_str()),
        )
        .await
        .ok()?
        .into_iter()
        .filter(|grant| {
            qid_core::oauth::client_registration_matches(
                grant.client_registration_id.as_deref(),
                client,
            )
        })
        .collect::<Vec<_>>();
    let allowed_frameworks: Vec<&str> = policy
        .allowed_frameworks
        .iter()
        .map(String::as_str)
        .collect();
    let allowed_claims: Vec<&str> = policy.allowed_claims.iter().map(String::as_str).collect();
    qid_core::identity_assurance::release(
        &serde_json::Value::Object(narrowed.0),
        Some(&snapshot),
        &qid_core::identity_assurance::Release {
            realm_id: &realm.id,
            user_id: &auth_code.user_id,
            client_id: &auth_code.client_id,
            allowed_frameworks: &allowed_frameworks,
            allowed_claims: &allowed_claims,
            grants: &grants,
            now_epoch_seconds: now,
        },
    )
}

fn release_userinfo_verified_claims(
    realm: &RealmConfig,
    client: &Client,
    auth_code: &AuthorizationCode,
    scopes: &[String],
    cimd: bool,
) -> Option<VerifiedClaimsSelector> {
    qid_core::identity_assurance::release_policy(realm, client, scopes, cimd).and_then(|policy| {
        qid_core::identity_assurance::select(auth_code.userinfo_verified_claims.clone()?.0, policy)
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "token-pair redemption keeps protocol context explicit at the call site"
)]
async fn issue_token_pair_for_code<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    auth_code: &AuthorizationCode,
    client_registration_id: &str,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    sub_override: Option<&str>,
    userinfo_verified_claims: Option<VerifiedClaimsSelector>,
) -> QidResult<TokenPair> {
    issue_token_pair(
        state,
        issuer,
        user,
        &auth_code.client_id,
        &auth_code.realm_id,
        client_registration_id,
        scopes,
        claims,
        sub_override,
        userinfo_verified_claims,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "ID-token redemption keeps protocol context explicit at the call site"
)]
fn issue_id_token_for_code<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    user: &User,
    auth_code: &AuthorizationCode,
    scopes: &[String],
    code: &str,
    cnf: Option<&serde_json::Value>,
    access_token: &str,
    verified_claims: Option<&serde_json::Value>,
    sub_override: Option<&str>,
) -> QidResult<String> {
    issue_id_token(
        state,
        issuer,
        user,
        &auth_code.client_id,
        &auth_code.realm_id,
        scopes,
        TokenIssueClaims {
            audience: None,
            resource: Some(&auth_code.resource),
            authorization_details: auth_code.authorization_details.as_ref(),
            cnf,
            auth_time: auth_code.auth_time,
            acr: auth_code.acr.as_deref(),
            amr: Some(&auth_code.amr),
            nonce: auth_code.nonce.as_deref(),
            act: None,
            authorization_code: Some(code),
            access_token: Some(access_token),
            access_expires_at: None,
            session_id: None,
            verified_claims,
        },
        sub_override,
    )
}

fn redemption_response(
    pair: TokenPair,
    id_token: String,
    cnf: Option<&serde_json::Value>,
    scopes: &[String],
) -> TokenResponse {
    TokenResponse::from_pair(
        pair,
        cnf,
        Some(id_token),
        scopes,
        qid_core::util::now_seconds(),
    )
}
