use super::*;

pub async fn refresh_token_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    authenticated_client: &Client,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    let refresh_token = required_refresh_token(req)?;
    let mut claims = decode_refresh_token(state, refresh_token)?;
    check_refresh_audience(&claims, authenticated_client)?;
    let refresh_jti = take_refresh_jti(&mut claims)?;
    let family_id = refresh_family_id(&claims)?;
    let family = load_refresh_family(state, family_id).await?;
    check_refresh_family_client(&family, authenticated_client)?;
    check_refresh_family_revoked(&family)?;

    let now = qid_core::util::now_seconds();
    let refresh_deadline = refresh_family_deadline(state, &family, now)?;
    check_refresh_family_session(state, &family, now).await?;
    let expected_hash = verify_refresh_reuse(state, &family, &refresh_jti).await?;

    let pairwise_subject = resolve_refresh_pairwise_subject(state, authenticated_client, &family)?;
    let user = load_refresh_user(state, &family).await?;
    check_refresh_user_realm(&user, &family)?;
    let realm = find_refresh_realm(state, &family)?;
    let issuer = realm.issuer.clone();

    check_refresh_scopes_established(&family)?;
    let scopes = resolve_refresh_scopes(req, &family)?;
    check_refresh_mtls_binding(&family, cnf)?;
    check_refresh_dpop_binding(state, &family, cnf).await?;
    let family_audience = resolve_refresh_audience(realm, &family, cnf)?;

    let ttl = token_ttl(state, &family.realm_id);
    let (access_expires_at, signed_refresh_exp) =
        capped_refresh_expiries(now, refresh_deadline, &ttl)?;
    let new_refresh_jti = generate_jti();
    let new_hash = qid_core::util::sha256_base64url(&new_refresh_jti);
    rotate_refresh_hash(
        state,
        &family,
        authenticated_client,
        &expected_hash,
        &new_hash,
        refresh_deadline,
    )
    .await?;

    let access_token = build_refresh_access_token(
        &family,
        cnf,
        pairwise_subject,
        &scopes,
        &family_audience,
        &ttl,
        access_expires_at,
        now,
    );
    state.repo.create_access_token(&access_token).await?;
    let access = format_refresh_access_token(
        state,
        &issuer,
        &access_token,
        &family,
        cnf,
        &family_audience,
    )?;
    let refresh = sign_refresh(
        state,
        &issuer,
        &new_refresh_jti,
        &user,
        &family,
        now,
        signed_refresh_exp,
    )?;

    let response_cnf = cnf.or(family.sender_constraint.as_ref());
    Ok(build_refresh_response(
        access,
        refresh,
        response_cnf,
        access_expires_at,
        signed_refresh_exp,
        refresh_deadline,
        &scopes,
    ))
}

fn required_refresh_token(req: &TokenRequest) -> QidResult<&str> {
    req.refresh_token
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "refresh_token required".to_string(),
        })
}

fn decode_refresh_token<R: Repository>(
    state: &SharedState<R>,
    refresh_token: &str,
) -> QidResult<qid_core::jwt::JwtClaims> {
    state
        .signer
        .decode_signature_only(refresh_token)
        .map(|data| data.claims)
        .map_err(|e| QidError::Crypto {
            message: format!("failed to decode refresh token: {e}"),
        })
}

fn check_refresh_audience(
    claims: &qid_core::jwt::JwtClaims,
    authenticated_client: &Client,
) -> QidResult<()> {
    // RFC 6749 section 6 and RFC 9700 section 4.13: the refresh token must
    // have been issued to the authenticated caller. The `aud` claim carries
    // the original client_id; it must match the caller before any mutation
    // so foreign attempts cannot consume or revoke the owner's family.
    let refresh_aud = claims
        .aud
        .as_ref()
        .and_then(qid_core::jwt::Audience::primary)
        .ok_or_else(|| QidError::Unauthorized {
            message: "refresh token missing aud claim".to_string(),
        })?;
    if refresh_aud != authenticated_client.client_id {
        return Err(QidError::Unauthorized {
            message: "refresh token was not issued to authenticated client".to_string(),
        });
    }
    Ok(())
}

fn take_refresh_jti(claims: &mut qid_core::jwt::JwtClaims) -> QidResult<String> {
    claims.jti.take().ok_or_else(|| QidError::Crypto {
        message: "refresh token missing jti".to_string(),
    })
}

fn refresh_family_id(claims: &qid_core::jwt::JwtClaims) -> QidResult<&str> {
    claims
        .extra
        .get("family_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| QidError::BadRequest {
            message: "refresh token missing family_id".to_string(),
        })
}

async fn load_refresh_family<R: Repository>(
    state: &SharedState<R>,
    family_id: &str,
) -> QidResult<TokenFamily> {
    state
        .repo
        .get_token_family(family_id)
        .await?
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid refresh token".to_string(),
        })
}

fn check_refresh_family_client(
    family: &TokenFamily,
    authenticated_client: &Client,
) -> QidResult<()> {
    if family.client_id != authenticated_client.client_id
        || family.realm_id != authenticated_client.realm_id
        || !qid_core::oauth::client_registration_matches(
            family.client_registration_id.as_deref(),
            authenticated_client,
        )
    {
        return Err(QidError::Unauthorized {
            message: "refresh token was not issued to authenticated client".to_string(),
        });
    }
    Ok(())
}

fn check_refresh_family_revoked(family: &TokenFamily) -> QidResult<()> {
    if family.revoked {
        return Err(QidError::Unauthorized {
            message: "refresh token family revoked".to_string(),
        });
    }
    Ok(())
}

fn refresh_family_deadline<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
    now: u64,
) -> QidResult<u64> {
    // RFC 10017 section 6.3.2.3: rotation must not extend a token past the
    // initial expiration. The deadline persists with the family so later TTL
    // changes cannot extend existing grants; the rotation write pins legacy
    // families without one to issued_at plus the realm TTL.
    let refresh_deadline = match family.refresh_expires_at {
        Some(deadline) => deadline,
        None => checked_token_expiry(
            family.issued_at,
            token_ttl(state, &family.realm_id).refresh_token_ttl_seconds,
            "refresh token",
        )?,
    };
    if now >= refresh_deadline {
        return Err(QidError::Unauthorized {
            message: "refresh token family expired".to_string(),
        });
    }
    Ok(refresh_deadline)
}

async fn check_refresh_family_session<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
    now: u64,
) -> QidResult<()> {
    // Logout linkage: a family authorized in a browser session dies with
    // it. Families without a known session are unaffected; a missing,
    // revoked, or expired session fails closed without consuming the token.
    if let Some(session_id) = &family.session_id
        && !state
            .repo
            .get_session(session_id)
            .await?
            .is_some_and(|session| {
                session.realm_id == family.realm_id && session_is_active(&session, now)
            })
    {
        return Err(QidError::Unauthorized {
            message: "refresh token family session ended".to_string(),
        });
    }
    Ok(())
}

async fn verify_refresh_reuse<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
    refresh_jti: &str,
) -> QidResult<String> {
    let expected_hash = qid_core::util::sha256_base64url(refresh_jti);
    if family.current_refresh_hash != expected_hash {
        // Token theft detected: revoke the entire family to contain the breach.
        return Err(revoke_reused_family(&*state.repo, family).await);
    }
    Ok(expected_hash)
}

fn resolve_refresh_pairwise_subject<R: Repository>(
    state: &SharedState<R>,
    authenticated_client: &Client,
    family: &TokenFamily,
) -> QidResult<Option<String>> {
    let realm_config = crate::endpoints::token::oauth_realm_config(state, &family.realm_id)?;
    crate::endpoints::token::issued_pairwise_subject(
        realm_config,
        authenticated_client,
        &family.user_id,
        family.pairwise_subject.as_deref(),
    )
}

async fn load_refresh_user<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
) -> QidResult<User> {
    state
        .repo
        .get_user_by_id(&family.user_id)
        .await?
        .ok_or_else(|| QidError::NotFound {
            resource: "user".to_string(),
        })
}

fn check_refresh_user_realm(user: &User, family: &TokenFamily) -> QidResult<()> {
    if user.realm_id != family.realm_id {
        return Err(QidError::Unauthorized {
            message: "refresh token user realm mismatch".to_string(),
        });
    }
    Ok(())
}

fn find_refresh_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    family: &TokenFamily,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    state
        .config
        .realms
        .iter()
        .find(|r| r.id == family.realm_id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("realm {}", family.realm_id),
        })
}

fn check_refresh_scopes_established(family: &TokenFamily) -> QidResult<()> {
    if family.scopes.is_empty() {
        return Err(QidError::Unauthorized {
            message: "refresh token scope is not established".to_string(),
        });
    }
    Ok(())
}

fn resolve_refresh_scopes(req: &TokenRequest, family: &TokenFamily) -> QidResult<Vec<String>> {
    // RFC 6749 section 6: refresh preserves the original scope ceiling.
    // Omitted scope means the originally granted scopes; an explicit scope
    // must be a subset of that grant. The family ceiling never widens on
    // refresh, even when one access-token request narrows scope. Families
    // without trustworthy scope state fail closed and require fresh
    // authorization rather than inheriting the current default.
    match req.scope.as_deref() {
        Some(requested) => {
            let narrowed: Vec<String> = requested.split_whitespace().map(str::to_string).collect();
            for scope in &narrowed {
                if !family.scopes.contains(scope) {
                    return Err(QidError::BadRequest {
                        message: format!("requested scope {scope} exceeds granted scope"),
                    });
                }
            }
            Ok(narrowed)
        }
        None => Ok(family.scopes.clone()),
    }
}

fn check_refresh_mtls_binding(
    family: &TokenFamily,
    cnf: Option<&serde_json::Value>,
) -> QidResult<()> {
    // mTLS refresh token binding enforcement:
    // if the original token family had an x5t#S256 sender constraint,
    // the refresh request must present a matching x5t#S256.
    if let Some(sender) = &family.sender_constraint
        && sender.get("x5t#S256").is_some()
    {
        let has_matching_mtls = cnf
            .and_then(|c| c.get("x5t#S256"))
            .and_then(|v| v.as_str())
            .map(|x5t| {
                sender
                    .get("x5t#S256")
                    .and_then(|v| v.as_str())
                    .map(|orig| x5t == orig)
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if !has_matching_mtls {
            return Err(QidError::Unauthorized {
                message: "mTLS certificate binding required for refresh token".to_string(),
            });
        }
    }
    Ok(())
}

async fn check_refresh_dpop_binding<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
    cnf: Option<&serde_json::Value>,
) -> QidResult<()> {
    // DPoP refresh token binding enforcement (RFC 9449 section 5):
    // if the original token family is bound to a DPoP key and belongs to a
    // public client, the refresh request must present a matching DPoP proof.
    // Confidential families stay bound via client authentication instead.
    if let Some(sender) = &family.sender_constraint
        && sender.get("jkt").and_then(|v| v.as_str()).is_some()
    {
        let client = state
            .repo
            .get_client_by_client_id(&RealmId::from(family.realm_id.clone()), &family.client_id)
            .await?
            .ok_or_else(|| QidError::Unauthorized {
                message: "unknown client".to_string(),
            })?;
        if client.client_type == ClientType::Public {
            let expected = sender.get("jkt").and_then(|v| v.as_str()).unwrap_or("");
            let presented = cnf
                .and_then(|c| c.get("jkt"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if presented.is_empty() || !qid_core::util::constant_time_eq(expected, presented) {
                return Err(QidError::Unauthorized {
                    message: "DPoP binding required for refresh token".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn resolve_refresh_audience(
    realm: &qid_core::config::RealmConfig,
    family: &TokenFamily,
    cnf: Option<&serde_json::Value>,
) -> QidResult<Vec<String>> {
    // Re-resolve the stored target against the current realm registration
    // before consuming the refresh hash. A registered audience that was
    // removed, restricted to fewer scopes, or newly sender-constrained ends
    // the lineage instead of issuing tokens for a stale target. Only families
    // that never named a target retain the implicit client-id audience;
    // later registration of unrelated servers cannot change that grant, and
    // re-resolution never adds an audience that was not originally granted.
    // This checks only tokens minted by this refresh: access tokens already
    // issued keep their claims until expiry and are not revoked here.
    let implicit_client_audience = family.resource.is_empty()
        && family
            .audience
            .iter()
            .all(|audience| audience == &family.client_id);
    if implicit_client_audience {
        return Ok(vec![family.client_id.clone()]);
    }
    let resolved = qid_core::oauth::resolve_token_audience(
        realm,
        &family.audience,
        &family.resource,
        &family.scopes,
        cnf,
    )?;
    if resolved
        .iter()
        .any(|audience| !family.audience.contains(audience))
    {
        return Err(QidError::Unauthorized {
            message: "refresh target audience is no longer granted".to_string(),
        });
    }
    Ok(resolved)
}

fn capped_refresh_expiries(
    now: u64,
    refresh_deadline: u64,
    ttl: &qid_core::config::TokenTtlConfig,
) -> QidResult<(u64, u64)> {
    let access_expires_at = checked_capped_token_expiry(
        now,
        ttl.access_token_ttl_seconds,
        refresh_deadline,
        "access token",
    )?;
    let signed_refresh_exp = checked_capped_token_expiry(
        now,
        ttl.refresh_token_ttl_seconds,
        refresh_deadline,
        "refresh token",
    )?;
    Ok((access_expires_at, signed_refresh_exp))
}

async fn rotate_refresh_hash<R: Repository>(
    state: &SharedState<R>,
    family: &TokenFamily,
    authenticated_client: &Client,
    expected_hash: &str,
    new_hash: &str,
    refresh_deadline: u64,
) -> QidResult<()> {
    // Atomically consume the presented refresh hash before issuing anything:
    // only one overlapping redemption can win; the loser is handled as reuse
    // below and leaves no usable access token behind.
    let repo = &*state.repo;
    #[cfg(test)]
    let repo = tests::ObservedRotation(repo);
    if let Err(rotate_err) = repo
        .update_token_family_refresh_hash(
            &family.id,
            &authenticated_client.realm_id,
            expected_hash,
            new_hash,
            refresh_deadline,
        )
        .await
    {
        match rotate_err {
            QidError::NotFound { .. } => {
                return Err(QidError::Unauthorized {
                    message: "invalid refresh token".to_string(),
                });
            }
            QidError::Conflict { .. } => {
                return Err(revoke_reused_family(&*state.repo, family).await);
            }
            other => return Err(other),
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_refresh_access_token(
    family: &TokenFamily,
    cnf: Option<&serde_json::Value>,
    pairwise_subject: Option<String>,
    scopes: &[String],
    family_audience: &[String],
    ttl: &qid_core::config::TokenTtlConfig,
    expires_at: u64,
    issued_at: u64,
) -> AccessToken {
    AccessToken {
        jti: generate_jti(),
        family_id: Some(family.id.clone()),
        user_id: family.user_id.clone(),
        client_id: family.client_id.clone(),
        client_registration_id: family.client_registration_id.clone(),
        realm_id: family.realm_id.clone(),
        pairwise_subject,
        scopes: scopes.to_vec(),
        audience: family_audience.to_vec(),
        resource: family.resource.clone(),
        authorization_details: family.authorization_details.clone(),
        cnf: cnf.cloned().or(family.sender_constraint.clone()),
        auth_time: family.auth_time,
        acr: family.acr.clone(),
        amr: family.amr.clone(),
        nonce: None,
        sender_constraint: cnf.cloned().or(family.sender_constraint.clone()),
        token_format: ttl.access_token_format,
        expires_at,
        revoked: false,
        issued_at,
    }
}

fn format_refresh_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    access_token: &AccessToken,
    family: &TokenFamily,
    cnf: Option<&serde_json::Value>,
    family_audience: &[String],
) -> QidResult<String> {
    format_access_token(
        state,
        issuer,
        access_token,
        TokenIssueClaims {
            audience: Some(family_audience),
            resource: Some(&family.resource),
            authorization_details: family.authorization_details.as_ref(),
            cnf: cnf.or(family.sender_constraint.as_ref()),
            auth_time: family.auth_time,
            acr: family.acr.as_deref(),
            amr: Some(&family.amr),
            ..Default::default()
        },
    )
}

fn sign_refresh<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    new_refresh_jti: &str,
    user: &User,
    family: &TokenFamily,
    now: u64,
    signed_refresh_exp: u64,
) -> QidResult<String> {
    sign_refresh_token(
        state,
        issuer,
        new_refresh_jti,
        user,
        &family.client_id,
        Some(&family.id),
        now,
        signed_refresh_exp,
    )
}

fn build_refresh_response(
    access: String,
    refresh: String,
    response_cnf: Option<&serde_json::Value>,
    access_expires_at: u64,
    signed_refresh_exp: u64,
    refresh_deadline: u64,
    scopes: &[String],
) -> TokenResponse {
    // Report what enforcement signed, sampled at response generation (not
    // the rotation-start `now`): signed_refresh_exp is the exp actually
    // signed above and refresh_deadline already pins legacy families.
    let response_now = qid_core::util::now_seconds();
    let (refresh_token_timeout, authorization_expires_in) =
        qid_crypto::jwt::refresh_expiration_values(
            response_now,
            signed_refresh_exp,
            refresh_deadline,
        );
    TokenResponse {
        access_token: access,
        token_type: access_token_type_for_cnf(response_cnf).to_string(),
        expires_in: access_expires_at.saturating_sub(response_now),
        refresh_token: Some(refresh),
        refresh_token_timeout: Some(refresh_token_timeout),
        authorization_expires_in: Some(authorization_expires_in),
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: None,
    }
}

async fn revoke_reused_family(repo: &impl TokenRepository, family: &TokenFamily) -> QidError {
    metrics::counter!("qid_refresh_reuse_detected_total").increment(1);
    if let Err(err) = repo.revoke_token_family(&family.id, &family.realm_id).await {
        tracing::warn!(error = %err, family_id = %family.id, "revoke_token_family failed after refresh reuse detection");
    }
    QidError::Unauthorized {
        message: "invalid refresh token".to_string(),
    }
}
