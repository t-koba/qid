//! OAuth 2.0 token grant handlers.

use qid_core::{
    config::RealmConfig,
    error::{QidError, QidResult},
    models::{
        AccessToken, AuthorizationCode, Client, ClientType, ServiceAccount, TokenFamily, User,
        VerifiedClaimsSelector,
    },
    pkce::verify_code_verifier,
    state::SharedState,
    tenant::RealmId,
};
use qid_crypto::TokenPair;
use qid_observability::audit::AuditEvent;
use qid_session::browser::session_is_active;
use qid_storage::prelude::*;
use std::collections::HashMap;

use super::{
    TokenIssueClaims, TokenRequest, TokenResponse, access_token_type_for_cnf,
    checked_capped_token_expiry, checked_token_expiry, format_access_token, generate_jti,
    issue_access_token, issue_id_token, issue_token_pair, sign_refresh_token, token_ttl,
};

pub async fn authorization_code_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    redeem_code(state, req, client, cnf, false).await
}

pub(super) async fn redeem_code<R: Repository>(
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
    verify_pkce(state, req, &auth_code).await?;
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
    auth_code: &AuthorizationCode,
) -> QidResult<()> {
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
    let sub_override = super::token::pairwise_sub_override(realm, client, &user.id)?;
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

pub async fn client_credentials_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    // The client is the one the token endpoint already resolved, so the
    // grant reads it no second time.
    let client_id = client.client_id.as_str();
    let realm_id = client.realm_id.clone();
    let realm_cfg = state
        .config
        .realms
        .iter()
        .find(|r| r.id == realm_id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("realm {realm_id}"),
        })?;
    let issuer = realm_cfg.issuer.clone();
    let default_scope = realm_cfg.protocols.oauth.default_scope.clone();

    let sa = resolve_service_account(state, &realm_id, client_id).await?;

    let service_user = User {
        id: sa.id.clone(),
        realm_id: sa.realm_id.clone(),
        email: None,
        email_verified: false,
        display_name: sa.description.clone(),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };

    // Persist the service user so FK constraints on access_tokens.user_id are satisfied.
    if state.repo.get_user_by_id(&service_user.id).await?.is_none() {
        state.repo.create_user(&service_user).await?;
    }

    let scopes = req
        .scope
        .as_deref()
        .map(|s| s.split(' ').map(String::from).collect())
        .unwrap_or_else(|| vec![default_scope]);
    let resources = req.resource.iter().cloned().collect::<Vec<_>>();
    if let Some(details) = &req.authorization_details {
        qid_core::oauth::validate_authorization_details(details)?;
    }
    let audiences = req
        .audience
        .as_deref()
        .map(|value| {
            value
                .split(' ')
                .filter(|part| !part.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let audiences =
        qid_core::oauth::resolve_token_audience(realm_cfg, &audiences, &resources, &scopes, cnf)?;
    let pairwise_subject =
        super::token::pairwise_sub_override(realm_cfg, client, &service_user.id)?;

    let (access_token, access_expires_at) = issue_access_token(
        state,
        &issuer,
        &service_user,
        client_id,
        &realm_id,
        &scopes,
        TokenIssueClaims {
            audience: Some(&audiences),
            resource: Some(&resources),
            authorization_details: req.authorization_details.as_ref(),
            cnf,
            auth_time: Some(qid_core::util::now_seconds()),
            acr: None,
            amr: None,
            nonce: None,
            act: None,
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
        },
        pairwise_subject.as_deref(),
        Some(&client.id),
    )
    .await?;

    log_token_issued(&realm_id, &sa.id);

    Ok(TokenResponse {
        access_token,
        token_type: access_token_type_for_cnf(cnf).to_string(),
        expires_in: access_expires_at.saturating_sub(qid_core::util::now_seconds()),
        refresh_token: None,
        refresh_token_timeout: None,
        authorization_expires_in: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: None,
    })
}

async fn resolve_service_account<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    client_id: &str,
) -> QidResult<ServiceAccount> {
    let sa = match state
        .repo
        .get_service_account_by_client_id(realm_id, client_id)
        .await?
    {
        Some(sa) => sa,
        None => {
            let mut sa = ServiceAccount {
                id: format!("service:{client_id}"),
                client_id: client_id.to_string(),
                realm_id: realm_id.to_string(),
                description: None,
                created_at: qid_core::util::now_seconds(),
            };
            let repo = &*state.repo;
            #[cfg(test)]
            let repo = tests::ObservedServiceAccount(repo);
            match repo.create_service_account(&sa).await {
                Ok(()) => sa,
                Err(QidError::Conflict { .. }) => {
                    if let Some(existing) = state
                        .repo
                        .get_service_account_by_client_id(realm_id, client_id)
                        .await?
                    {
                        existing
                    } else {
                        sa.id = format!("service2:{}:{}:{}", realm_id.len(), realm_id, client_id);
                        match repo.create_service_account(&sa).await {
                            Ok(()) => sa,
                            Err(err @ QidError::Conflict { .. }) => state
                                .repo
                                .get_service_account_by_client_id(realm_id, client_id)
                                .await?
                                .ok_or(err)?,
                            Err(err) => return Err(err),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };
    Ok(sa)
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
    let realm_config = super::token::oauth_realm_config(state, &family.realm_id)?;
    super::token::issued_pairwise_subject(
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

fn log_token_issued(realm_id: &str, subject_id: &str) {
    let event = AuditEvent {
        r#type: "token.issued".to_string(),
        time: qid_core::util::now_seconds().to_string(),
        tenant: None,
        realm: Some(realm_id.to_string()),
        subject: Some(subject_id.to_string()),
        decision: Some("issued".to_string()),
        decision_id: None,
        extra: HashMap::new(),
    };
    tracing::info!(target: "audit", "{:?}", event);
}

#[cfg(test)]
mod tests;
