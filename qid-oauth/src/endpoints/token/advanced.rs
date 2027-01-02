//! Advanced grant resolution: token exchange, JWT/SAML bearer exchange and
//! subject-token issuance.

use super::*;

const IDENTITY_CHAINING_PROFILE_CLAIM: &str = "urn:qid:identity-chaining";

/// The client realm with its static OAuth configuration, resolved once for an
/// advanced grant.
pub(super) struct AdvancedGrantRealm<'a> {
    realm: &'a qid_core::plan::RuntimeRealm,
    config: &'a qid_core::config::RealmConfig,
}

/// Subject-token state accumulated while an advanced grant is resolved.
pub(super) struct AdvancedSubject {
    user: User,
    token_scopes: Option<Vec<String>>,
    audience_ceiling: Option<Vec<String>>,
    inherited_cnf: Option<serde_json::Value>,
    inherited_pairwise_subject: Option<String>,
    self_exchange: bool,
    inherited_auth_time: Option<u64>,
    inherited_acr: Option<String>,
    inherited_amr: Vec<String>,
    actor_claim: Option<serde_json::Value>,
    pending_identity_chaining_replay: Option<(String, String, u64)>,
}

impl AdvancedSubject {
    fn new(grant_name: &str, subject_material: &str, client: &Client) -> Self {
        Self {
            user: User {
                id: format!(
                    "{}:{}",
                    grant_name,
                    qid_core::util::sha256_base64url(subject_material)
                ),
                realm_id: client.realm_id.clone(),
                email: None,
                email_verified: false,
                display_name: Some(grant_name.to_string()),
                failed_login_attempts: 0,
                locked_until: None,
                org: None,
            },
            token_scopes: None,
            // Every audience of an access-token subject is a ceiling on the exchanged
            // token, including for self-exchange. Cross-client exchange is bounded to
            // the subject audiences whose resource servers explicitly authorize the
            // requester. `None` means the subject is not an access token and has no
            // audience ceiling.
            audience_ceiling: None,
            inherited_cnf: None,
            inherited_pairwise_subject: None,
            self_exchange: false,
            inherited_auth_time: None,
            inherited_acr: None,
            inherited_amr: Vec::new(),
            actor_claim: None,
            pending_identity_chaining_replay: None,
        }
    }
}

pub(super) fn validate_advanced_requested_token_type(
    req: &TokenRequest,
    grant_name: &str,
    identity_chaining_available: bool,
) -> QidResult<()> {
    let Some(token_type) = req.requested_token_type.as_deref() else {
        return Ok(());
    };
    if token_type == "urn:ietf:params:oauth:token-type:access_token" {
        return Ok(());
    }
    if grant_name == "token-exchange"
        && identity_chaining_available
        && token_type == "urn:ietf:params:oauth:token-type:jwt"
    {
        return Ok(());
    }
    Err(QidError::BadRequest {
        message: "requested_token_type is not supported for this grant".to_string(),
    })
}

pub(super) fn advanced_subject_material<'a>(
    req: &'a TokenRequest,
    grant_name: &str,
) -> QidResult<&'a str> {
    match grant_name {
        "token-exchange" => req
            .subject_token
            .as_deref()
            .ok_or_else(|| QidError::BadRequest {
                message: "subject_token required for token exchange".to_string(),
            }),
        "jwt-bearer" | "saml2-bearer" => {
            req.assertion
                .as_deref()
                .ok_or_else(|| QidError::BadRequest {
                    message: "assertion required".to_string(),
                })
        }
        _ => Err(QidError::BadRequest {
            message: format!("unsupported advanced grant: {grant_name}"),
        }),
    }
}

pub(super) fn advanced_grant_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    client: &Client,
) -> QidResult<AdvancedGrantRealm<'a>> {
    let realm = state
        .realm(&client.realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {} not found for client", client.realm_id),
        })?;
    let config = state
        .config
        .realms
        .iter()
        .find(|candidate| candidate.id == realm.id)
        .ok_or_else(|| QidError::NotFound {
            resource: format!("realm {}", realm.id),
        })?;
    Ok(AdvancedGrantRealm { realm, config })
}

pub(super) async fn resolve_token_exchange_subject<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    proof: ExchangeProof<'_>,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let subject_token_type =
        req.subject_token_type
            .as_deref()
            .ok_or_else(|| QidError::BadRequest {
                message: "subject_token_type required for token exchange".to_string(),
            })?;
    // RFC 8693 section 4.1 nests prior actors under the current actor. Only
    // JWT-format access tokens carry an `act` claim; opaque qid access tokens
    // have no claim for decode_access_token to read, so a chained exchange of
    // an opaque subject token has no prior actor to preserve.
    let mut prior_act = None;
    match subject_token_type {
        "urn:ietf:params:oauth:token-type:access_token" => {
            resolve_access_token_subject(
                state,
                client,
                grant_realm,
                subject_material,
                subject,
                &mut prior_act,
            )
            .await?;
        }
        "urn:ietf:params:oauth:token-type:jwt" => {
            resolve_jwt_exchange_subject(state, client, grant_realm, subject_material, subject)?;
        }
        "urn:ietf:params:oauth:token-type:saml2" => {
            resolve_saml2_exchange_subject(state, grant_realm, subject_material, subject)?;
        }
        _ => {
            return Err(QidError::BadRequest {
                message: format!("unsupported subject_token_type: {subject_token_type}"),
            });
        }
    }
    validate_exchange_sender_constraint(subject.inherited_cnf.as_ref(), proof)?;
    let new_actor = validate_token_exchange_actor(state, req, &grant_realm.realm.id).await?;
    subject.actor_claim = merge_actor_claim(prior_act, new_actor)?;
    Ok(())
}

pub(super) async fn resolve_access_token_subject<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    subject: &mut AdvancedSubject,
    prior_act: &mut Option<serde_json::Value>,
) -> QidResult<()> {
    let realm = grant_realm.realm;
    let realm_config = grant_realm.config;
    let decoded = decode_access_token(state, subject_material).await?;
    if let Some(act) = decoded.act.as_ref()
        && !act.is_object()
    {
        return Err(QidError::BadRequest {
            message: "subject_token act claim must be a JSON object".to_string(),
        });
    }
    *prior_act = decoded.act.clone();
    if decoded.realm_id != realm.id {
        return Err(QidError::BadRequest {
            message: "subject_token realm does not match client realm".to_string(),
        });
    }
    if decoded.client_id == client.client_id {
        subject.self_exchange = true;
        subject.inherited_pairwise_subject = decoded.pairwise_subject.clone();
        // Self-exchange inherits the full subject audience set so a
        // delegated token cannot broaden its target on a later hop.
        subject.audience_ceiling = Some(decoded.aud.clone());
    } else {
        // Cross-client exchange may use only subject audiences whose
        // resource server explicitly authorizes this requester.
        let allowed_audiences = decoded
            .aud
            .iter()
            .filter(|audience| {
                realm_config
                    .protocols
                    .oauth
                    .resource_servers
                    .iter()
                    .any(|server| {
                        *audience == &server.audience
                            && server
                                .token_exchange_requester_client_ids
                                .iter()
                                .any(|client_id| client_id == &client.client_id)
                    })
            })
            .cloned()
            .collect::<Vec<_>>();
        if allowed_audiences.is_empty() {
            return Err(QidError::BadRequest {
                message: "subject_token is not owned by the exchange client or targeted to a resource server authorizing this requester for token exchange".to_string(),
            });
        }
        subject.audience_ceiling = Some(allowed_audiences);
    }
    subject.token_scopes = Some(
        decoded
            .scope
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    );
    subject.user = User {
        id: decoded.user_id,
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some("token-exchange subject".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    subject.inherited_cnf = decoded.cnf;
    subject.inherited_auth_time = decoded.auth_time;
    subject.inherited_acr = decoded.acr;
    subject.inherited_amr = decoded.amr;
    Ok(())
}

pub(super) fn resolve_jwt_exchange_subject<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let realm = grant_realm.realm;
    let token_url = token_endpoint_url_for_realm(state, &realm.id);
    let assertion = validate_jwt_bearer_assertion(
        state,
        client,
        &[token_url.as_str()],
        subject_material,
        qid_core::util::now_seconds(),
    )?;
    subject.user = User {
        id: oauth_jwt_subject_id(&realm.id, &assertion.issuer, &assertion.subject),
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some(format!("token-exchange subject from {}", assertion.issuer)),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    subject.inherited_cnf = assertion.cnf;
    Ok(())
}

pub(super) fn resolve_saml2_exchange_subject<R: Repository>(
    state: &SharedState<R>,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let realm = grant_realm.realm;
    let decrypted = decrypt_encrypted_saml_assertion(state, &realm.id, subject_material)
        .map_err(normalize_saml_assertion_error)?;
    let token_url = token_endpoint_url_for_realm(state, &realm.id);
    let assertion = validate_oauth_saml_bearer_assertion(
        state,
        &realm.id,
        &decrypted,
        &[token_url.as_str()],
        &token_url,
        realm.saml_clock_skew_seconds,
    )
    .map_err(normalize_saml_assertion_error)?;
    subject.user = User {
        id: oauth_saml_subject_id(&realm.id, &assertion)?,
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some(format!("token-exchange subject from {}", assertion.issuer)),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    // External SAML authentication class, not a qid-issued ACR;
    // no qid step-up or risk predicate matches it.
    subject.inherited_auth_time = assertion.auth_time;
    subject.inherited_acr = Some("urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified".to_string());
    subject.inherited_amr = vec!["saml".to_string()];
    Ok(())
}

pub(super) fn merge_actor_claim(
    prior_act: Option<serde_json::Value>,
    new_actor: Option<serde_json::Value>,
) -> QidResult<Option<serde_json::Value>> {
    match (prior_act, new_actor) {
        (Some(prior), Some(mut current)) => {
            let object = current
                .as_object_mut()
                .ok_or_else(|| QidError::BadRequest {
                    message: "actor claim must be a JSON object".to_string(),
                })?;
            object.insert("act".to_string(), prior);
            Ok(Some(current))
        }
        (prior, current) => Ok(prior.or(current)),
    }
}

pub(super) fn resolve_jwt_bearer_subject<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    proof: ExchangeProof<'_>,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let realm = grant_realm.realm;
    if req
        .subject_token_type
        .as_deref()
        .is_some_and(|token_type| token_type != "urn:ietf:params:oauth:token-type:jwt")
    {
        return Err(QidError::BadRequest {
            message: "only jwt subject_token_type is supported for jwt bearer".to_string(),
        });
    }
    let (_, unverified_claims) = parse_jwt_unverified(subject_material)?;
    let unverified_issuer = json_string_claim(&unverified_claims, "iss");
    if let Some(trusted) = unverified_issuer.as_deref().and_then(|issuer| {
        grant_realm
            .config
            .protocols
            .oauth
            .identity_chaining
            .trusted_issuers
            .iter()
            .find(|trusted| trusted.issuer == issuer)
    }) {
        if trusted.issuer == client.client_id
            || !trusted
                .requester_client_ids
                .iter()
                .any(|id| id == &client.client_id)
        {
            return Err(QidError::Unauthorized {
                message: "JWT authorization grant issuer does not authorize this client"
                    .to_string(),
            });
        }
        return resolve_identity_chaining_grant(
            state,
            grant_realm,
            subject_material,
            trusted,
            proof,
            subject,
        );
    }

    let token_url = token_endpoint_url_for_realm(state, &realm.id);
    let allowed_audiences = [realm.issuer.as_str(), token_url.as_str()];
    let assertion = validate_jwt_bearer_assertion(
        state,
        client,
        &allowed_audiences,
        subject_material,
        qid_core::util::now_seconds(),
    )?;
    subject.user = User {
        id: oauth_jwt_subject_id(&realm.id, &assertion.issuer, &assertion.subject),
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some(format!("jwt-bearer subject from {}", assertion.issuer)),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    subject.inherited_cnf = assertion.cnf;
    Ok(())
}

fn resolve_identity_chaining_grant<R: Repository>(
    state: &SharedState<R>,
    grant_realm: &AdvancedGrantRealm<'_>,
    grant: &str,
    trusted: &qid_core::config::TrustedJwtAuthorizationGrantIssuer,
    proof: ExchangeProof<'_>,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let (header, claims) = parse_jwt_unverified(grant)?;
    verify_registered_jwk_signature(grant, &header, &trusted.jwks, "identity chaining grant")?;
    let realm = grant_realm.realm;
    let issuer = json_string_claim(&claims, "iss").ok_or_else(|| QidError::Unauthorized {
        message: "identity chaining grant missing iss claim".to_string(),
    })?;
    if issuer != trusted.issuer {
        return Err(QidError::Unauthorized {
            message: "identity chaining grant issuer mismatch".to_string(),
        });
    }
    if claims
        .get(IDENTITY_CHAINING_PROFILE_CLAIM)
        .and_then(serde_json::Value::as_str)
        != Some("v1")
    {
        return Err(QidError::Unauthorized {
            message: "identity chaining grant profile marker is missing or unsupported".to_string(),
        });
    }
    let token_url = token_endpoint_url_for_realm(state, &realm.id);
    if !json_audience_is_exact(
        claims.get("aud"),
        &[realm.issuer.as_str(), token_url.as_str()],
    ) {
        return Err(QidError::Unauthorized {
            message: "identity chaining grant audience mismatch".to_string(),
        });
    }
    let now = qid_core::util::now_seconds();
    let expires_at = claims
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .filter(|expires_at| *expires_at > now)
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining grant missing or expired exp claim".to_string(),
        })?;
    let issued_at = claims
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .filter(|issued_at| *issued_at <= now.saturating_add(60) && *issued_at < expires_at)
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining grant missing or invalid iat claim".to_string(),
        })?;
    if expires_at - issued_at
        > grant_realm
            .config
            .protocols
            .oauth
            .identity_chaining
            .grant_ttl_seconds
    {
        return Err(QidError::Unauthorized {
            message: "identity chaining grant lifetime exceeds configured maximum".to_string(),
        });
    }
    if claims.get("nbf").is_some() {
        let not_before = claims
            .get("nbf")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| QidError::Unauthorized {
                message: "identity chaining grant has invalid nbf claim".to_string(),
            })?;
        if not_before > now.saturating_add(60) || not_before >= expires_at {
            return Err(QidError::Unauthorized {
                message: "identity chaining grant has an invalid validity window".to_string(),
            });
        }
    }
    let external_subject = json_string_claim(&claims, "sub")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining grant missing sub claim".to_string(),
        })?;
    let scopes = parse_identity_chaining_scope(&claims)?;
    let jti = json_string_claim(&claims, "jti")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining grant missing jti claim".to_string(),
        })?;
    let cnf = claims.get("cnf").cloned();
    validate_exchange_sender_constraint(cnf.as_ref(), proof)?;
    let actor_claim = claims.get("act").cloned();
    if actor_claim.as_ref().is_some_and(|actor| !actor.is_object()) {
        return Err(QidError::Unauthorized {
            message: "identity chaining grant act claim must be a JSON object".to_string(),
        });
    }
    subject.user = User {
        id: format!(
            "oauth-identity-chain:v1:{}",
            qid_core::util::sha256_base64url(format!(
                "{}\0{}\0{}",
                realm.id, issuer, external_subject
            ))
        ),
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some(format!("identity chaining subject from {issuer}")),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    subject.token_scopes = Some(scopes);
    subject.pending_identity_chaining_replay = Some((issuer, jti, expires_at));
    subject.inherited_cnf = cnf;
    subject.actor_claim = actor_claim;
    Ok(())
}

fn json_audience_is_exact(aud: Option<&serde_json::Value>, expected: &[&str]) -> bool {
    match aud {
        Some(serde_json::Value::String(value)) => expected.contains(&value.as_str()),
        Some(serde_json::Value::Array(values)) if values.len() == 1 => values[0]
            .as_str()
            .is_some_and(|value| expected.contains(&value)),
        _ => false,
    }
}

fn parse_identity_chaining_scope(claims: &serde_json::Value) -> QidResult<Vec<String>> {
    let scope = json_string_claim(claims, "scope")
        .filter(|scope| !scope.is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining grant missing scope claim".to_string(),
        })?;
    let scopes = scope.split(' ').map(ToOwned::to_owned).collect::<Vec<_>>();
    let mut seen = std::collections::HashSet::new();
    for item in &scopes {
        if item.is_empty()
            || !item
                .bytes()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            || !seen.insert(item)
        {
            return Err(QidError::Unauthorized {
                message: "identity chaining grant has invalid scope claim".to_string(),
            });
        }
    }
    Ok(scopes)
}

pub(super) fn resolve_saml2_bearer_subject<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
    subject: &mut AdvancedSubject,
) -> QidResult<()> {
    let realm = grant_realm.realm;
    if req
        .subject_token_type
        .as_deref()
        .is_some_and(|token_type| token_type != "urn:ietf:params:oauth:token-type:saml2")
    {
        return Err(QidError::BadRequest {
            message: "only saml2 subject_token_type is supported for saml2 bearer".to_string(),
        });
    }
    let decrypted = decrypt_encrypted_saml_assertion(state, &realm.id, subject_material)
        .map_err(normalize_saml_assertion_error)?;
    let token_url = token_endpoint_url_for_realm(state, &realm.id);
    let allowed_audiences = [realm.issuer.as_str(), token_url.as_str()];
    let assertion = validate_oauth_saml_bearer_assertion(
        state,
        &realm.id,
        &decrypted,
        &allowed_audiences,
        &token_url,
        realm.saml_clock_skew_seconds,
    )
    .map_err(normalize_saml_assertion_error)?;
    subject.user = User {
        id: oauth_saml_subject_id(&realm.id, &assertion)?,
        realm_id: realm.id.clone(),
        email: None,
        email_verified: false,
        display_name: Some(format!("saml2-bearer subject from {}", assertion.issuer)),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    // External SAML authentication class, not a qid-issued ACR; no qid
    // step-up or risk predicate matches it.
    subject.inherited_auth_time = assertion.auth_time;
    subject.inherited_acr = Some("urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified".to_string());
    subject.inherited_amr = vec!["saml".to_string()];
    Ok(())
}

pub(super) fn advanced_subject_scopes(
    req: &TokenRequest,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject: &AdvancedSubject,
) -> QidResult<Vec<String>> {
    let requested_scopes = req
        .scope
        .as_deref()
        .map(|s| s.split(' ').map(String::from).collect::<Vec<_>>());
    match (subject.token_scopes.as_ref(), requested_scopes) {
        (Some(subject_scopes), Some(requested)) => {
            if requested
                .iter()
                .any(|scope| !subject_scopes.contains(scope))
            {
                return Err(QidError::BadRequest {
                    message: "requested scope is outside subject_token scopes".to_string(),
                });
            }
            Ok(requested)
        }
        (Some(subject_scopes), None) => Ok(subject_scopes.clone()),
        (None, Some(requested)) => Ok(requested),
        (None, None) => Ok(vec![grant_realm.realm.oauth_default_scope.clone()]),
    }
}

pub(super) fn advanced_request_audiences(req: &TokenRequest) -> Vec<String> {
    req.audience
        .as_deref()
        .map(|value| {
            value
                .split(' ')
                .filter(|part| !part.is_empty())
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

pub(super) fn validate_subject_audience_ceiling(
    ceiling: Option<&[String]>,
    audiences: &[String],
) -> QidResult<()> {
    if let Some(subject_audiences) = ceiling
        && audiences
            .iter()
            .any(|audience| !subject_audiences.contains(audience))
    {
        return Err(QidError::BadRequest {
            message: "requested audience is not authorized for this token exchange".to_string(),
        });
    }
    Ok(())
}

pub(super) fn advanced_pairwise_subject(
    grant_realm: &AdvancedGrantRealm<'_>,
    client: &Client,
    subject: &AdvancedSubject,
) -> QidResult<Option<String>> {
    if subject.self_exchange {
        super::issued_pairwise_subject(
            grant_realm.config,
            client,
            &subject.user.id,
            subject.inherited_pairwise_subject.as_deref(),
        )
    } else {
        super::pairwise_sub_override(grant_realm.config, client, &subject.user.id)
    }
}

pub(super) fn advanced_token_claims<'a>(
    req: &'a TokenRequest,
    subject: &'a AdvancedSubject,
    audiences: &'a [String],
    resources: &'a [String],
    token_cnf: Option<&'a serde_json::Value>,
) -> TokenIssueClaims<'a> {
    TokenIssueClaims {
        audience: Some(audiences),
        resource: Some(resources),
        authorization_details: req.authorization_details.as_ref(),
        cnf: token_cnf,
        auth_time: subject.inherited_auth_time,
        acr: subject.inherited_acr.as_deref(),
        amr: Some(&subject.inherited_amr),
        nonce: None,
        act: subject.actor_claim.as_ref(),
        authorization_code: None,
        access_token: None,
        access_expires_at: None,
        session_id: None,
        verified_claims: None,
    }
}

pub(super) async fn issue_advanced_subject_token<R: Repository>(
    state: &SharedState<R>,
    grant_realm: &AdvancedGrantRealm<'_>,
    client: &Client,
    subject: &AdvancedSubject,
    scopes: &[String],
    claims: TokenIssueClaims<'_>,
    pairwise_subject: Option<&str>,
) -> QidResult<(String, u64)> {
    issue_access_token(
        state,
        &grant_realm.realm.issuer,
        &subject.user,
        &client.client_id,
        &grant_realm.realm.id,
        scopes,
        claims,
        pairwise_subject,
        Some(&client.id),
        None,
    )
    .await
}

pub(super) fn advanced_subject_response(
    grant_name: &str,
    scopes: &[String],
    access_token: String,
    access_expires_at: u64,
    token_cnf: Option<&serde_json::Value>,
) -> TokenResponse {
    TokenResponse {
        access_token,
        token_type: access_token_type_for_cnf(token_cnf).to_string(),
        expires_in: access_expires_at.saturating_sub(qid_core::util::now_seconds()),
        refresh_token: None,
        refresh_token_timeout: None,
        authorization_expires_in: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: (grant_name == "token-exchange")
            .then(|| "urn:ietf:params:oauth:token-type:access_token".to_string()),
    }
}

fn identity_chaining_destination<'a>(
    req: &TokenRequest,
    client: &Client,
    grant_realm: &'a AdvancedGrantRealm<'_>,
    subject: &AdvancedSubject,
) -> QidResult<(
    &'a qid_core::config::IdentityChainingDestination,
    Vec<String>,
)> {
    if !grant_realm.config.protocols.oauth.identity_chaining.enabled {
        return Err(QidError::BadRequest {
            message: "identity chaining is disabled for the realm".to_string(),
        });
    }
    if subject.audience_ceiling.is_none() {
        return Err(QidError::BadRequest {
            message: "identity chaining requires a qid access_token subject".to_string(),
        });
    }
    if req.resource.is_some() || req.authorization_details.is_some() {
        return Err(QidError::BadRequest {
            message: "identity chaining supports only an audience and scope request".to_string(),
        });
    }
    let requested_audience = req
        .audience
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "identity chaining requires one destination audience".to_string(),
        })?;
    let destination = grant_realm
        .config
        .protocols
        .oauth
        .identity_chaining
        .destinations
        .iter()
        .find(|destination| destination.issuer == requested_audience)
        .ok_or_else(|| QidError::Unauthorized {
            message: "identity chaining destination is not configured".to_string(),
        })?;
    if !destination
        .requester_client_ids
        .iter()
        .any(|client_id| client_id == &client.client_id)
    {
        return Err(QidError::Unauthorized {
            message: "client is not authorized for identity chaining destination".to_string(),
        });
    }
    let raw_scope = req
        .scope
        .as_deref()
        .filter(|scope| !scope.is_empty())
        .ok_or_else(|| QidError::BadRequest {
            message: "identity chaining requires an explicit scope".to_string(),
        })?;
    let requested_scopes = raw_scope
        .split(' ')
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    let subject_scopes = subject
        .token_scopes
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "identity chaining requires a qid access_token subject".to_string(),
        })?;
    let mut seen = std::collections::HashSet::new();
    for scope in &requested_scopes {
        if scope.is_empty()
            || !scope
                .bytes()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
            || !seen.insert(scope)
            || !subject_scopes.contains(scope)
            || !destination.scopes.contains(scope)
        {
            return Err(QidError::BadRequest {
                message: "identity chaining scope must be unique and within both source and destination policy".to_string(),
            });
        }
    }
    Ok((destination, requested_scopes))
}

fn issue_identity_chaining_grant<R: Repository>(
    state: &SharedState<R>,
    grant_realm: &AdvancedGrantRealm<'_>,
    destination: &qid_core::config::IdentityChainingDestination,
    subject: &AdvancedSubject,
    scopes: &[String],
    cnf: Option<&serde_json::Value>,
) -> QidResult<TokenResponse> {
    let secret = grant_realm
        .config
        .pairwise_subject_secret
        .as_ref()
        .ok_or_else(|| QidError::PublicConfig {
            message: format!(
                "realm {} pairwise_subject_secret is required for identity chaining",
                grant_realm.realm.id
            ),
        })?;
    let now = qid_core::util::now_seconds();
    let expires_at = now
        .checked_add(
            grant_realm
                .config
                .protocols
                .oauth
                .identity_chaining
                .grant_ttl_seconds,
        )
        .filter(|expiry| i64::try_from(*expiry).is_ok())
        .ok_or_else(|| QidError::Internal {
            message: "identity chaining grant expiry is out of range".to_string(),
        })?;
    let subject_id = qid_core::util::compute_pairwise_identifier(
        &subject.user.id,
        &destination.issuer,
        &grant_realm.realm.issuer,
        secret.as_bytes(),
        b"qid-identity-chaining-v1:",
    );
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        IDENTITY_CHAINING_PROFILE_CLAIM.to_string(),
        serde_json::Value::String("v1".to_string()),
    );
    extra.insert(
        "scope".to_string(),
        serde_json::Value::String(scopes.join(" ")),
    );
    if let Some(act) = subject.actor_claim.as_ref() {
        extra.insert("act".to_string(), act.clone());
    }
    if let Some(cnf) = cnf {
        extra.insert("cnf".to_string(), cnf.clone());
    }
    let claims = qid_crypto::JwtClaims {
        iss: Some(grant_realm.realm.issuer.clone()),
        sub: Some(subject_id),
        aud: qid_crypto::Audience::from_values(vec![destination.issuer.clone()]),
        exp: Some(expires_at as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(crate::endpoints::generate_jti()),
        extra,
    };
    let token = state
        .signer
        .sign_with_typ(&claims, "JWT")
        .map_err(|error| QidError::Crypto {
            message: format!("failed to sign identity chaining grant: {error}"),
        })?;
    Ok(TokenResponse {
        access_token: token,
        token_type: "N_A".to_string(),
        expires_in: expires_at.saturating_sub(now),
        refresh_token: None,
        refresh_token_timeout: None,
        authorization_expires_in: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        issued_token_type: Some("urn:ietf:params:oauth:token-type:jwt".to_string()),
    })
}

pub(super) async fn advanced_subject_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    grant_name: &str,
    cnf: Option<&serde_json::Value>,
    proof: ExchangeProof<'_>,
) -> QidResult<TokenResponse> {
    let grant_realm = advanced_grant_realm(state, client)?;
    validate_advanced_requested_token_type(
        req,
        grant_name,
        grant_realm.config.protocols.oauth.identity_chaining.enabled
            && !grant_realm
                .config
                .protocols
                .oauth
                .identity_chaining
                .destinations
                .is_empty(),
    )?;
    let subject_material = advanced_subject_material(req, grant_name)?;
    let mut subject = AdvancedSubject::new(grant_name, subject_material, client);
    if grant_name == "token-exchange" {
        resolve_token_exchange_subject(
            state,
            req,
            client,
            &grant_realm,
            subject_material,
            proof,
            &mut subject,
        )
        .await?;
    }
    if grant_name == "jwt-bearer" {
        resolve_jwt_bearer_subject(
            state,
            req,
            client,
            &grant_realm,
            subject_material,
            proof,
            &mut subject,
        )?;
    }
    if grant_name == "saml2-bearer" {
        resolve_saml2_bearer_subject(state, req, &grant_realm, subject_material, &mut subject)?;
    }
    if req.requested_token_type.as_deref() == Some("urn:ietf:params:oauth:token-type:jwt") {
        let (destination, scopes) =
            identity_chaining_destination(req, client, &grant_realm, &subject)?;
        let token_cnf = cnf.or(subject.inherited_cnf.as_ref());
        return issue_identity_chaining_grant(
            state,
            &grant_realm,
            destination,
            &subject,
            &scopes,
            token_cnf,
        );
    }
    let scopes = advanced_subject_scopes(req, &grant_realm, &subject)?;
    let resources = req.resource.iter().cloned().collect::<Vec<_>>();
    if let Some(details) = &req.authorization_details {
        qid_core::oauth::validate_authorization_details(details)?;
    }
    let audiences = advanced_request_audiences(req);
    let token_cnf = cnf.or(subject.inherited_cnf.as_ref());
    let audiences = qid_core::oauth::resolve_token_audience(
        grant_realm.config,
        &audiences,
        &resources,
        &scopes,
        token_cnf,
    )?;
    validate_subject_audience_ceiling(subject.audience_ceiling.as_deref(), &audiences)?;
    if let Some((issuer, jti, expires_at)) = subject.pending_identity_chaining_replay.as_ref() {
        state.assertion_replay_cache.record_assertion_jti(
            qid_core::cache::ASSERTION_SCOPE_OAUTH_IDENTITY_CHAINING,
            issuer,
            jti,
            *expires_at,
            qid_core::util::now_seconds(),
            "identity chaining grant jti already used (replay detected)",
        )?;
    }
    let pairwise_subject = advanced_pairwise_subject(&grant_realm, client, &subject)?;
    let claims = advanced_token_claims(req, &subject, &audiences, &resources, token_cnf);
    let (access_token, access_expires_at) = issue_advanced_subject_token(
        state,
        &grant_realm,
        client,
        &subject,
        &scopes,
        claims,
        pairwise_subject.as_deref(),
    )
    .await?;
    Ok(advanced_subject_response(
        grant_name,
        &scopes,
        access_token,
        access_expires_at,
        token_cnf,
    ))
}
