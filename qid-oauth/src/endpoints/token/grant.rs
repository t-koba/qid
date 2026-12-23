use super::*;

pub(super) fn ensure_supported_grant_type(grant_type: &str) -> Result<(), TokenEndpointError> {
    if !is_supported_grant_type(grant_type) {
        return Err(TokenEndpointError::unsupported_grant_type());
    }
    Ok(())
}

/// Run the grant and record its duration and, on success, its issuance count.
pub(super) async fn issue_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
    exchange_proof: ExchangeProof<'_>,
    cimd: bool,
) -> Result<TokenResponse, TokenEndpointError> {
    let metric_start = std::time::Instant::now();
    let metric_grant_type = metric_grant_type_label(&req.grant_type);
    let metric_realm = client.realm_id.clone();
    let result = dispatch_grant(state, req, client, cnf, exchange_proof, cimd).await;
    record_token_metrics(
        metric_start,
        metric_grant_type,
        metric_realm,
        result.is_ok(),
    );
    result.map_err(categorize_grant_error)
}

pub(super) async fn dispatch_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
    exchange_proof: ExchangeProof<'_>,
    cimd: bool,
) -> Result<TokenResponse, QidError> {
    match req.grant_type.as_str() {
        "authorization_code" => {
            super::super::token_grant::redeem_code(state, req, client, cnf, cimd).await
        }
        "client_credentials" => client_credentials_grant(state, req, client, cnf).await,
        "refresh_token" => refresh_token_grant(state, req, client, cnf).await,
        "urn:ietf:params:oauth:grant-type:token-exchange" => {
            advanced_subject_grant(state, req, client, "token-exchange", cnf, exchange_proof).await
        }
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => {
            advanced_subject_grant(state, req, client, "jwt-bearer", cnf, exchange_proof).await
        }
        "urn:ietf:params:oauth:grant-type:saml2-bearer" => {
            advanced_subject_grant(state, req, client, "saml2-bearer", cnf, exchange_proof).await
        }
        "urn:ietf:params:oauth:grant-type:device_code" => device_code_grant(state, req, cnf).await,
        "urn:openid:params:grant-type:ciba" => ciba_grant(state, req, cnf).await,
        _ => Err(QidError::BadRequest {
            message: "unsupported grant_type".to_string(),
        }),
    }
}

pub(super) fn record_token_metrics(
    metric_start: std::time::Instant,
    metric_grant_type: &'static str,
    metric_realm: String,
    issued: bool,
) {
    metrics::histogram!(
        "qid_token_issue_duration_seconds",
        "grant_type" => metric_grant_type,
        "realm" => metric_realm.clone()
    )
    .record(metric_start.elapsed().as_secs_f64());
    if issued {
        metrics::counter!(
            "qid_token_issued_total",
            "grant_type" => metric_grant_type,
            "realm" => metric_realm
        )
        .increment(1);
    }
}

pub(super) fn metric_grant_type_label(grant_type: &str) -> &'static str {
    match grant_type {
        "authorization_code" => "authorization_code",
        "client_credentials" => "client_credentials",
        "refresh_token" => "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange" => "token_exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer" => "jwt_bearer",
        "urn:ietf:params:oauth:grant-type:saml2-bearer" => "saml2_bearer",
        "urn:ietf:params:oauth:grant-type:device_code" => "device_code",
        "urn:openid:params:grant-type:ciba" => "ciba",
        _ => "other",
    }
}

/// Sender proofs presented by the token-exchange request itself.
#[derive(Clone, Copy)]
pub(super) struct ExchangeProof<'a> {
    pub(super) dpop_jkt: Option<&'a str>,
    pub(super) mtls_x5t_s256: Option<&'a str>,
}

/// qid token-exchange policy: a constrained subject may be exchanged only
/// when the exchange proves every sender constraint the subject carries.
/// Unknown or malformed `cnf` members fail closed; an unconstrained subject
/// may acquire a fresh proof. This is not a general RFC 8693 requirement.
pub(super) fn validate_exchange_sender_constraint(
    inherited_cnf: Option<&serde_json::Value>,
    proof: ExchangeProof<'_>,
) -> QidResult<()> {
    let Some(cnf) = inherited_cnf else {
        return Ok(());
    };
    let Some(members) = cnf.as_object() else {
        return Err(QidError::Unauthorized {
            message: "subject_token cnf must be an object".to_string(),
        });
    };
    if members.is_empty() {
        return Err(QidError::Unauthorized {
            message: "subject_token cnf has no supported sender constraint".to_string(),
        });
    }
    for (member, expected) in members {
        let (presented, proof_name) = match member.as_str() {
            "jkt" => (proof.dpop_jkt, "DPoP proof jkt"),
            "x5t#S256" => (proof.mtls_x5t_s256, "mTLS certificate thumbprint"),
            _ => {
                return Err(QidError::Unauthorized {
                    message: format!("unsupported subject_token cnf member: {member}"),
                });
            }
        };
        let expected = expected.as_str().ok_or_else(|| QidError::Unauthorized {
            message: format!("invalid subject_token cnf member: {member}"),
        })?;
        let presented = presented.ok_or_else(|| QidError::Unauthorized {
            message: format!("token exchange requires matching {proof_name} for subject_token cnf"),
        })?;
        if presented != expected {
            return Err(QidError::Unauthorized {
                message: format!("token exchange {proof_name} does not match subject_token cnf"),
            });
        }
    }
    Ok(())
}

pub(super) async fn validate_token_exchange_actor<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    realm_id: &str,
) -> QidResult<Option<serde_json::Value>> {
    let Some(actor_token) = req.actor_token.as_deref() else {
        if req.actor_token_type.is_some() {
            return Err(QidError::BadRequest {
                message: "actor_token required when actor_token_type is present".to_string(),
            });
        }
        return Ok(None);
    };
    let actor_token_type = req
        .actor_token_type
        .as_deref()
        .ok_or_else(|| QidError::BadRequest {
            message: "actor_token_type required when actor_token is present".to_string(),
        })?;
    match actor_token_type {
        "urn:ietf:params:oauth:token-type:access_token" => {
            let decoded = decode_access_token(state, actor_token).await?;
            if decoded.realm_id != realm_id {
                return Err(QidError::BadRequest {
                    message: "actor_token realm does not match client realm".to_string(),
                });
            }
            Ok(Some(serde_json::json!({
                "sub": decoded.user_id,
                "client_id": decoded.client_id,
                "scope": decoded.scope
            })))
        }
        "urn:ietf:params:oauth:token-type:jwt" => {
            let _ = actor_token;
            Err(QidError::Unauthorized {
                message: "external actor JWT token exchange requires configured issuer, JWKS, and audience trust".to_string(),
            })
        }
        "urn:ietf:params:oauth:token-type:saml2" => {
            let decrypted = decrypt_encrypted_saml_assertion(state, realm_id, actor_token)
                .map_err(normalize_saml_assertion_error)?;
            let realm = state.realm(realm_id).ok_or_else(|| QidError::Config {
                message: format!("realm {realm_id} not found for actor token"),
            })?;
            let token_url = token_endpoint_url_for_realm(state, realm_id);
            let assertion = validate_oauth_saml_bearer_assertion(
                state,
                realm_id,
                &decrypted,
                &[token_url.as_str()],
                &token_url,
                realm.saml_clock_skew_seconds,
            )
            .map_err(normalize_saml_assertion_error)?;
            let subject_id = oauth_saml_subject_id(realm_id, &assertion)?;
            Ok(Some(serde_json::json!({
                "sub": subject_id,
                "iss": assertion.issuer,
            })))
        }
        _ => Err(QidError::BadRequest {
            message: format!("unsupported actor_token_type: {actor_token_type}"),
        }),
    }
}
