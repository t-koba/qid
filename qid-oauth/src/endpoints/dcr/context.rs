use super::admission::initial_access_token_fingerprint;
use super::management::extract_bearer_token;
use super::*;

/// Resolve the realm and admission context for a registration request: from
/// its initial access token, or from the one realm open registration allows.
pub(super) fn resolve_registration_context<'a, R: Repository>(
    state: &'a SharedState<R>,
    headers: &HeaderMap,
) -> QidResult<(
    &'a RuntimeRealm,
    Option<DcrInitialAccessTokenUse>,
    Option<usize>,
)> {
    match extract_bearer_token(headers)? {
        Some(token) => initial_access_token_registration_context(state, token),
        None => open_registration_context(state),
    }
}

pub(super) fn initial_access_token_registration_context<'a, R: Repository>(
    state: &'a SharedState<R>,
    token: &str,
) -> QidResult<(
    &'a RuntimeRealm,
    Option<DcrInitialAccessTokenUse>,
    Option<usize>,
)> {
    let claims = decode_initial_access_token(state, token)?;
    // Validate the initial access token claims.
    let now = qid_core::util::now_seconds() as usize;
    let exp = initial_access_token_expiry(&claims, now)?;
    reject_initial_access_token_not_yet_valid(&claims, now)?;
    // The aud claim must match the DCR endpoint.
    let issuer = claims.iss.as_deref().unwrap_or("");
    validate_initial_access_token_audience(state, &claims, issuer)?;
    let realm = registration_realm(state, issuer)?;
    let dcr = enabled_dynamic_client_registration(state, &realm.id)?;
    // Without a configured cap the token is unmetered and needs no `jti`.
    // With a cap, the verified `jti` is the stable grant identity.
    let token_use = initial_access_token_use(dcr, &claims, exp, &realm.id, issuer)?;
    Ok((realm, token_use, None))
}

pub(super) fn decode_initial_access_token<R: Repository>(
    state: &SharedState<R>,
    token: &str,
) -> QidResult<JwtClaims> {
    state
        .signer
        .decode_signature_only(token)
        .map(|data| data.claims)
        .map_err(|_| QidError::Unauthorized {
            message: "invalid initial access token".to_string(),
        })
}

pub(super) fn initial_access_token_expiry(claims: &JwtClaims, now: usize) -> QidResult<usize> {
    let Some(exp) = claims.exp else {
        return Err(QidError::Unauthorized {
            message: "initial access token must have an exp claim".to_string(),
        });
    };
    if exp <= now {
        return Err(QidError::Unauthorized {
            message: "initial access token has expired".to_string(),
        });
    }
    Ok(exp)
}

pub(super) fn reject_initial_access_token_not_yet_valid(
    claims: &JwtClaims,
    now: usize,
) -> QidResult<()> {
    if let Some(nbf) = claims.nbf
        && nbf > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "initial access token is not yet valid".to_string(),
        });
    }
    Ok(())
}

pub(super) fn validate_initial_access_token_audience<R: Repository>(
    state: &SharedState<R>,
    claims: &JwtClaims,
    issuer: &str,
) -> QidResult<()> {
    let dcr_url = format!(
        "{}{}",
        issuer.trim_end_matches('/'),
        state.paths.dynamic_client_registration
    );
    if let Some(aud) = &claims.aud {
        if !aud.contains(&dcr_url) {
            return Err(QidError::Unauthorized {
                message: "initial access token audience mismatch".to_string(),
            });
        }
    } else {
        return Err(QidError::Unauthorized {
            message: "initial access token must have an aud claim".to_string(),
        });
    }
    Ok(())
}

pub(super) fn registration_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    issuer: &str,
) -> QidResult<&'a RuntimeRealm> {
    state
        .plan
        .realms
        .iter()
        .find(|realm| realm.issuer == issuer)
        .ok_or_else(|| QidError::Unauthorized {
            message: "invalid initial access token issuer".to_string(),
        })
}

pub(super) fn enabled_dynamic_client_registration<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: &str,
) -> QidResult<&'a DynamicClientRegistrationConfig> {
    state
        .config
        .realms
        .iter()
        .find(|config| config.id == realm_id)
        .map(|config| &config.protocols.oauth.dynamic_client_registration)
        .filter(|dcr| dcr.enabled)
        .ok_or_else(|| QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        })
}

pub(super) fn initial_access_token_use(
    dcr: &DynamicClientRegistrationConfig,
    claims: &JwtClaims,
    exp: usize,
    realm_id: &str,
    issuer: &str,
) -> QidResult<Option<DcrInitialAccessTokenUse>> {
    match dcr.initial_access_token_max_registrations {
        None => Ok(None),
        Some(limit) => {
            let Some(jti) = claims.jti.as_deref() else {
                return Err(QidError::Unauthorized {
                    message: "initial access token must have a jti claim".to_string(),
                });
            };
            if jti.trim().is_empty() {
                return Err(QidError::Unauthorized {
                    message: "initial access token must have a jti claim".to_string(),
                });
            }
            Ok(Some(DcrInitialAccessTokenUse {
                fingerprint: initial_access_token_fingerprint(realm_id, issuer, jti),
                expires_at: exp as u64,
                limit,
            }))
        }
    }
}

pub(super) fn open_registration_context<R: Repository>(
    state: &SharedState<R>,
) -> QidResult<(
    &RuntimeRealm,
    Option<DcrInitialAccessTokenUse>,
    Option<usize>,
)> {
    let mut open_realms = state.config.realms.iter().filter(|realm| {
        realm.protocols.oauth.dynamic_client_registration.enabled
            && realm
                .protocols
                .oauth
                .dynamic_client_registration
                .allow_open_registration
    });
    let Some(open_realm) = open_realms.next() else {
        return Err(no_open_registration_realm_error(state));
    };
    if open_realms.next().is_some() {
        return Err(QidError::Unauthorized {
            message:
                "initial access token is required when multiple realms allow open registration"
                    .to_string(),
        });
    }
    let open_cap = open_registration_cap(open_realm);
    match state.realm(&open_realm.id) {
        Some(realm) => Ok((realm, None, open_cap)),
        None => Err(QidError::Config {
            message: format!("realm {} is not available at runtime", open_realm.id),
        }),
    }
}

pub(super) fn no_open_registration_realm_error<R: Repository>(state: &SharedState<R>) -> QidError {
    if !state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oauth.dynamic_client_registration.enabled)
    {
        return QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        };
    }
    QidError::Unauthorized {
        message: "initial access token is required for dynamic client registration".to_string(),
    }
}

pub(super) fn open_registration_cap(open_realm: &RealmConfig) -> Option<usize> {
    open_realm
        .protocols
        .oauth
        .dynamic_client_registration
        .open_registration_max_clients
        .map(|cap| cap.get())
}
