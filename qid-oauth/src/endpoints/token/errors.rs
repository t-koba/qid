use super::*;

/// A small, explicit set of token endpoint failures uses stable OAuth error
/// values. Every other failure keeps qid's ordinary error response.
pub(crate) enum TokenEndpointError {
    MetadataUnavailable,
    InvalidClient(QidError),
    InvalidRequest(QidError),
    InvalidGrant(QidError),
    MalformedRequest(QidError),
    UnauthorizedClient(QidError),
    UnsupportedGrantType(QidError),
    InvalidScope(QidError),
    ServerError(QidError),
    Other(QidError),
}

impl TokenEndpointError {
    pub(super) fn malformed(message: impl Into<String>) -> Self {
        Self::MalformedRequest(QidError::BadRequest {
            message: message.into(),
        })
    }

    pub(super) fn unsupported_grant_type() -> Self {
        Self::UnsupportedGrantType(QidError::BadRequest {
            message: "unsupported grant_type".to_string(),
        })
    }
}

impl From<QidError> for TokenEndpointError {
    fn from(err: QidError) -> Self {
        Self::Other(err)
    }
}

/// Map an endpoint error to its wire response. The shared error response
/// still owns every category outside the explicit endpoint-local mapping,
/// including its 401 Bearer challenge.
pub(super) fn token_error_response<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    error: TokenEndpointError,
    challenge_dpop_nonce: bool,
) -> Response {
    let nonce = challenge_dpop_nonce
        .then(|| {
            state
                .dpop_state
                .issue_nonce(qid_core::util::now_seconds())
                .ok()
        })
        .flatten();
    match error {
        TokenEndpointError::MetadataUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error":"temporarily_unavailable"})),
        )
            .into_response(),
        TokenEndpointError::InvalidClient(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Client authentication failed.",
            authorization_challenge(headers),
            diagnostic,
        ),
        TokenEndpointError::InvalidRequest(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request is malformed or uses more than one client authentication method.",
            None,
            diagnostic,
        ),
        TokenEndpointError::InvalidGrant(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "The presented grant credential is invalid, expired, revoked, or does not match the request.",
            None,
            diagnostic,
        ),
        TokenEndpointError::MalformedRequest(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request is missing a required parameter or is otherwise malformed.",
            None,
            diagnostic,
        ),
        TokenEndpointError::UnauthorizedClient(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "The client is not authorized to use the requested grant type.",
            None,
            diagnostic,
        ),
        TokenEndpointError::UnsupportedGrantType(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "The requested grant type is not supported.",
            None,
            diagnostic,
        ),
        TokenEndpointError::InvalidScope(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "The requested scope exceeds the scope allowed for this grant.",
            None,
            diagnostic,
        ),
        TokenEndpointError::ServerError(diagnostic) => categorical_token_error(
            nonce.as_deref(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "The authorization server encountered an unexpected condition that prevented it from fulfilling the request.",
            None,
            diagnostic,
        ),
        TokenEndpointError::Other(err) if challenge_dpop_nonce => {
            qid_http::dpop_nonce_error_response(err, nonce.as_deref())
        }
        TokenEndpointError::Other(err) => qid_http::error_response(err),
    }
}

pub(super) fn categorical_token_error(
    nonce: Option<&str>,
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    challenge: Option<String>,
    diagnostic: QidError,
) -> Response {
    tracing::debug!(error = %diagnostic, oauth_error = error, "token request rejected");
    let mut response = qid_http::oauth_error_response_with_description(status, error, description);
    if let Some(challenge) = challenge
        && let Ok(value) = HeaderValue::from_str(&challenge)
    {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    if let Some(nonce) = nonce
        && let Ok(value) = HeaderValue::from_str(nonce)
    {
        response.headers_mut().insert("DPoP-Nonce", value);
    }
    response
}

/// Challenge with the scheme actually presented by the client, never with a
/// Bearer resource-server challenge. An ambiguous or malformed Authorization
/// field yields no challenge at all.
pub(super) fn authorization_challenge(headers: &HeaderMap) -> Option<String> {
    let value = qid_http::sole_header_value(headers, &AUTHORIZATION).ok()??;
    let value = value.trim_ascii_start();
    let end = value
        .bytes()
        .position(|byte| byte.is_ascii_whitespace())
        .unwrap_or(value.len());
    let scheme = &value[..end];
    if !qid_core::util::is_cookie_name_token(scheme) {
        return None;
    }
    let scheme = if scheme.eq_ignore_ascii_case("Basic") {
        "Basic"
    } else {
        scheme
    };
    Some(format!("{scheme} realm=\"qid\""))
}

pub(super) fn categorize_grant_error(err: QidError) -> TokenEndpointError {
    // These are the RFC 6749 §5.2 invalid-grant conditions for the base
    // authorization-code and refresh-token flows. Extension grants keep their
    // own authorization_pending, slow_down and expired_token values.
    const INVALID_GRANT_MESSAGES: &[&str] = &[
        "invalid code",
        "invalid code_verifier",
        "DPoP proof is required for this authorization code",
        "DPoP proof key does not match authorization code",
        "authorization code user realm mismatch",
        "invalid refresh token",
        "refresh token was not issued to authenticated client",
        "refresh token family revoked",
        "refresh token family expired",
        "refresh token family session ended",
        "refresh token user realm mismatch",
    ];
    let invalid_grant_credential = match &err {
        QidError::Unauthorized { message } => {
            INVALID_GRANT_MESSAGES.contains(&message.as_str())
                || message == "refresh token missing aud claim"
                || message == INVALID_SAML_ASSERTION
                || message.starts_with("jwt bearer assertion ")
                || message.starts_with("invalid JWT ")
        }
        QidError::Crypto { message } => {
            message.starts_with("failed to decode refresh token: ")
                || message == "refresh token missing jti"
        }
        QidError::BadRequest { message } => {
            message == "refresh token missing family_id"
                || message.starts_with("jwt bearer assertion ")
        }
        _ => false,
    };
    if invalid_grant_credential {
        return TokenEndpointError::InvalidGrant(err);
    }
    if let QidError::Internal { .. } = &err {
        return TokenEndpointError::ServerError(err);
    }
    let QidError::BadRequest { message } = &err else {
        return TokenEndpointError::Other(err);
    };
    if message == "unsupported grant_type" {
        return TokenEndpointError::UnsupportedGrantType(err);
    }
    if message == "requested scope is outside subject_token scopes"
        || message.ends_with(" exceeds granted scope")
    {
        return TokenEndpointError::InvalidScope(err);
    }
    let malformed_parameter = matches!(
        message.as_str(),
        "code required"
            | "refresh_token required"
            | "assertion required"
            | "subject_token required for token exchange"
            | "subject_token_type required for token exchange"
            | "actor_token required when actor_token_type is present"
            | "actor_token_type required when actor_token is present"
            | "only access_token requested_token_type is supported"
            | "only jwt subject_token_type is supported for jwt bearer"
            | "only saml2 subject_token_type is supported for saml2 bearer"
    ) || message.starts_with("unsupported advanced grant: ")
        || message.starts_with("unsupported subject_token_type: ")
        || message.starts_with("unsupported actor_token_type: ");
    if malformed_parameter {
        return TokenEndpointError::MalformedRequest(err);
    }
    TokenEndpointError::Other(err)
}
