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
    ExtensionGrant {
        diagnostic: QidError,
        error: &'static str,
        description: &'static str,
    },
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
        TokenEndpointError::ExtensionGrant {
            diagnostic,
            error,
            description,
        } => categorical_token_error(
            nonce.as_deref(),
            StatusCode::BAD_REQUEST,
            error,
            description,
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
