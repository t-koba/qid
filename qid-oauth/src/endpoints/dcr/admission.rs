use super::*;

pub(super) fn unsupported_par_client_metadata_response() -> Response {
    qid_http::oauth_error_response_with_description(
        axum::http::StatusCode::BAD_REQUEST,
        qid_core::error::ErrorCode::InvalidClientMetadata.as_str(),
        "the client requires PAR but PAR is disabled for its realm",
    )
}

pub(super) fn validate_callback_destinations<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    req: &DynamicClientRegistrationRequest,
) -> Option<Response> {
    let Some(realm) = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
    else {
        return Some(qid_http::error_response(QidError::Config {
            message: "registration realm configuration is unavailable".to_string(),
        }));
    };
    for (endpoint, policy) in [
        (
            req.backchannel_logout_uri.as_deref(),
            &realm.client_callback_destinations.backchannel_logout,
        ),
        (
            req.backchannel_client_notification_endpoint.as_deref(),
            &realm.client_callback_destinations.ciba_notification,
        ),
    ] {
        if let Some(endpoint) = endpoint
            && let Err(reason) = policy.authorize(endpoint)
        {
            return Some(qid_http::oauth_error_response_with_description(
                axum::http::StatusCode::BAD_REQUEST,
                qid_core::error::ErrorCode::InvalidClientMetadata.as_str(),
                &format!("callback destination denied: {reason}"),
            ));
        }
    }
    None
}

/// Stable credential identity for a metered initial access token.
///
/// The fingerprint binds the realm, the verified issuer, and the exact
/// verified `jti`; it alone is the quota key, independent of `exp`. It never
/// persists bearer bytes or the raw `jti`; `exp` is separate mutable retention
/// metadata extended to the max observed valid `exp`, while the count is shared
/// across all `exp` variants. Fresh grants need a unique `jti`, while equivalent
/// valid JWT header/signature encodings of the same claims/`jti` share one quota
/// entry.
pub(super) fn initial_access_token_fingerprint(realm: &str, issuer: &str, jti: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"qid:dcr:initial-access-token-jti:v1\0");
    for part in [realm, issuer, jti] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.finalize().into()
}
