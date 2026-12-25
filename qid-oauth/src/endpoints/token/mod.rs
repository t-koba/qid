use axum::{
    Form, Json,
    extract::{State, rejection::FormRejection},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
};
use qid_core::{
    error::{ErrorCode, QidError, QidResult},
    jwt::parse_jwt_unverified,
    models::{Client, ClientType, User},
    oauth::is_supported_grant_type,
    state::SharedState,
    util::decode_basic_credential_component,
};
use qid_crypto::jwt::verify_registered_jwk_signature;
use qid_storage::prelude::*;
use serde_json::Map;
use std::sync::Arc;

use super::{
    TokenIssueClaims, TokenRequest, TokenResponse, access_token_type_for_cnf, ciba_grant,
    client_credentials_grant, decode_access_token, device_code_grant, issue_access_token,
    refresh_token_grant,
};

mod advanced;
use advanced::*;
mod assertions;
pub(crate) use assertions::*;

mod client;
mod errors;
mod grant;
mod saml;

use {client::*, errors::*, grant::*, saml::*};

pub async fn token<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Response {
    let mut response = match form {
        Ok(Form(req)) => token_response(&state, &headers, &req).await,
        Err(_) => token_error_response(
            &state,
            &headers,
            TokenEndpointError::malformed("token form extraction failed"),
            false,
        ),
    };
    let response_headers = response.headers_mut();
    response_headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response_headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Token responses carry tokens, credentials or their failure diagnostics, so
/// every outcome is non-cacheable. Wrap all handler exits here rather than in
/// the shared error response, which other endpoints also use.
async fn token_response<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &TokenRequest,
) -> Response {
    let dpop_header = match crate::dpop::extract_dpop_header(headers) {
        Ok(header) => header,
        Err(err) => return token_error_response(state, headers, err.into(), false),
    };
    let should_challenge_dpop_nonce = dpop_header.is_some()
        && state
            .config
            .realms
            .iter()
            .any(|realm| realm.protocols.oauth.dpop.nonce);
    let basic_client_auth = match extract_basic_client_auth(headers) {
        Ok(auth) => auth,
        Err(err) => {
            return token_error_response(
                state,
                headers,
                TokenEndpointError::InvalidRequest(err),
                false,
            );
        }
    };
    let mtls_x5t_s256 = match super::extract_mtls_client_thumbprint(state, headers) {
        Ok(thumbprint) => thumbprint,
        Err(err) => return token_error_response(state, headers, err.into(), false),
    };
    match handle_token(state, req, dpop_header, mtls_x5t_s256, basic_client_auth).await {
        Ok(resp) => Json(resp).into_response(),
        Err(err) => token_error_response(state, headers, err, should_challenge_dpop_nonce),
    }
}

async fn handle_token<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    dpop_header: Option<String>,
    mtls_x5t_s256: Option<String>,
    basic_client_auth: Option<BasicClientAuth>,
) -> Result<TokenResponse, TokenEndpointError> {
    let assertion_client_id = client_id_from_assertion(req)?;
    let credentials = presented_client_credentials(
        req,
        basic_client_auth.as_ref(),
        mtls_x5t_s256.as_deref(),
        assertion_client_id.as_deref(),
    );
    let presented_client_id = credentials.routed_client_id(req.client_id.as_deref());
    let inferred_client_id = infer_client_id(state, req, presented_client_id).await?;
    let effective_client_id =
        require_effective_client_id(presented_client_id, inferred_client_id.as_deref())?;
    ensure_supported_grant_type(&req.grant_type)?;
    let (client, cimd) = resolve_client(state, req, effective_client_id).await?;
    let realm_config = oauth_realm_config(state, &client.realm_id)?;
    let dpop_jkt = dpop_confirmation_jkt(state, dpop_header.as_deref(), realm_config)?;
    let cnf = confirmation_claims(dpop_jkt.as_deref(), mtls_x5t_s256.as_deref());
    let exchange_proof = ExchangeProof {
        dpop_jkt: dpop_jkt.as_deref(),
        mtls_x5t_s256: mtls_x5t_s256.as_deref(),
    };

    validate_client_auth_method(state, req, &client, &credentials)?;
    reject_untrusted_client_id(req, &client)?;

    issue_grant(state, req, &client, cnf.as_ref(), exchange_proof, cimd).await
}

#[cfg(test)]
mod client_auth_tests;

#[cfg(test)]
mod saml_subject_id_tests;

#[cfg(test)]
mod saml_grant_error_tests;

#[cfg(test)]
mod saml_decryption_rate_limit_tests;
