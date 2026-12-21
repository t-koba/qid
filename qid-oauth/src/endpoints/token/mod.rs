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
    error::{QidError, QidResult},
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
    fn malformed(message: impl Into<String>) -> Self {
        Self::MalformedRequest(QidError::BadRequest {
            message: message.into(),
        })
    }

    fn unsupported_grant_type() -> Self {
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

/// Map an endpoint error to its wire response. The shared error response
/// still owns every category outside the explicit endpoint-local mapping,
/// including its 401 Bearer challenge.
fn token_error_response<R: Repository>(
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

fn categorical_token_error(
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
fn authorization_challenge(headers: &HeaderMap) -> Option<String> {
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

/// Parse the client identity carried by a private_key_jwt assertion, if any.
fn client_id_from_assertion(req: &TokenRequest) -> Result<Option<String>, TokenEndpointError> {
    client_assertion_client_id(
        req.client_assertion.as_deref(),
        req.client_assertion_type.as_deref(),
    )
    .map_err(TokenEndpointError::InvalidClient)
}

/// Gather every client credential the request presents, without interpreting it.
fn presented_client_credentials<'a>(
    req: &'a TokenRequest,
    basic: Option<&'a BasicClientAuth>,
    mtls_x5t_s256: Option<&'a str>,
    asserted_client_id: Option<&'a str>,
) -> ClientCredentials<'a> {
    ClientCredentials {
        client_assertion: req.client_assertion.as_deref(),
        asserted_client_id,
        basic,
        form_client_secret: req.client_secret.as_deref(),
        mtls_x5t_s256,
    }
}

/// An authorization-code request may omit client_id; recover it from the code.
async fn infer_client_id<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    presented_client_id: Option<&str>,
) -> Result<Option<String>, TokenEndpointError> {
    if presented_client_id.unwrap_or("").is_empty() && req.grant_type == "authorization_code" {
        Ok(infer_authorization_code_client_id(state, req).await?)
    } else {
        Ok(None)
    }
}

fn require_effective_client_id<'a>(
    presented_client_id: Option<&'a str>,
    inferred_client_id: Option<&'a str>,
) -> Result<&'a str, TokenEndpointError> {
    let effective_client_id = presented_client_id.or(inferred_client_id).unwrap_or("");
    if effective_client_id.is_empty() {
        return Err(TokenEndpointError::malformed("client_id required"));
    }
    Ok(effective_client_id)
}

fn ensure_supported_grant_type(grant_type: &str) -> Result<(), TokenEndpointError> {
    if !is_supported_grant_type(grant_type) {
        return Err(TokenEndpointError::unsupported_grant_type());
    }
    Ok(())
}

/// Resolve the client, preferring dynamic metadata for authorization-code
/// requests and otherwise searching across realms. The flag reports whether
/// the client came from metadata (CIMD).
async fn resolve_client<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    effective_client_id: &str,
) -> Result<(Client, bool), TokenEndpointError> {
    use crate::client_metadata::{self, MetadataError, ResolutionError};
    let discovered = if req.grant_type == "authorization_code" {
        client_metadata::resolve(state, effective_client_id)
            .await
            .map_err(|error| match error {
                ResolutionError::Metadata(MetadataError::Transient) => {
                    TokenEndpointError::MetadataUnavailable
                }
                ResolutionError::Metadata(_) => {
                    TokenEndpointError::InvalidClient(QidError::Unauthorized {
                        message: "invalid client metadata".into(),
                    })
                }
                ResolutionError::Storage(e) => TokenEndpointError::Other(e),
            })?
    } else {
        None
    };
    let cimd = discovered.is_some();
    let client = match discovered {
        Some(client) => client,
        None => super::find_client_across_realms(state, effective_client_id)
            .await
            .map_err(|err| match err {
                QidError::Unauthorized { .. } => TokenEndpointError::InvalidClient(err),
                other => TokenEndpointError::Other(other),
            })?,
    };
    Ok((client, cimd))
}

/// Validate a presented DPoP proof against the client realm and return its
/// key thumbprint.
fn dpop_confirmation_jkt<R: Repository>(
    state: &SharedState<R>,
    dpop_header: Option<&str>,
    realm_config: &qid_core::config::RealmConfig,
) -> Result<Option<String>, TokenEndpointError> {
    let Some(dpop) = dpop_header else {
        return Ok(None);
    };
    if !realm_config.protocols.oauth.dpop.enabled {
        return Err(QidError::BadRequest {
            message: "DPoP is disabled for client realm".to_string(),
        }
        .into());
    }
    let token = crate::dpop::extract_dpop_jkt(dpop)?;
    let htu = state.plan.public_base_url.trim_end_matches('/').to_string();
    let htu = format!("{htu}{}", state.paths.token);
    crate::dpop::validate_dpop_proof(
        &state.dpop_state,
        &token,
        "POST",
        &htu,
        required_dpop_nonce_for_realm(realm_config, &token)?.as_deref(),
        state.signer.as_ref(),
    )?;
    Ok(Some(crate::dpop::dpop_jkt_from_proof(&token)?))
}

/// Sender-constraint members bound into the issued token.
fn confirmation_claims(
    dpop_jkt: Option<&str>,
    mtls_x5t_s256: Option<&str>,
) -> Option<serde_json::Value> {
    let mut cnf_claims = Map::new();
    if let Some(jkt) = dpop_jkt {
        cnf_claims.insert(
            "jkt".to_string(),
            serde_json::Value::String(jkt.to_string()),
        );
    }
    if let Some(x5t) = mtls_x5t_s256 {
        cnf_claims.insert(
            "x5t#S256".to_string(),
            serde_json::Value::String(x5t.to_string()),
        );
    }
    (!cnf_claims.is_empty()).then_some(serde_json::Value::Object(cnf_claims))
}

/// A supplied form client_id is untrusted routing: when it disagrees with
/// the authenticated client (Basic or private_key_jwt take precedence
/// over the form), fail before any device/CIBA grant is consumed, so one
/// confidential client cannot redeem another client's grant by naming it.
fn reject_untrusted_client_id(
    req: &TokenRequest,
    client: &Client,
) -> Result<(), TokenEndpointError> {
    if matches!(
        req.grant_type.as_str(),
        "urn:ietf:params:oauth:grant-type:device_code" | "urn:openid:params:grant-type:ciba"
    ) {
        reject_client_id_mismatch(&client.client_id, req.client_id.as_deref())?;
    }
    Ok(())
}

/// Run the grant and record its duration and, on success, its issuance count.
async fn issue_grant<R: Repository>(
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

async fn dispatch_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    cnf: Option<&serde_json::Value>,
    exchange_proof: ExchangeProof<'_>,
    cimd: bool,
) -> Result<TokenResponse, QidError> {
    match req.grant_type.as_str() {
        "authorization_code" => {
            super::token_grant::redeem_code(state, req, client, cnf, cimd).await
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

fn record_token_metrics(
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

const INVALID_SAML_ASSERTION: &str = "invalid SAML assertion credential";

/// Normalize caller-controlled SAML failures while preserving internal faults
/// as generic server errors. Log diagnostics without exposing parser, crypto, or
/// backend details, and keep the configured decryption budget distinct.
fn normalize_saml_assertion_error(err: QidError) -> QidError {
    match err {
        QidError::TooManyRequests { message } => QidError::TooManyRequests { message },
        QidError::AttemptBudgetSpent { message } => QidError::AttemptBudgetSpent { message },
        QidError::Config { message } | QidError::Internal { message } => {
            tracing::error!(error = %message, "SAML assertion processing failed internally");
            QidError::Internal {
                message: "SAML assertion processing is unavailable".to_string(),
            }
        }
        err => {
            tracing::debug!(error = %err, "SAML assertion credential rejected");
            QidError::Unauthorized {
                message: INVALID_SAML_ASSERTION.to_string(),
            }
        }
    }
}

/// Translate only the grant errors whose message has an unambiguous RFC 6749
/// §5.2 code. Grant validity, expiry, revocation and policy failures keep
/// qid's existing response rather than being guessed from a message.
fn categorize_grant_error(err: QidError) -> TokenEndpointError {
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

fn metric_grant_type_label(grant_type: &str) -> &'static str {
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

fn required_dpop_nonce_for_realm(
    realm: &qid_core::config::RealmConfig,
    dpop_proof: &str,
) -> QidResult<Option<String>> {
    if !realm.protocols.oauth.dpop.nonce {
        return Ok(None);
    }
    let nonce =
        crate::dpop::dpop_nonce_from_proof(dpop_proof)?.ok_or_else(|| QidError::DpopNonce {
            message: "DPoP proof nonce is required".to_string(),
        })?;
    Ok(Some(nonce))
}

fn oauth_saml_subject_id(
    realm_id: &str,
    assertion: &qid_saml::SamlBearerAssertion,
) -> QidResult<String> {
    const UNSPECIFIED_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
    let name_id = &assertion.name_id;
    let format = name_id.format.as_deref().unwrap_or(UNSPECIFIED_FORMAT);
    let tuple = serde_json::to_vec(&(
        realm_id,
        &assertion.issuer,
        &name_id.value,
        format,
        &name_id.name_qualifier,
        &name_id.sp_name_qualifier,
        &name_id.sp_provided_id,
    ))
    .map_err(|error| QidError::Internal {
        message: format!("failed to serialize SAML OAuth identity tuple: {error}"),
    })?;
    let mut encoded = b"qid:oauth:saml-subject:v2\0".to_vec();
    encoded.extend_from_slice(&tuple);
    Ok(format!(
        "saml2:v2:{}",
        qid_core::util::sha256_base64url(encoded)
    ))
}

fn oauth_jwt_subject_id(realm_id: &str, issuer: &str, subject: &str) -> String {
    let tuple = serde_json::json!([realm_id, issuer, subject]).to_string();
    let mut encoded = b"qid:oauth:jwt-subject:v1\0".to_vec();
    encoded.extend_from_slice(tuple.as_bytes());
    format!("jwt:v1:{}", qid_core::util::sha256_base64url(encoded))
}

/// Sender proofs presented by the token-exchange request itself.
#[derive(Clone, Copy)]
struct ExchangeProof<'a> {
    dpop_jkt: Option<&'a str>,
    mtls_x5t_s256: Option<&'a str>,
}

/// qid token-exchange policy: a constrained subject may be exchanged only
/// when the exchange proves every sender constraint the subject carries.
/// Unknown or malformed `cnf` members fail closed; an unconstrained subject
/// may acquire a fresh proof. This is not a general RFC 8693 requirement.
fn validate_exchange_sender_constraint(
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

async fn validate_token_exchange_actor<R: Repository>(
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

#[cfg(test)]
mod client_auth_tests {
    use super::*;

    fn client_with_method(method: &str) -> Client {
        serde_json::from_value(serde_json::json!({
            "id": "client-id",
            "realm_id": "realm",
            "client_id": "client",
            "client_type": "confidential",
            "token_endpoint_auth_method": method,
            "redirect_uris": [],
            "grant_types": [],
        }))
        .unwrap()
    }

    #[test]
    fn credential_precedence_and_method_resolution_are_shared() {
        let basic = BasicClientAuth {
            client_id: "basic-client".to_string(),
            client_secret: "secret".to_string(),
        };
        let mtls_client = client_with_method("tls_client_auth");
        let all = ClientCredentials {
            client_assertion: Some("assertion"),
            asserted_client_id: Some("jwt-client"),
            basic: Some(&basic),
            form_client_secret: Some("form-secret"),
            mtls_x5t_s256: Some("thumbprint"),
        };
        assert_eq!(
            all.routed_client_id(Some("form-client")),
            Some("jwt-client")
        );
        assert_eq!(all.used_auth_method(&mtls_client), "private_key_jwt");

        let without_assertion = ClientCredentials {
            asserted_client_id: None,
            ..all
        };
        assert_eq!(
            without_assertion.routed_client_id(Some("form-client")),
            Some("basic-client")
        );
        assert_eq!(
            without_assertion.used_auth_method(&mtls_client),
            "client_secret_basic"
        );

        let without_basic = ClientCredentials {
            basic: None,
            ..without_assertion
        };
        assert_eq!(
            without_basic.routed_client_id(Some("form-client")),
            Some("form-client")
        );
        assert_eq!(
            without_basic.used_auth_method(&client_with_method("client_secret_post")),
            "client_secret_post"
        );

        let certificate_only = ClientCredentials {
            form_client_secret: None,
            ..without_basic
        };
        assert_eq!(
            certificate_only.used_auth_method(&mtls_client),
            "tls_client_auth"
        );
        // A certificate binds a token but never replaces a different method.
        assert_eq!(
            certificate_only.used_auth_method(&client_with_method("client_secret_basic")),
            "none"
        );
    }

    #[test]
    fn stronger_credential_must_match_routed_client_id() {
        assert!(reject_client_id_mismatch("client", None).is_ok());
        assert!(reject_client_id_mismatch("client", Some("client")).is_ok());
        let error = reject_client_id_mismatch("client", Some("other")).unwrap_err();
        assert_eq!(
            error.message(),
            "unauthorized: authenticated client does not match request client_id"
        );
    }

    #[test]
    fn shared_mtls_verifier_requires_a_registered_thumbprint() {
        let mut client = client_with_method("tls_client_auth");
        client.mtls_certificate_thumbprints = vec!["registered".to_string()];
        assert!(verify_mtls_thumbprint(&client, Some("registered")).is_ok());
        assert_eq!(
            verify_mtls_thumbprint(&client, None).unwrap_err().message(),
            "unauthorized: mTLS client certificate is required"
        );
        assert_eq!(
            verify_mtls_thumbprint(&client, Some("other"))
                .unwrap_err()
                .message(),
            "unauthorized: mTLS certificate thumbprint is not allowed"
        );
        client.mtls_certificate_thumbprints.clear();
        assert_eq!(
            verify_mtls_thumbprint(&client, Some("registered"))
                .unwrap_err()
                .message(),
            "unauthorized: mTLS certificate thumbprint is not configured"
        );
    }
}

#[cfg(test)]
mod saml_subject_id_tests {
    use super::oauth_saml_subject_id;

    #[test]
    fn realm_scoping() -> Result<(), Box<dyn std::error::Error>> {
        let assertion: qid_saml::SamlBearerAssertion =
            serde_json::from_str(include_str!("../../../tests/data/saml-subject.json"))?;
        assert_ne!(
            oauth_saml_subject_id("realm-a", &assertion)?,
            oauth_saml_subject_id("realm-b", &assertion)?
        );
        Ok(())
    }
}

#[cfg(test)]
mod saml_grant_error_tests {
    use super::*;

    #[test]
    fn normalization_preserves_decryption_budget_rejection() {
        let limited = QidError::AttemptBudgetSpent {
            message: "SAML decrypt budget exhausted".to_string(),
        };
        assert!(matches!(
            normalize_saml_assertion_error(limited),
            QidError::AttemptBudgetSpent { .. }
        ));
    }
}

#[cfg(test)]
mod saml_decryption_rate_limit_tests {
    use super::*;
    use qid_core::config::SamlProtocolConfig;
    use qid_core::state::SharedState;
    use qid_crypto::LocalSigner;
    use qid_storage::FileRepository;

    const KEY_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test-sp.key");
    const CERT_PEM: &str = include_str!("../../../tests/data/test-sp.crt");
    const ASSERTION_XML: &str =
        include_str!("../../../../qid-saml/tests/fixtures/assertion-encryption-test.xml");

    async fn state_for_realm(realm_id: &str, max: u32, window: u64) -> SharedState<FileRepository> {
        let mut config = qid_core::test_helpers::test_config();
        config.realms[0].id = realm_id.to_string();
        config.realms[0].protocols.saml = SamlProtocolConfig {
            idp_encryption_key_pem_path: Some(KEY_PATH.to_string()),
            decrypt_rate_limit_max_attempts: Some(max),
            decrypt_rate_limit_window_seconds: Some(window),
            ..SamlProtocolConfig::default()
        };
        let path = std::env::temp_dir()
            .join(format!("qid_saml_decrypt_limit_{}.json", ulid::Ulid::new()))
            .to_string_lossy()
            .to_string();
        let repo = Arc::new(FileRepository::new(&path).await.unwrap());
        repo.migrate().await.unwrap();
        let signer = Arc::new(LocalSigner::from_secret("test", b"test-secret-for-tests"));
        SharedState::new(config, repo, signer, serde_json::json!({})).unwrap()
    }

    fn encrypted_assertion() -> String {
        let cert_body = CERT_PEM
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        qid_saml::encrypt_assertion_xml(ASSERTION_XML, &cert_body).unwrap()
    }

    #[tokio::test]
    async fn decryption_budget_allows_configured_attempts_then_rejects() {
        let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
        let state = state_for_realm(&realm_id, 2, 60).await;
        let xml = encrypted_assertion();

        for _ in 0..2 {
            let decrypted = decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).unwrap();
            assert!(decrypted.contains("assert-1"), "assertion was decrypted");
        }
        let error = decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).unwrap_err();
        assert_eq!(
            error.message(),
            "unauthorized: SAML assertion decryption failed"
        );
        let response = qid_http::error_response(error);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenge = response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .expect("unauthorized responses carry a challenge")
            .to_str()
            .expect("challenge is ASCII");
        assert!(challenge.contains("invalid_token"));
    }

    #[tokio::test]
    async fn unencrypted_or_malformed_plain_input_does_not_spend_the_decryption_budget() {
        let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
        let state = state_for_realm(&realm_id, 1, 60).await;
        for xml in ["<saml:Assertion ID=\"plain\"/>", "<saml:Assertion"] {
            for _ in 0..3 {
                assert_eq!(
                    decrypt_encrypted_saml_assertion(&state, &realm_id, xml).unwrap(),
                    xml
                );
            }
        }
        let xml = encrypted_assertion();
        assert!(decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).is_ok());
        assert!(decrypt_encrypted_saml_assertion(&state, &realm_id, &xml).is_err());
    }

    #[tokio::test]
    async fn malformed_encrypted_input_spends_budget_before_xml_parsing() {
        let realm_id = format!("saml-decrypt-{}", ulid::Ulid::new());
        let state = state_for_realm(&realm_id, 1, 60).await;
        let xml = "<saml:EncryptedAssertion>";

        assert!(matches!(
            decrypt_encrypted_saml_assertion(&state, &realm_id, xml),
            Err(QidError::BadRequest { .. })
        ));
        let budget_rejection =
            decrypt_encrypted_saml_assertion(&state, &realm_id, xml).unwrap_err();
        assert!(matches!(budget_rejection, QidError::Unauthorized { .. }));
        assert_eq!(
            budget_rejection.message(),
            "unauthorized: SAML assertion decryption failed"
        );
    }

    // Window expiry is covered deterministically in saml_decrypt_limit.
}
