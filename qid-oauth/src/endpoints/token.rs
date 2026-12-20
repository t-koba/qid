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
enum TokenEndpointError {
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

/// The client realm with its static OAuth configuration, resolved once for an
/// advanced grant.
struct AdvancedGrantRealm<'a> {
    realm: &'a qid_core::plan::RuntimeRealm,
    config: &'a qid_core::config::RealmConfig,
}

/// Subject-token state accumulated while an advanced grant is resolved.
struct AdvancedSubject {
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
        }
    }
}

fn validate_advanced_requested_token_type(req: &TokenRequest) -> QidResult<()> {
    if req
        .requested_token_type
        .as_deref()
        .is_some_and(|token_type| token_type != "urn:ietf:params:oauth:token-type:access_token")
    {
        return Err(QidError::BadRequest {
            message: "only access_token requested_token_type is supported".to_string(),
        });
    }
    Ok(())
}

fn advanced_subject_material<'a>(req: &'a TokenRequest, grant_name: &str) -> QidResult<&'a str> {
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

fn advanced_grant_realm<'a, R: Repository>(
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

async fn resolve_token_exchange_subject<R: Repository>(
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

async fn resolve_access_token_subject<R: Repository>(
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

fn resolve_jwt_exchange_subject<R: Repository>(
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

fn resolve_saml2_exchange_subject<R: Repository>(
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

fn merge_actor_claim(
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

fn resolve_jwt_bearer_subject<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    grant_realm: &AdvancedGrantRealm<'_>,
    subject_material: &str,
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

fn resolve_saml2_bearer_subject<R: Repository>(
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

fn advanced_subject_scopes(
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

fn advanced_request_audiences(req: &TokenRequest) -> Vec<String> {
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

fn validate_subject_audience_ceiling(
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

fn advanced_pairwise_subject(
    grant_realm: &AdvancedGrantRealm<'_>,
    client: &Client,
    subject: &AdvancedSubject,
) -> QidResult<Option<String>> {
    if subject.self_exchange {
        super::token::issued_pairwise_subject(
            grant_realm.config,
            client,
            &subject.user.id,
            subject.inherited_pairwise_subject.as_deref(),
        )
    } else {
        super::token::pairwise_sub_override(grant_realm.config, client, &subject.user.id)
    }
}

fn advanced_token_claims<'a>(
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

async fn issue_advanced_subject_token<R: Repository>(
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
    )
    .await
}

fn advanced_subject_response(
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

async fn advanced_subject_grant<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    grant_name: &str,
    cnf: Option<&serde_json::Value>,
    proof: ExchangeProof<'_>,
) -> QidResult<TokenResponse> {
    validate_advanced_requested_token_type(req)?;
    let subject_material = advanced_subject_material(req, grant_name)?;
    let grant_realm = advanced_grant_realm(state, client)?;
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
            &mut subject,
        )?;
    }
    if grant_name == "saml2-bearer" {
        resolve_saml2_bearer_subject(state, req, &grant_realm, subject_material, &mut subject)?;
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

struct ValidatedJwtBearerAssertion {
    subject: String,
    issuer: String,
    cnf: Option<serde_json::Value>,
}

fn validate_jwt_bearer_assertion<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    expected_audiences: &[&str],
    assertion: &str,
    now: u64,
) -> QidResult<ValidatedJwtBearerAssertion> {
    let (header, claims) = parse_jwt_unverified(assertion)?;
    verify_registered_jwk_signature(assertion, &header, &client.jwks, "jwt bearer assertion")?;
    let assertion_issuer =
        json_string_claim(&claims, "iss").ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing iss claim".to_string(),
        })?;
    if assertion_issuer != client.client_id {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion issuer is not a registered client".to_string(),
        });
    }
    let subject = json_string_claim(&claims, "sub")
        .filter(|sub| !sub.trim().is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing sub claim".to_string(),
        })?;
    if !json_audience_matches(claims.get("aud"), expected_audiences) {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion audience mismatch".to_string(),
        });
    }
    let exp = claims
        .get("exp")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| QidError::Unauthorized {
            message: "jwt bearer assertion missing exp claim".to_string(),
        })?;
    if exp <= now {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion has expired".to_string(),
        });
    }
    if let Some(nbf) = claims.get("nbf").and_then(|value| value.as_u64())
        && nbf > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion is not yet valid".to_string(),
        });
    }
    if let Some(iat) = claims.get("iat").and_then(|value| value.as_u64())
        && iat > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "jwt bearer assertion iat is in the future".to_string(),
        });
    }
    let jti = json_string_claim(&claims, "jti").ok_or_else(|| QidError::Unauthorized {
        message: "jwt bearer assertion missing jti claim".to_string(),
    })?;
    state.assertion_replay_cache.record_assertion_jti(
        qid_core::cache::ASSERTION_SCOPE_OAUTH_JWT_BEARER,
        &client.client_id,
        &jti,
        exp,
        now,
        "jwt bearer assertion jti already used (replay detected)",
    )?;
    let cnf = claims.get("cnf").cloned();
    Ok(ValidatedJwtBearerAssertion {
        subject,
        issuer: assertion_issuer,
        cnf,
    })
}

fn json_string_claim(claims: &serde_json::Value, name: &str) -> Option<String> {
    claims
        .get(name)
        .and_then(|value| value.as_str())
        .map(ToOwned::to_owned)
}

fn json_audience_matches(aud: Option<&serde_json::Value>, expected: &[&str]) -> bool {
    match aud {
        Some(serde_json::Value::String(value)) => expected.contains(&value.as_str()),
        Some(serde_json::Value::Array(values)) => values.iter().any(|value| {
            value
                .as_str()
                .is_some_and(|value| expected.contains(&value))
        }),
        _ => false,
    }
}

#[derive(Debug)]
pub(crate) struct BasicClientAuth {
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
}

pub(crate) fn extract_basic_client_auth(headers: &HeaderMap) -> QidResult<Option<BasicClientAuth>> {
    let Some(value) = qid_http::sole_header_value(headers, &AUTHORIZATION)? else {
        return Ok(None);
    };
    let Some(encoded) = qid_http::basic_credentials(value) else {
        return Ok(None);
    };
    let Ok(decoded) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded)
    else {
        return Ok(None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let Some((client_id, client_secret)) = text.split_once(':') else {
        return Ok(None);
    };
    let (Some(client_id), Some(client_secret)) = (
        decode_basic_credential_component(client_id),
        decode_basic_credential_component(client_secret),
    ) else {
        return Ok(None);
    };
    Ok(Some(BasicClientAuth {
        client_id,
        client_secret,
    }))
}

pub(crate) fn verify_client_secret(
    client: &Client,
    presented_secret: Option<&str>,
) -> QidResult<()> {
    let presented_secret = presented_secret.ok_or_else(|| QidError::Unauthorized {
        message: "client_secret is required".to_string(),
    })?;
    if presented_secret.is_empty() {
        return Err(QidError::Unauthorized {
            message: "client_secret is required".to_string(),
        });
    }
    let expected_hash =
        client
            .client_secret_hash
            .as_deref()
            .ok_or_else(|| QidError::Unauthorized {
                message: "client secret is not configured".to_string(),
            })?;
    let presented_hash = qid_core::util::client_secret_hash(presented_secret);
    if !qid_core::util::constant_time_eq(expected_hash, &presented_hash) {
        return Err(QidError::Unauthorized {
            message: "invalid client_secret".to_string(),
        });
    }
    Ok(())
}

/// Certificate metadata is collected only when a realm enables mTLS; the
/// client's own realm is enforced with its authentication method.
pub(crate) fn extract_mtls_client_thumbprint<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
) -> QidResult<Option<String>> {
    if state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oauth.mtls.enabled)
    {
        crate::mtls::extract_mtls_x5t_s256(headers, state)
    } else {
        Ok(None)
    }
}

/// Credentials presented at a client-authenticated OAuth endpoint. Both the
/// token endpoint and device authorization resolve the same precedence here;
/// grant-specific checks stay at their endpoints.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientCredentials<'a> {
    pub(crate) client_assertion: Option<&'a str>,
    pub(crate) asserted_client_id: Option<&'a str>,
    pub(crate) basic: Option<&'a BasicClientAuth>,
    pub(crate) form_client_secret: Option<&'a str>,
    pub(crate) mtls_x5t_s256: Option<&'a str>,
}

impl<'a> ClientCredentials<'a> {
    /// A JWT assertion outranks Basic, which outranks the form `client_id`.
    pub(crate) fn routed_client_id(&self, form_client_id: Option<&'a str>) -> Option<&'a str> {
        self.asserted_client_id
            .or_else(|| self.basic.map(|auth| auth.client_id.as_str()))
            .or(form_client_id)
    }

    /// A trusted certificate binds an issued token but does not replace the
    /// client's configured client-authentication method.
    pub(crate) fn used_auth_method<'c>(&self, client: &'c Client) -> &'c str {
        if self.asserted_client_id.is_some() {
            "private_key_jwt"
        } else if self.basic.is_some() {
            "client_secret_basic"
        } else if self.form_client_secret.is_some() {
            "client_secret_post"
        } else if self.mtls_x5t_s256.is_some()
            && matches!(
                client.token_endpoint_auth_method.as_str(),
                "tls_client_auth" | "self_signed_tls_client_auth"
            )
        {
            client.token_endpoint_auth_method.as_str()
        } else {
            "none"
        }
    }
}

pub(crate) fn client_assertion_client_id(
    assertion: Option<&str>,
    assertion_type: Option<&str>,
) -> QidResult<Option<String>> {
    const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    let Some(assertion) = assertion else {
        return Ok(None);
    };
    if assertion_type.unwrap_or(JWT_BEARER) != JWT_BEARER {
        return Ok(None);
    }
    Ok(Some(crate::dpop::extract_client_id_from_assertion(
        assertion,
    )?))
}

/// A stronger credential identifies the client; the form `client_id` is only
/// routing data and must not redirect its grant or authorization request.
pub(crate) fn reject_client_id_mismatch(
    authenticated_client_id: &str,
    form_client_id: Option<&str>,
) -> QidResult<()> {
    if form_client_id.is_some_and(|form| form != authenticated_client_id) {
        return Err(QidError::Unauthorized {
            message: "authenticated client does not match request client_id".to_string(),
        });
    }
    Ok(())
}

/// Verify the method a client is registered for at either OAuth endpoint.
pub(crate) fn validate_client_authentication<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
    credentials: &ClientCredentials<'_>,
) -> QidResult<()> {
    let used_auth_method = credentials.used_auth_method(client);
    let realm_config = oauth_realm_config(state, &client.realm_id)?;
    if credentials.mtls_x5t_s256.is_some() && !realm_config.protocols.oauth.mtls.enabled {
        return Err(QidError::BadRequest {
            message: "mTLS is disabled for client realm".to_string(),
        });
    }
    match client.client_type {
        ClientType::Public => {
            if client.token_endpoint_auth_method != "none" || used_auth_method != "none" {
                return Err(QidError::Unauthorized {
                    message: "public client must not use confidential authentication".to_string(),
                });
            }
        }
        ClientType::Confidential => {
            let expected = client.token_endpoint_auth_method.as_str();
            if expected != used_auth_method {
                return Err(QidError::Unauthorized {
                    message: format!("confidential client must authenticate with {expected}"),
                });
            }
            if matches!(expected, "client_secret_basic" | "client_secret_post") {
                let presented_secret = if expected == "client_secret_basic" {
                    credentials.basic.map(|auth| auth.client_secret.as_str())
                } else {
                    credentials.form_client_secret
                };
                verify_client_secret(client, presented_secret)?;
            }
            if matches!(expected, "tls_client_auth" | "self_signed_tls_client_auth") {
                verify_mtls_thumbprint(client, credentials.mtls_x5t_s256)?;
            }
            if expected == "private_key_jwt" {
                if !realm_config.protocols.oauth.private_key_jwt.enabled {
                    return Err(QidError::BadRequest {
                        message: "private_key_jwt is disabled for client realm".to_string(),
                    });
                }
                let assertion =
                    credentials
                        .client_assertion
                        .ok_or_else(|| QidError::Unauthorized {
                            message: "client_assertion is required".to_string(),
                        })?;
                crate::dpop::extract_private_key_jwt(
                    assertion,
                    &client.client_id,
                    &realm_config.issuer,
                    &client.jwks,
                    &state.assertion_replay_cache,
                )?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_mtls_thumbprint(
    client: &Client,
    presented_thumbprint: Option<&str>,
) -> QidResult<()> {
    let presented_thumbprint = presented_thumbprint.ok_or_else(|| QidError::Unauthorized {
        message: "mTLS client certificate is required".to_string(),
    })?;
    if client.mtls_certificate_thumbprints.is_empty() {
        return Err(QidError::Unauthorized {
            message: "mTLS certificate thumbprint is not configured".to_string(),
        });
    }
    if !client
        .mtls_certificate_thumbprints
        .iter()
        .any(|expected| qid_core::util::constant_time_eq(expected, presented_thumbprint))
    {
        return Err(QidError::Unauthorized {
            message: "mTLS certificate thumbprint is not allowed".to_string(),
        });
    }
    Ok(())
}

fn validate_client_auth_method<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
    client: &Client,
    credentials: &ClientCredentials<'_>,
) -> Result<(), TokenEndpointError> {
    if client.client_id.is_empty() {
        return Err(TokenEndpointError::InvalidRequest(QidError::BadRequest {
            message: "client_id required".to_string(),
        }));
    }
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == &req.grant_type)
    {
        return Err(TokenEndpointError::UnauthorizedClient(
            QidError::Unauthorized {
                message: "grant type not allowed for client".to_string(),
            },
        ));
    }
    let multiple_methods = (credentials.basic.is_some() && req.client_secret.is_some())
        || req.client_assertion.is_some()
            && (credentials.basic.is_some()
                || req.client_secret.is_some()
                || credentials.mtls_x5t_s256.is_some());
    if multiple_methods {
        return Err(TokenEndpointError::InvalidRequest(QidError::BadRequest {
            message: "multiple client authentication methods are not allowed".to_string(),
        }));
    }
    if req.client_assertion.is_some() && client.token_endpoint_auth_method != "private_key_jwt" {
        return Err(TokenEndpointError::InvalidClient(QidError::Unauthorized {
            message: "invalid client assertion authentication".to_string(),
        }));
    }
    validate_client_authentication(state, client, credentials)
        .map_err(TokenEndpointError::InvalidClient)
}

/// Validate OAuth SAML inputs only against the issuer-bound inbound federation trust
/// configured for this realm. The verifier never uses assertion KeyInfo as trust.
fn validate_oauth_saml_bearer_assertion<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    xml: &str,
    expected_audiences: &[&str],
    expected_recipient: &str,
    clock_skew_seconds: u64,
) -> QidResult<qid_saml::SamlBearerAssertion> {
    let realm_config = oauth_realm_config(state, realm_id)?;
    let federation = &realm_config.protocols.federation;
    if !federation.enabled {
        return Err(QidError::Unauthorized {
            message: "OAuth SAML assertions require enabled inbound federation trust".into(),
        });
    }

    let providers = federation.inbound_providers.iter().filter(|provider| {
        provider.enabled
            && provider.kind == "saml"
            && !provider.saml_signing_certificates.is_empty()
    });
    let mut attempted = false;
    let mut last_error = None;
    for provider in providers {
        attempted = true;
        match qid_saml::validate_saml_bearer_assertion(
            xml,
            expected_audiences,
            expected_recipient,
            qid_core::util::now_seconds(),
            clock_skew_seconds,
            &provider.saml_signing_certificates,
        ) {
            Ok(assertion) if assertion.issuer == provider.issuer => {
                state.assertion_replay_cache.record_replay_key(
                    &format!(
                        "oauth-saml:{}:{}:{}",
                        realm_id, provider.issuer, assertion.assertion_id
                    ),
                    assertion.expires_at.saturating_add(clock_skew_seconds),
                    qid_core::util::now_seconds(),
                    "SAML assertion ID already used (replay detected)",
                )?;
                return Ok(assertion);
            }
            Ok(_) => {
                last_error = Some(QidError::Unauthorized {
                    message: "verified SAML assertion issuer does not match configured provider"
                        .into(),
                });
            }
            Err(error) => last_error = Some(error),
        }
    }
    if !attempted {
        return Err(QidError::Unauthorized {
            message: "no enabled inbound SAML provider with signing certificates is configured"
                .into(),
        });
    }
    Err(last_error.unwrap_or_else(|| QidError::Unauthorized {
        message: "SAML assertion does not match configured inbound provider trust".into(),
    }))
}

fn token_endpoint_url_for_realm<R: Repository>(state: &SharedState<R>, realm_id: &str) -> String {
    let issuer = state
        .realm(realm_id)
        .map(|r| r.issuer.clone().trim_end_matches('/').to_string())
        .unwrap_or_else(|| state.plan.public_base_url.trim_end_matches('/').to_string());
    format!("{issuer}{}", state.paths.token)
}

/// Resolve the pairwise `sub` override for a client, if it uses pairwise
/// subjects. Issuance requires both the realm secret and a trusted sector
/// binding that matches the client metadata.
pub(super) fn pairwise_sub_override(
    realm: &qid_core::config::RealmConfig,
    client: &Client,
    user_id: &str,
) -> QidResult<Option<String>> {
    let Some(sector) =
        super::trusted_pairwise_sector(realm, client).map_err(|reason| QidError::PublicConfig {
            message: format!("realm {}: {reason}", realm.id),
        })?
    else {
        return Ok(None);
    };
    let secret = realm
        .pairwise_subject_secret
        .as_ref()
        .ok_or_else(|| QidError::PublicConfig {
            message: format!(
                "realm {} pairwise_subject_secret is required for pairwise subject_type",
                realm.id
            ),
        })?;
    if secret.as_bytes().len() < qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES {
        return Err(QidError::PublicConfig {
            message: format!(
                "realm {} pairwise_subject_secret must be at least {} bytes",
                realm.id,
                qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
            ),
        });
    }
    Ok(Some(qid_core::compute_pairwise_sub(
        user_id,
        sector,
        &realm.issuer,
        secret.as_bytes(),
    )))
}

/// Retain the pairwise identity established by a grant after validating the
/// current registration. Missing or unexpected stored subjects fail closed.
pub(super) fn issued_pairwise_subject(
    realm: &qid_core::config::RealmConfig,
    client: &Client,
    user_id: &str,
    issued_subject: Option<&str>,
) -> QidResult<Option<String>> {
    match (
        pairwise_sub_override(realm, client, user_id)?,
        issued_subject,
    ) {
        (Some(_), Some(subject)) => Ok(Some(subject.to_string())),
        (Some(_), None) => Err(QidError::Unauthorized {
            message: "pairwise subject is missing from token state".to_string(),
        }),
        (None, Some(_)) => Err(QidError::Unauthorized {
            message: "stored pairwise subject no longer matches client".to_string(),
        }),
        (None, None) => Ok(None),
    }
}

pub(super) fn oauth_realm_config<'a, R: Repository>(
    state: &'a SharedState<R>,
    realm_id: &str,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {realm_id} not found for OAuth client"),
        })
}

/// Decrypt an encrypted SAML assertion if the XML contains
/// `<saml:EncryptedAssertion>`.  Returns the original XML if it is
/// not encrypted.
fn decrypt_encrypted_saml_assertion<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    xml: &str,
) -> QidResult<String> {
    if !xml.contains("EncryptedAssertion") {
        return Ok(xml.to_string());
    }
    let realm_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id)
        .ok_or_else(|| QidError::Config {
            message: format!("realm {realm_id} not configured for SAML decryption"),
        })?;
    let Some(key_path) = realm_config
        .protocols
        .saml
        .idp_encryption_key_pem_path
        .as_deref()
    else {
        return Err(QidError::Unauthorized {
            message: "encrypted SAML assertions are not supported without a configured key"
                .to_string(),
        });
    };
    // Spend one attempt after detecting encrypted input and confirming the
    // configured key path, before key I/O or encrypted XML parsing.
    super::saml_decrypt_limit::enforce(state, realm_id, &realm_config.protocols.saml)?;
    let key_pem = std::fs::read(key_path).map_err(|e| QidError::Config {
        message: format!("failed to read IdP encryption key at {key_path}: {e}"),
    })?;
    qid_saml::decrypt_saml_response(xml, &key_pem)
}

async fn infer_authorization_code_client_id<R: Repository>(
    state: &SharedState<R>,
    req: &TokenRequest,
) -> QidResult<Option<String>> {
    let Some(code) = req.code.as_deref() else {
        return Ok(None);
    };
    let code_hash = qid_core::util::sha256_base64url(code);
    Ok(state
        .repo
        .get_authorization_code(&code_hash)
        .await?
        .map(|code| code.client_id))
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
            serde_json::from_str(include_str!("../../tests/data/saml-subject.json"))?;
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
    const CERT_PEM: &str = include_str!("../../tests/data/test-sp.crt");
    const ASSERTION_XML: &str =
        include_str!("../../../qid-saml/tests/fixtures/assertion-encryption-test.xml");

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
