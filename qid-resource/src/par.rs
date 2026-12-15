//! qid-resource par module.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use qid_core::web::{
    is_json_media_type, parse_strict_json_value, require_json_object, sole_header_value,
};
use qid_core::{
    QidError,
    oauth::AuthorizeRequest,
    state::SharedState,
    tenant::RealmId,
    util::{decode_basic_credential_component, decode_form_component},
};
use qid_crypto::{Jwk, jwk::matching_jwk_candidates, jwt::verify_jwt_signature_with_jwk};
use qid_storage::prelude::*;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::sync::Arc;

use qid_core::models::{ClientType, ParRequest};

//
// PAR (Pushed Authorization Request)
//

#[derive(Deserialize)]
struct ParRequestParams {
    client_secret: Option<String>,
    client_assertion: Option<String>,
    client_assertion_type: Option<String>,
    #[serde(flatten)]
    authorization: AuthorizeRequest,
    // Collect remaining names after extracting credentials and shared parameters.
    #[serde(flatten)]
    unsupported: Map<String, Value>,
}

#[derive(Clone, Copy)]
enum ParMediaType {
    Json,
    Form,
}

fn invalid_par_body(message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: message.into(),
    }
}

fn par_media_type(headers: &HeaderMap) -> Result<ParMediaType, QidError> {
    let raw = sole_header_value(headers, &header::CONTENT_TYPE)?
        .ok_or_else(|| invalid_par_body("PAR requires a single Content-Type"))?;
    let mime = raw
        .parse::<mime::Mime>()
        .map_err(|_| invalid_par_body("PAR requires a valid JSON or form-encoded Content-Type"))?;
    if mime.type_() != mime::APPLICATION {
        return Err(invalid_par_body("PAR requires a JSON or form-encoded body"));
    }
    let mut charset = None;
    for (name, value) in mime.params() {
        if name.as_str().eq_ignore_ascii_case("charset")
            && charset.replace(value.as_str()).is_some()
        {
            return Err(invalid_par_body(
                "PAR Content-Type has duplicate charset parameters",
            ));
        }
    }
    if charset.is_some_and(|value| !value.eq_ignore_ascii_case("utf-8")) {
        return Err(invalid_par_body("PAR Content-Type charset must be UTF-8"));
    }
    if is_json_media_type(raw) {
        Ok(ParMediaType::Json)
    } else if mime
        .subtype()
        .as_str()
        .eq_ignore_ascii_case("x-www-form-urlencoded")
        && mime.suffix().is_none()
    {
        Ok(ParMediaType::Form)
    } else {
        Err(invalid_par_body("PAR requires a JSON or form-encoded body"))
    }
}

fn parse_par_request(headers: &HeaderMap, body: &[u8]) -> Result<ParRequestParams, QidError> {
    let value = match par_media_type(headers)? {
        ParMediaType::Form => parse_par_form(body)?,
        ParMediaType::Json => {
            let value = parse_strict_json_value(body).map_err(|error| {
                invalid_par_body(format!("the request body is not valid JSON: {error}"))
            })?;
            require_json_object(&value, "the request body")?;
            value
        }
    };
    if value.get("request_uri").is_some() {
        return Err(invalid_par_body("request_uri cannot be pushed to PAR"));
    }
    if value.get("max_age").is_some_and(Value::is_null) {
        return Err(invalid_par_body("max_age must be an unsigned integer"));
    }
    if let Some((name, _)) = value
        .as_object()
        .and_then(|params| params.iter().find(|(_, value)| value.is_null()))
    {
        return Err(invalid_par_body(format!(
            "PAR parameter {name} must not be null"
        )));
    }
    let req: ParRequestParams = serde_json::from_value(value).map_err(|error| {
        invalid_par_body(format!(
            "the request body does not match the expected shape: {error}"
        ))
    })?;
    if !req.unsupported.is_empty() {
        return Err(invalid_par_body("unsupported PAR parameter"));
    }
    Ok(req)
}

fn parse_par_form(body: &[u8]) -> Result<Value, QidError> {
    let malformed = || invalid_par_body("malformed PAR form field");
    let body = std::str::from_utf8(body).map_err(|_| malformed())?;
    let mut params = Map::new();
    for field in body.split('&') {
        let (name, value) = field.split_once('=').ok_or_else(malformed)?;
        let name = decode_form_component(name).ok_or_else(malformed)?;
        // OAuth parameter names follow RFC 6749 section 8.2.
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(malformed());
        }
        if params.contains_key(&name) {
            return Err(invalid_par_body("duplicate PAR form field"));
        }
        let value = decode_form_component(value).ok_or_else(malformed)?;
        let value = match name.as_str() {
            "authorization_details" => {
                parse_strict_json_value(value.as_bytes()).map_err(|error| {
                    invalid_par_body(format!("authorization_details is not valid JSON: {error}"))
                })?
            }
            "max_age" => {
                let invalid_max_age = || invalid_par_body("max_age must be an unsigned integer");
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid_max_age());
                }
                Value::from(value.parse::<u64>().map_err(|_| invalid_max_age())?)
            }
            _ => Value::String(value),
        };
        params.insert(name, value);
    }
    Ok(Value::Object(params))
}

pub async fn push_authorization_request<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req = match parse_par_request(&headers, &body) {
        Ok(req) => req,
        Err(e) => return qid_http::error_response(e),
    };
    let Some(request_client_id) = req.authorization.client_id.as_deref() else {
        return qid_http::error_response(invalid_par_body("PAR requires client_id"));
    };
    if let Some(details) = &req.authorization.authorization_details
        && let Err(e) = qid_core::oauth::validate_authorization_details(details)
    {
        return qid_http::error_response(e);
    }
    let client = match authenticate_par_client(&state, &headers, request_client_id, &req).await {
        Ok(client) => client,
        Err(e) => return qid_http::error_response(e),
    };
    let realm_config = match state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == client.realm_id)
    {
        Some(realm) => realm,
        None => {
            return qid_http::error_response(QidError::NotFound {
                resource: format!("realm {}", client.realm_id),
            });
        }
    };
    if !realm_config.protocols.oauth.par.enabled {
        return qid_http::error_response(QidError::BadRequest {
            message: "PAR is disabled for client realm".to_string(),
        });
    }
    if realm_config
        .protocols
        .oidc
        .authorization_code
        .require_signed_request_object
        && req
            .authorization
            .request
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
    {
        return qid_http::error_response(QidError::BadRequest {
            message: "signed request object is required for PAR".to_string(),
        });
    }
    if req
        .authorization
        .dpop_jkt
        .as_deref()
        .is_some_and(|jkt| qid_oauth::dpop::validate_dpop_jkt(jkt).is_err())
    {
        return qid_http::error_response(invalid_par_body("invalid dpop_jkt"));
    }
    let par_dpop_jkt = match resolve_par_dpop_jkt(
        &state,
        &headers,
        realm_config,
        req.authorization.dpop_jkt.as_deref(),
    ) {
        Ok(jkt) => jkt,
        Err(e) => {
            let nonce = if realm_config.protocols.oauth.dpop.nonce && headers.contains_key("dpop") {
                state
                    .dpop_state
                    .issue_nonce(qid_core::util::now_seconds())
                    .ok()
            } else {
                None
            };
            return qid_http::dpop_nonce_error_response(e, nonce.as_deref());
        }
    };
    let mut params_json = match serde_json::to_value(&req.authorization) {
        Ok(params) => params,
        Err(_) => {
            return qid_http::error_response(QidError::Internal {
                message: "could not serialize PAR parameters".to_string(),
            });
        }
    };
    if let Some(jkt) = par_dpop_jkt
        && let Some(object) = params_json.as_object_mut()
    {
        object.insert("dpop_jkt".to_string(), serde_json::Value::String(jkt));
    }
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", ulid::Ulid::new());
    let now = qid_core::util::now_seconds();
    let ttl_seconds = state
        .realm(&client.realm_id)
        .map(|realm| realm.token_ttl.par_request_ttl_seconds)
        .unwrap_or_else(|| qid_core::config::TokenTtlConfig::default().par_request_ttl_seconds);
    // Stored expiries are `i64` epoch seconds: fail closed before storage
    // when `now + ttl_seconds` leaves the signed range.
    let Some(expires_at) = now
        .checked_add(ttl_seconds)
        .filter(|expiry| i64::try_from(*expiry).is_ok())
    else {
        return qid_http::error_response(QidError::Internal {
            message: "PAR expiry is out of range".to_string(),
        });
    };
    let par_req = ParRequest {
        request_uri: request_uri.clone(),
        client_id: client.client_id,
        client_registration_id: Some(client.id.clone()),
        realm_id: client.realm_id,
        params_json,
        expires_at,
        used: false,
        created_at: now,
    };
    match state.repo.store_par_request(&par_req).await {
        Ok(()) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "request_uri": request_uri,
                "expires_in": ttl_seconds,
            })),
        )
            .into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

/// Map a DPoP validation failure to a generic PAR body error without
/// leaking proof internals beyond the vetted diagnostic.
fn par_dpop_error(error: QidError) -> QidError {
    match error {
        QidError::BadRequest { .. } | QidError::Unauthorized { .. } => {
            invalid_par_body("invalid DPoP proof")
        }
        other => other,
    }
}

/// Resolve the DPoP key bound by this PAR request (RFC 9449 section 10.1).
///
/// A pushed `dpop_jkt` parameter is accepted as-is after syntax validation.
/// A `DPoP` header proof is fully validated (signature, `htm`/`htu`,
/// freshness, replay, nonce) and its JWK thumbprint is bound instead. When
/// both appear they must name the same key; the header thumbprint wins for
/// storage so a later mismatch cannot slip through serialization.
fn resolve_par_dpop_jkt<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm_config: &qid_core::config::RealmConfig,
    param_jkt: Option<&str>,
) -> Result<Option<String>, QidError> {
    let header_proof = qid_oauth::dpop::extract_dpop_header(headers).map_err(par_dpop_error)?;
    let header_jkt = if let Some(proof) = header_proof.as_deref() {
        if !realm_config.protocols.oauth.dpop.enabled {
            return Err(invalid_par_body("DPoP is disabled for client realm"));
        }
        let token = qid_oauth::dpop::extract_dpop_jkt(proof).map_err(par_dpop_error)?;
        let htu_base = state.plan.public_base_url.trim_end_matches('/').to_string();
        let htu = format!("{htu_base}{}", state.paths.par);
        let required_nonce = if realm_config.protocols.oauth.dpop.nonce {
            let nonce = qid_oauth::dpop::dpop_nonce_from_proof(&token)
                .map_err(par_dpop_error)?
                .ok_or_else(|| QidError::DpopNonce {
                    message: "DPoP proof nonce is required".to_string(),
                })?;
            Some(nonce)
        } else {
            None
        };
        qid_oauth::dpop::validate_dpop_proof(
            &state.dpop_state,
            &token,
            "POST",
            &htu,
            required_nonce.as_deref(),
            state.signer.as_ref(),
        )
        .map_err(par_dpop_error)?;
        let jkt = qid_oauth::dpop::dpop_jkt_from_proof(&token).map_err(par_dpop_error)?;
        Some(jkt)
    } else {
        None
    };
    match (param_jkt, header_jkt) {
        (Some(param), Some(header)) => {
            if !qid_core::util::constant_time_eq(param.as_bytes(), header.as_bytes()) {
                return Err(invalid_par_body("DPoP proof key does not match dpop_jkt"));
            }
            Ok(Some(header))
        }
        (Some(param), None) => {
            if !realm_config.protocols.oauth.dpop.enabled {
                return Err(invalid_par_body("DPoP is disabled for client realm"));
            }
            Ok(Some(param.to_string()))
        }
        (None, Some(header)) => Ok(Some(header)),
        (None, None) => Ok(None),
    }
}

async fn authenticate_par_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    request_client_id: &str,
    req: &ParRequestParams,
) -> qid_core::error::QidResult<qid_core::models::Client> {
    let basic_auth = extract_basic_client_auth(headers)?;
    let assertion_client_id = match req.client_assertion.as_deref() {
        Some(assertion) => Some(extract_assertion_client_id(assertion)?),
        None => None,
    };
    let client_id = assertion_client_id
        .as_deref()
        .or(basic_auth.as_ref().map(|(client_id, _)| client_id.as_str()))
        .unwrap_or(request_client_id);
    if client_id != request_client_id {
        return Err(QidError::Unauthorized {
            message: "PAR client authentication does not match request client_id".to_string(),
        });
    }
    if basic_auth.is_some() && (req.client_secret.is_some() || req.client_assertion.is_some()) {
        return Err(QidError::Unauthorized {
            message: "multiple PAR client authentication methods are not allowed".to_string(),
        });
    }
    if req.client_secret.is_some() && req.client_assertion.is_some() {
        return Err(QidError::Unauthorized {
            message: "multiple PAR client authentication methods are not allowed".to_string(),
        });
    }
    // One read answers the client id in every realm the deployment
    // configures; an id two of them hold names no single client.
    let served_realm_ids: Vec<RealmId> = state
        .config
        .realms
        .iter()
        .map(|realm| RealmId::from(realm.id.clone()))
        .collect();
    let client = match qid_storage::lookup_client_across_realms(
        state.repo.as_ref(),
        &served_realm_ids,
        client_id,
    )
    .await?
    {
        qid_storage::ClientLookup::Found(client) => *client,
        qid_storage::ClientLookup::Unknown => {
            return Err(QidError::Unauthorized {
                message: "unknown PAR client".to_string(),
            });
        }
        qid_storage::ClientLookup::Ambiguous => {
            return Err(QidError::Unauthorized {
                message: "PAR client realm is ambiguous".to_string(),
            });
        }
    };
    match client.token_endpoint_auth_method.as_str() {
        "client_secret_basic" => {
            let Some((_, secret)) = basic_auth else {
                return Err(QidError::Unauthorized {
                    message: "PAR requires client_secret_basic authentication".to_string(),
                });
            };
            verify_par_client_secret(&client, Some(secret.as_str()))?;
        }
        "client_secret_post" => {
            verify_par_client_secret(&client, req.client_secret.as_deref())?;
        }
        "private_key_jwt" => {
            let assertion =
                req.client_assertion
                    .as_deref()
                    .ok_or_else(|| QidError::Unauthorized {
                        message: "PAR requires client_assertion".to_string(),
                    })?;
            let assertion_type = req
                .client_assertion_type
                .as_deref()
                .unwrap_or("urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            if assertion_type != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
                return Err(QidError::Unauthorized {
                    message: "unsupported PAR client_assertion_type".to_string(),
                });
            }
            verify_par_private_key_jwt(state, &client, assertion, qid_core::util::now_seconds())?;
        }
        "tls_client_auth" | "self_signed_tls_client_auth" => {
            let presented_thumbprint = extract_par_mtls_x5t_s256(headers, state)?;
            verify_par_mtls_thumbprint(&client, presented_thumbprint.as_deref())?;
        }
        // Public clients carry no secret: like the token and revocation
        // endpoints, PAR accepts them on `client_id` alone and rejects any
        // confidential credential. Their pushed request still has to carry
        // the realm-required signed request object, verified against the
        // client's registered JWKS.
        "none" => {
            if client.client_type != ClientType::Public {
                return Err(QidError::Unauthorized {
                    message: "PAR client authentication method is not supported: none".to_string(),
                });
            }
            if basic_auth.is_some() || req.client_secret.is_some() || req.client_assertion.is_some()
            {
                return Err(QidError::Unauthorized {
                    message: "public PAR client must not use confidential authentication"
                        .to_string(),
                });
            }
        }
        other => {
            return Err(QidError::Unauthorized {
                message: format!("PAR client authentication method is not supported: {other}"),
            });
        }
    }
    Ok(client)
}

fn verify_par_client_secret(
    client: &qid_core::models::Client,
    presented_secret: Option<&str>,
) -> qid_core::error::QidResult<()> {
    let presented_secret = presented_secret.ok_or_else(|| QidError::Unauthorized {
        message: "PAR client_secret is required".to_string(),
    })?;
    let expected_hash =
        client
            .client_secret_hash
            .as_deref()
            .ok_or_else(|| QidError::Unauthorized {
                message: "PAR client secret is not configured".to_string(),
            })?;
    let presented_hash = qid_core::util::client_secret_hash(presented_secret);
    if !qid_core::util::constant_time_eq(expected_hash, &presented_hash) {
        return Err(QidError::Unauthorized {
            message: "invalid PAR client credentials".to_string(),
        });
    }
    Ok(())
}

fn extract_par_mtls_x5t_s256<R: Repository>(
    headers: &HeaderMap,
    state: &SharedState<R>,
) -> qid_core::error::QidResult<Option<String>> {
    let token = bearer_header(
        headers,
        &header::HeaderName::from_static("x-qid-pep-adapter-authorization"),
    )?
    .ok_or_else(|| QidError::Unauthorized {
        message: "PAR mTLS requires authenticated PEP mTLS metadata".to_string(),
    })?;
    let mut authenticated_thumbprint = None;
    for adapter in state
        .config
        .realms
        .iter()
        .flat_map(|realm| realm.pep_registrations.served().iter())
    {
        let Some(audience) = adapter.audience.as_deref() else {
            continue;
        };
        if let Ok(decoded) = state.signer.decode_with_aud(token, audience)
            && decoded.claims.sub.as_deref() == Some(adapter.name.as_str())
        {
            authenticated_thumbprint = decoded
                .claims
                .extra
                .get("x5t#S256")
                .or_else(|| decoded.claims.extra.get("x5t_s256"))
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            break;
        }
    }
    let Some(bound_thumbprint) = authenticated_thumbprint else {
        return Err(QidError::Unauthorized {
            message: "invalid or unbound PEP mTLS metadata adapter authentication".to_string(),
        });
    };
    let x5t_s256 = qid_http::sole_header_value(headers, "x-qid-mtls-x5t-s256")?
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| QidError::Unauthorized {
            message: "authenticated PEP mTLS metadata is missing x5t#S256".to_string(),
        })?;
    if x5t_s256 != bound_thumbprint {
        return Err(QidError::Unauthorized {
            message: "PEP mTLS metadata thumbprint does not match adapter assertion".to_string(),
        });
    }
    Ok(Some(x5t_s256.to_string()))
}

fn bearer_header<'a>(
    headers: &'a HeaderMap,
    name: &header::HeaderName,
) -> qid_core::error::QidResult<Option<&'a str>> {
    let Some(value) = qid_http::sole_header_value(headers, name)? else {
        return Ok(None);
    };
    let Some((scheme, token)) = value.trim().split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Ok(None);
    }
    let token = token.trim();
    Ok((!token.is_empty() && !token.contains(' ')).then_some(token))
}

fn verify_par_mtls_thumbprint(
    client: &qid_core::models::Client,
    presented_thumbprint: Option<&str>,
) -> qid_core::error::QidResult<()> {
    let presented_thumbprint = presented_thumbprint.ok_or_else(|| QidError::Unauthorized {
        message: "PAR mTLS client certificate is required".to_string(),
    })?;
    if client.mtls_certificate_thumbprints.is_empty() {
        return Err(QidError::Unauthorized {
            message: "PAR mTLS certificate thumbprint is not configured".to_string(),
        });
    }
    if !client
        .mtls_certificate_thumbprints
        .iter()
        .any(|expected| qid_core::util::constant_time_eq(expected, presented_thumbprint))
    {
        return Err(QidError::Unauthorized {
            message: "PAR mTLS certificate thumbprint is not allowed".to_string(),
        });
    }
    Ok(())
}

fn verify_par_private_key_jwt<R: Repository>(
    state: &SharedState<R>,
    client: &qid_core::models::Client,
    assertion: &str,
    now: u64,
) -> qid_core::error::QidResult<()> {
    let (header, payload) = parse_jwt_unverified(assertion)?;
    verify_registered_jwk_signature(assertion, &header, &client.jwks, "client_assertion")?;
    for claim in ["iss", "sub"] {
        let value = payload
            .get(claim)
            .and_then(|value| value.as_str())
            .ok_or_else(|| QidError::Unauthorized {
                message: format!("PAR client_assertion missing {claim} claim"),
            })?;
        if value != client.client_id {
            return Err(QidError::Unauthorized {
                message: format!("PAR client_assertion {claim} mismatch"),
            });
        }
    }
    if !state
        .realm(&client.realm_id)
        .is_some_and(|realm| audience_matches(payload.get("aud"), &realm.issuer))
    {
        return Err(QidError::Unauthorized {
            message: "PAR client_assertion audience mismatch".to_string(),
        });
    }
    let exp = payload
        .get("exp")
        .and_then(|value| value.as_u64())
        .ok_or_else(|| QidError::Unauthorized {
            message: "PAR client_assertion missing exp claim".to_string(),
        })?;
    if exp <= now {
        return Err(QidError::Unauthorized {
            message: "PAR client_assertion has expired".to_string(),
        });
    }
    let jti = payload
        .get("jti")
        .and_then(|value| value.as_str())
        .ok_or_else(|| QidError::Unauthorized {
            message: "PAR client_assertion missing jti claim".to_string(),
        })?;
    state.assertion_replay_cache.record_assertion_jti(
        qid_core::cache::ASSERTION_SCOPE_PAR_PRIVATE_KEY_JWT,
        &client.client_id,
        jti,
        exp,
        now,
        "PAR client_assertion jti already used (replay detected)",
    )?;
    Ok(())
}

fn extract_assertion_client_id(assertion: &str) -> qid_core::error::QidResult<String> {
    let (_, payload) = parse_jwt_unverified(assertion)?;
    payload
        .get("iss")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| QidError::Unauthorized {
            message: "PAR client_assertion missing iss claim".to_string(),
        })
}

fn parse_jwt_unverified(
    token: &str,
) -> qid_core::error::QidResult<(serde_json::Value, serde_json::Value)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(QidError::Unauthorized {
            message: "invalid JWT format".to_string(),
        });
    }
    let decode = |part: &str, name: &str| {
        qid_core::jwt::decode_jwt_json_part(part).map_err(|error| QidError::Unauthorized {
            message: error.into_message(
                format!("invalid JWT {name} encoding"),
                format!("invalid JWT {name}"),
            ),
        })
    };
    let header = decode(parts[0], "header")?;
    let payload = decode(parts[1], "payload")?;
    Ok((header, payload))
}

fn verify_registered_jwk_signature(
    token: &str,
    header: &serde_json::Value,
    jwks: &serde_json::Value,
    label: &str,
) -> qid_core::error::QidResult<()> {
    let alg = header
        .get("alg")
        .and_then(|value| value.as_str())
        .ok_or_else(|| QidError::Unauthorized {
            message: format!("{label} missing alg header"),
        })?;
    if !matches!(alg, "ES256" | "EdDSA" | "RS256") {
        return Err(QidError::Unauthorized {
            message: format!("{label} alg is not supported: {alg}"),
        });
    }
    let kid = header.get("kid").and_then(|value| value.as_str());
    let keys = jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::Unauthorized {
            message: format!("{label} client jwks is missing keys"),
        })?;
    let candidates = matching_jwk_candidates(keys, kid);
    if candidates.is_empty() {
        return Err(QidError::Unauthorized {
            message: format!("{label} kid is not registered for client"),
        });
    }
    let mut last_error = None;
    for candidate in candidates {
        let mut jwk_value = candidate.clone();
        if let Some(object) = jwk_value.as_object_mut() {
            object
                .entry("kid".to_string())
                .or_insert_with(|| serde_json::Value::String(String::new()));
        }
        let jwk: Jwk = match serde_json::from_value(jwk_value) {
            Ok(jwk) => jwk,
            Err(err) => {
                last_error = Some(format!("registered client JWK is invalid: {err}"));
                continue;
            }
        };
        if jwk.alg.as_deref().is_some_and(|jwk_alg| jwk_alg != alg) {
            last_error = Some("registered client JWK alg does not match JWT alg".to_string());
            continue;
        }
        match verify_jwt_signature_with_jwk(token, &jwk, alg) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err.message().to_string()),
        }
    }
    Err(QidError::Unauthorized {
        message: format!(
            "{label} signature verification failed: {}",
            last_error.unwrap_or_else(|| "no usable client key".to_string())
        ),
    })
}

fn audience_matches(aud: Option<&serde_json::Value>, expected: &str) -> bool {
    match aud {
        Some(serde_json::Value::String(value)) => value == expected,
        Some(serde_json::Value::Array(values)) => {
            values.len() == 1 && values[0].as_str() == Some(expected)
        }
        _ => false,
    }
}

fn extract_basic_client_auth(
    headers: &HeaderMap,
) -> qid_core::error::QidResult<Option<(String, String)>> {
    let Some(value) = qid_http::sole_header_value(headers, &header::AUTHORIZATION)? else {
        return Ok(None);
    };
    let Some(encoded) = qid_http::basic_credentials(value) else {
        return Ok(None);
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Ok(None);
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let Some((client_id, secret)) = decoded.split_once(':') else {
        return Ok(None);
    };
    let (Some(client_id), Some(secret)) = (
        decode_basic_credential_component(client_id),
        decode_basic_credential_component(secret),
    ) else {
        return Ok(None);
    };
    Ok(Some((client_id, secret)))
}
