//! OAuth 2.0 token introspection endpoint.

use axum::{
    Form, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use qid_core::{
    config::{OAuthResourceServerConfig, RealmConfig},
    error::{ErrorCode, QidError, QidResult},
    jwt::{Audience, JwtClaims},
    models::{Client, ClientType, TokenFormat},
    oauth::require_sender_constraint,
    state::SharedState,
};
use qid_http::ratelimit::{RateLimitConfig, RateLimiter};
use qid_storage::prelude::*;
use std::sync::{Arc, LazyLock};

use super::{
    IntrospectRequest, IntrospectResponse, decode_opaque_access_token, extract_basic_client_auth,
    verify_client_secret,
};

const INTROSPECTION_JWT_TYP: &str = "token-introspection+jwt";
const INTROSPECTION_JWT_MEDIA_TYPE: &str = "application/token-introspection+jwt";

static INTROSPECTION_RATE_LIMITER: LazyLock<RateLimiter> = LazyLock::new(|| {
    RateLimiter::new(RateLimitConfig {
        max_per_user: 60,
        max_per_ip: 600,
        max_per_asn: 1_000,
        max_per_device: 60,
        max_per_tenant: 600,
        window_seconds: 60,
    })
});

#[derive(Debug, Clone)]
pub struct DecodedAccessToken {
    pub user_id: String,
    pub client_id: String,
    pub realm_id: String,
    pub exp: u64,
    pub scope: String,
    /// Owning refresh family, when the token was issued in one. Internal
    /// only: never serialized into introspection responses, logs, or JWTs.
    pub family_id: Option<String>,
    pub cnf: Option<serde_json::Value>,
    pub aud: Vec<String>,
    pub resource: Vec<String>,
    pub auth_time: Option<u64>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub nonce: Option<String>,
    pub pairwise_subject: Option<String>,
    pub token_format: TokenFormat,
    pub act: Option<serde_json::Value>,
}

pub fn enforce_sender_constrained_access_token<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    method: &Method,
    htu: &str,
    access_token: &str,
    decoded: &DecodedAccessToken,
) -> QidResult<()> {
    enforce_sender_constrained_access_token_with_nonce(
        state,
        headers,
        method,
        htu,
        access_token,
        decoded,
        None,
    )
}

/// Enforce a sender-constrained access token with an optional DPoP nonce.
///
/// `required_nonce` carries the nonce already extracted from the presented
/// proof when the realm requires one (`oauth.dpop.nonce`); `None` preserves
/// the historical behavior without nonce consumption. The DPoP branch is the
/// only nonce consumer here, so certificate-only presentations are unchanged.
pub fn enforce_sender_constrained_access_token_with_nonce<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    method: &Method,
    htu: &str,
    access_token: &str,
    decoded: &DecodedAccessToken,
    required_nonce: Option<&str>,
) -> QidResult<()> {
    let Some(cnf) = decoded.cnf.as_ref() else {
        return Ok(());
    };
    let dpop_jkt = cnf.get("jkt").and_then(serde_json::Value::as_str);
    let mtls_x5t = cnf
        .get("x5t#S256")
        .or_else(|| cnf.get("x5t_s256"))
        .and_then(serde_json::Value::as_str);
    if dpop_jkt.is_none() && mtls_x5t.is_none() {
        return Err(QidError::Unauthorized {
            message: "sender-constrained access token has unsupported cnf claim".to_string(),
        });
    }
    if let Some(expected_jkt) = dpop_jkt {
        let dpop_header = crate::dpop::extract_dpop_header(headers)?;
        let proof = dpop_header
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| QidError::Unauthorized {
                message: "sender-constrained access token requires DPoP proof".to_string(),
            })?;
        let proof_token = crate::dpop::extract_dpop_jkt(proof)?;
        crate::dpop::validate_dpop_proof(
            &state.dpop_state,
            &proof_token,
            method.as_str(),
            htu,
            required_nonce,
            state.signer.as_ref(),
        )?;
        crate::dpop::validate_dpop_ath(&proof_token, access_token)?;
        let presented_jkt = crate::dpop::dpop_jkt_from_proof(&proof_token)?;
        if presented_jkt != expected_jkt {
            return Err(QidError::Unauthorized {
                message: "DPoP proof key does not match access token cnf".to_string(),
            });
        }
    }
    if let Some(expected_x5t) = mtls_x5t {
        let presented = crate::mtls::extract_mtls_x5t_s256(headers, state)?.ok_or_else(|| {
            QidError::Unauthorized {
                message: "sender-constrained access token requires mTLS thumbprint".to_string(),
            }
        })?;
        if presented != expected_x5t {
            return Err(QidError::Unauthorized {
                message: "mTLS thumbprint does not match access token cnf".to_string(),
            });
        }
    }
    Ok(())
}

pub fn extract_bearer_token(headers: &HeaderMap) -> QidResult<&str> {
    let value = qid_http::sole_header_value(headers, &axum::http::header::AUTHORIZATION)
        .map_err(|_| QidError::Unauthorized {
            message: "ambiguous Authorization header".to_string(),
        })?
        .ok_or_else(|| QidError::Unauthorized {
            message: "bearer access token is required".to_string(),
        })?;
    bearer_token_from_value(value)
}

/// Parse a Bearer credential from one Authorization field value.
///
/// Shared by required Bearer intake and optional initial-access-token intake
/// so both reject malformed credentials identically.
pub fn bearer_token_from_value(value: &str) -> QidResult<&str> {
    let value = value.trim();
    let Some((scheme, token)) = value.split_once(' ') else {
        return Err(QidError::Unauthorized {
            message: "Authorization header must use the Bearer scheme".to_string(),
        });
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(QidError::Unauthorized {
            message: "Authorization header must use the Bearer scheme".to_string(),
        });
    }
    let token = token.trim();
    if token.is_empty() || token.contains(' ') {
        return Err(QidError::Unauthorized {
            message: "Bearer access token is malformed".to_string(),
        });
    }
    Ok(token)
}

fn accepts_introspection_jwt(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| split_unquoted(value, ','))
        .any(|media_range| {
            let mut parts = split_unquoted(media_range, ';');
            parts.next().is_some_and(|media_type| {
                media_type
                    .trim()
                    .eq_ignore_ascii_case(INTROSPECTION_JWT_MEDIA_TYPE)
            }) && parts.all(|parameter| {
                let Some((name, value)) = parameter.split_once('=') else {
                    return !parameter.trim().eq_ignore_ascii_case("q");
                };
                !name.trim().eq_ignore_ascii_case("q")
                    || value
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
        })
}

// Commas or semicolons inside quoted media parameters are not delimiters.
fn split_unquoted(value: &str, separator: char) -> impl Iterator<Item = &str> {
    let (mut quoted, mut escaped) = (false, false);
    value.split(move |ch| {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && ch == separator {
            return true;
        }
        false
    })
}

pub async fn introspect<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(req): Form<IntrospectRequest>,
) -> Response {
    if !state
        .config
        .realms
        .iter()
        .any(|realm| realm.protocols.oauth.introspection.enabled)
    {
        return qid_http::error_response(QidError::BadRequest {
            message: "introspection is disabled".to_string(),
        });
    }

    let standard_jwt = accepts_introspection_jwt(&headers);

    // RFC 7662 section 2.1: the caller must be authenticated before the token
    // is examined, so valid and invalid tokens share the same unauthenticated
    // outcome and cannot be used as a scanning oracle.
    let caller = match authenticate_introspection_client(&state, &headers, &req).await {
        Ok(caller) => caller,
        Err(QidError::Unauthorized { .. }) if standard_jwt => {
            return qid_http::oauth_error_response_with_description(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidClient.as_str(),
                "introspection client authentication failed",
            );
        }
        Err(error) => return qid_http::error_response(error),
    };

    // Only authenticated callers get a limiter key: a key built from raw
    // request input lets an unauthenticated caller evade the cap and exhaust
    // the process-global key map. Failed secrets are deliberately not counted
    // here -- secrets are high-entropy, this is a back-channel endpoint, and
    // the former request-controlled key was trivially bypassable.
    let rate_limit_key = format!("{}:{}", caller.realm_id, caller.client_id);
    if !INTROSPECTION_RATE_LIMITER.check(Some(&rate_limit_key), None, None, None, None) {
        return qid_http::error_response(QidError::TooManyRequests {
            message: "introspection rate limit exceeded".to_string(),
        });
    }

    if standard_jwt {
        return super::error_response_or_return!(jwt_introspection(&state, &req, &caller).await);
    }

    let result = decode_access_token(&state, &req.token).await;
    match result {
        Ok(mut decoded) => {
            let Some(realm) = state
                .config
                .realms
                .iter()
                .find(|realm| realm.id == decoded.realm_id)
            else {
                return Json(inactive_introspection()).into_response();
            };
            if caller.realm_id != decoded.realm_id {
                return qid_http::error_response(QidError::Unauthorized {
                    message: "unknown introspection client for token realm".to_string(),
                });
            }
            let introspection = &realm.protocols.oauth.introspection;
            if !introspection.enabled {
                return qid_http::error_response(QidError::BadRequest {
                    message: "introspection is disabled for token realm".to_string(),
                });
            }
            if req.response_format.as_deref() == Some("jwt") && !introspection.jwt_response {
                return qid_http::error_response(QidError::BadRequest {
                    message: "jwt introspection response is disabled".to_string(),
                });
            }
            // Fail closed when no resource server authorizes an introspection
            // caller: the default configuration must not disclose tokens.
            if realm.protocols.oauth.resource_servers.is_empty() {
                return qid_http::error_response(QidError::Unauthorized {
                    message: "introspection is not configured for token realm".to_string(),
                });
            }
            let Some(server) = select_introspection_resource_server(realm, &req, &decoded) else {
                return Json(inactive_introspection()).into_response();
            };
            if !server
                .introspection_client_ids
                .iter()
                .any(|client_id| client_id == &caller.client_id)
            {
                return qid_http::error_response(QidError::Unauthorized {
                    message: "client is not allowed to introspect this resource server".to_string(),
                });
            }
            if !token_eligible_for_resource_server(&mut decoded, server) {
                return Json(inactive_introspection()).into_response();
            }
            if req.response_format.as_deref() == Some("jwt") {
                match sign_introspection_response(&state, &decoded, Some(caller.client_id.as_str()))
                {
                    Ok(jwt) => Json(active_introspection(decoded, Some(jwt))).into_response(),
                    Err(sign_err) => qid_http::error_response(sign_err),
                }
            } else {
                Json(active_introspection(decoded, None)).into_response()
            }
        }
        Err(_) => Json(inactive_introspection()).into_response(),
    }
}

async fn jwt_introspection<R: Repository>(
    state: &SharedState<R>,
    req: &IntrospectRequest,
    caller: &IntrospectionCaller,
) -> QidResult<Response> {
    if req.response_format.is_some() {
        return Err(QidError::BadRequest {
            message: "response_format cannot be combined with JWT introspection via Accept".into(),
        });
    }
    let realm = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == caller.realm_id)
        .ok_or_else(|| QidError::BadRequest {
            message: "introspection is not configured for caller realm".into(),
        })?;
    let oauth = &realm.protocols.oauth;
    if !oauth.introspection.enabled || !oauth.introspection.jwt_response {
        return Err(QidError::BadRequest {
            message: "JWT introspection is disabled for caller realm".into(),
        });
    }
    let mut servers = oauth.resource_servers.iter().filter(|server| {
        server.introspection_client_ids.contains(&caller.client_id)
            && matches_requested_resource_server(server, req)
    });
    let server = servers
        .next()
        .filter(|_| servers.next().is_none())
        .ok_or_else(|| QidError::BadRequest {
            message: "JWT introspection requires exactly one authorized resource server".into(),
        })?;
    if oauth
        .introspection
        .supported_signing_algorithm(state.signer.as_ref())
        .is_none()
    {
        return Err(QidError::PublicInternal {
            message: "configured JWT introspection signing algorithm is unavailable".into(),
        });
    }

    let introspection = match decode_access_token(state, &req.token).await {
        Ok(mut decoded) => {
            if decoded.realm_id == realm.id
                && token_eligible_for_resource_server(&mut decoded, server)
            {
                active_introspection(decoded, None)
            } else {
                inactive_introspection()
            }
        }
        Err(QidError::Unauthorized { .. } | QidError::Crypto { .. }) => inactive_introspection(),
        Err(error) => return Err(error),
    };
    let nested = serde_json::to_value(introspection).map_err(|error| QidError::Internal {
        message: format!("failed to encode JWT introspection response: {error}"),
    })?;
    let claims = JwtClaims {
        iss: Some(realm.issuer.clone()),
        aud: Some(Audience::single(server.audience.clone())),
        iat: Some(qid_core::util::now_seconds() as usize),
        sub: None,
        exp: None,
        nbf: None,
        jti: None,
        extra: [("token_introspection".to_string(), nested)].into(),
    };
    let jwt = state
        .signer
        .sign_with_typ(&claims, INTROSPECTION_JWT_TYP)
        .map_err(|_| QidError::PublicInternal {
            message: "failed to sign JWT introspection response".into(),
        })?;
    Ok((
        [
            (header::CONTENT_TYPE, INTROSPECTION_JWT_MEDIA_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        jwt,
    )
        .into_response())
}

#[derive(Debug, Clone)]
struct IntrospectionCaller {
    client_id: String,
    realm_id: String,
}

async fn authenticate_introspection_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    req: &IntrospectRequest,
) -> QidResult<IntrospectionCaller> {
    let basic_client_auth =
        extract_basic_client_auth(headers).map_err(|_| QidError::Unauthorized {
            message: "ambiguous Authorization header".to_string(),
        })?;
    let (client_id, presented_secret, used_auth_method) = match basic_client_auth.as_ref() {
        Some(auth) => (
            auth.client_id.as_str(),
            Some(auth.client_secret.as_str()),
            "client_secret_basic",
        ),
        None => (
            req.client_id
                .as_deref()
                .ok_or_else(|| QidError::Unauthorized {
                    message: "client_id is required for introspection".to_string(),
                })?,
            req.client_secret.as_deref(),
            "client_secret_post",
        ),
    };
    if req.client_secret.is_some() && used_auth_method == "client_secret_basic" {
        return Err(QidError::Unauthorized {
            message: "multiple client authentication methods are not allowed".to_string(),
        });
    }
    let client = super::find_client_across_realms_with_messages(
        state,
        client_id,
        "introspection client realm is ambiguous",
        "unknown introspection client for token realm",
    )
    .await?;
    verify_introspection_client_secret(&client, used_auth_method, presented_secret)?;
    Ok(IntrospectionCaller {
        client_id: client.client_id,
        realm_id: client.realm_id,
    })
}

fn verify_introspection_client_secret(
    client: &Client,
    used_auth_method: &str,
    presented_secret: Option<&str>,
) -> QidResult<()> {
    if client.client_type != ClientType::Confidential {
        return Err(QidError::Unauthorized {
            message: "introspection client must be confidential".to_string(),
        });
    }
    if client.token_endpoint_auth_method != used_auth_method {
        return Err(QidError::Unauthorized {
            message: format!(
                "introspection client must authenticate with {}",
                client.token_endpoint_auth_method
            ),
        });
    }
    if !matches!(
        used_auth_method,
        "client_secret_basic" | "client_secret_post"
    ) {
        return Err(QidError::Unauthorized {
            message: "introspection client authentication method is not supported".to_string(),
        });
    }
    verify_client_secret(client, presented_secret)
}

fn select_introspection_resource_server<'a>(
    realm: &'a RealmConfig,
    req: &IntrospectRequest,
    decoded: &DecodedAccessToken,
) -> Option<&'a OAuthResourceServerConfig> {
    let servers = &realm.protocols.oauth.resource_servers;
    if req.audience.is_some() || req.resource.is_some() {
        return servers
            .iter()
            .find(|server| matches_requested_resource_server(server, req));
    }
    let mut matching = servers
        .iter()
        .filter(|server| token_targets_resource_server(decoded, server));
    matching.next().filter(|_| matching.next().is_none())
}

fn matches_requested_resource_server(
    server: &OAuthResourceServerConfig,
    req: &IntrospectRequest,
) -> bool {
    req.audience
        .as_ref()
        .is_none_or(|audience| &server.audience == audience)
        && req
            .resource
            .as_ref()
            .is_none_or(|resource| server.resources.contains(resource))
}

fn token_targets_resource_server(
    decoded: &DecodedAccessToken,
    server: &OAuthResourceServerConfig,
) -> bool {
    decoded
        .aud
        .iter()
        .any(|audience| audience == &server.audience)
        || decoded
            .resource
            .iter()
            .any(|resource| server.resources.iter().any(|value| value == resource))
}

fn token_eligible_for_resource_server(
    decoded: &mut DecodedAccessToken,
    server: &OAuthResourceServerConfig,
) -> bool {
    token_targets_resource_server(decoded, server)
        && require_sender_constraint(server, decoded.cnf.as_ref()).is_ok()
        && filter_decoded_for_resource_server(decoded, server)
}

fn filter_decoded_for_resource_server(
    decoded: &mut DecodedAccessToken,
    server: &OAuthResourceServerConfig,
) -> bool {
    decoded.aud = decoded
        .aud
        .iter()
        .filter(|audience| *audience == &server.audience)
        .cloned()
        .collect();
    decoded.resource = decoded
        .resource
        .iter()
        .filter(|resource| server.resources.iter().any(|value| value == *resource))
        .cloned()
        .collect();
    if !server.scopes.is_empty() {
        let filtered_scopes = decoded
            .scope
            .split_whitespace()
            .filter(|scope| server.scopes.iter().any(|allowed| allowed == *scope))
            .collect::<Vec<_>>();
        if filtered_scopes.is_empty() {
            return false;
        }
        decoded.scope = filtered_scopes.join(" ");
    }
    true
}

fn active_introspection(
    decoded: DecodedAccessToken,
    token_introspection: Option<String>,
) -> IntrospectResponse {
    IntrospectResponse {
        active: true,
        sub: Some(decoded.user_id),
        client_id: Some(decoded.client_id),
        exp: Some(decoded.exp),
        scope: Some(decoded.scope),
        cnf: decoded.cnf,
        aud: optional_vec(decoded.aud),
        resource: optional_vec(decoded.resource),
        auth_time: decoded.auth_time,
        acr: decoded.acr,
        amr: optional_vec(decoded.amr),
        nonce: decoded.nonce,
        token_format: Some(decoded.token_format),
        act: decoded.act,
        token_introspection,
    }
}

fn inactive_introspection() -> IntrospectResponse {
    IntrospectResponse {
        active: false,
        sub: None,
        client_id: None,
        exp: None,
        scope: None,
        cnf: None,
        aud: None,
        resource: None,
        auth_time: None,
        acr: None,
        amr: None,
        nonce: None,
        token_format: None,
        act: None,
        token_introspection: None,
    }
}

fn sign_introspection_response<R: Repository>(
    state: &SharedState<R>,
    decoded: &DecodedAccessToken,
    audience: Option<&str>,
) -> QidResult<String> {
    let now = qid_core::util::now_seconds();
    let issuer = state
        .realm(&decoded.realm_id)
        .map(|r| r.issuer.clone())
        .unwrap_or_else(|| state.plan.public_base_url.clone());
    let mut extra = std::collections::HashMap::new();
    extra.insert("active".to_string(), serde_json::Value::Bool(true));
    extra.insert(
        "client_id".to_string(),
        serde_json::Value::String(decoded.client_id.clone()),
    );
    extra.insert(
        "scope".to_string(),
        serde_json::Value::String(decoded.scope.clone()),
    );
    if let Some(cnf) = &decoded.cnf {
        extra.insert("cnf".to_string(), cnf.clone());
    }
    if !decoded.resource.is_empty() {
        extra.insert("resource".to_string(), serde_json::json!(decoded.resource));
    }
    if let Some(auth_time) = decoded.auth_time {
        extra.insert("auth_time".to_string(), serde_json::json!(auth_time));
    }
    if let Some(acr) = &decoded.acr {
        extra.insert("acr".to_string(), serde_json::json!(acr));
    }
    if !decoded.amr.is_empty() {
        extra.insert("amr".to_string(), serde_json::json!(decoded.amr));
    }
    if let Some(nonce) = &decoded.nonce {
        extra.insert("nonce".to_string(), serde_json::json!(nonce));
    }
    if let Some(act) = &decoded.act {
        extra.insert("act".to_string(), act.clone());
    }
    extra.insert(
        "token_format".to_string(),
        serde_json::json!(decoded.token_format),
    );
    let claims = JwtClaims {
        iss: Some(issuer),
        sub: Some(decoded.user_id.clone()),
        aud: Some(Audience::single(
            audience.unwrap_or(&decoded.client_id).to_string(),
        )),
        exp: Some(decoded.exp as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(format!("itr_{}", ulid::Ulid::new())),
        extra,
    };
    state.signer.sign(&claims).map_err(|e| QidError::Crypto {
        message: format!("failed to sign introspection response: {e}"),
    })
}

pub async fn decode_access_token<R: Repository>(
    state: &SharedState<R>,
    token: &str,
) -> QidResult<DecodedAccessToken> {
    let mut act = None;
    let jti = if let Some(jti) = decode_opaque_access_token(token) {
        jti.to_string()
    } else {
        let data = state
            .signer
            .decode_signature_only(token)
            .map_err(|e| QidError::Crypto {
                message: format!("failed to decode token: {e}"),
            })?;
        act = data.claims.extra.get("act").cloned();
        data.claims.jti.ok_or_else(|| QidError::Crypto {
            message: "token missing jti".to_string(),
        })?
    };

    let record =
        state
            .repo
            .get_access_token(&jti)
            .await?
            .ok_or_else(|| QidError::Unauthorized {
                message: "token not found".to_string(),
            })?;

    if record.revoked || record.expires_at <= qid_core::util::now_seconds() {
        return Err(QidError::Unauthorized {
            message: "token expired or revoked".to_string(),
        });
    }

    Ok(DecodedAccessToken {
        user_id: record.user_id,
        client_id: record.client_id,
        realm_id: record.realm_id,
        exp: record.expires_at,
        scope: record.scopes.join(" "),
        family_id: record.family_id,
        cnf: record.cnf,
        aud: record.audience,
        resource: record.resource,
        auth_time: record.auth_time,
        acr: record.acr,
        amr: record.amr,
        nonce: record.nonce,
        pairwise_subject: record.pairwise_subject,
        token_format: record.token_format,
        act,
    })
}

fn optional_vec<T>(value: Vec<T>) -> Option<Vec<T>> {
    if value.is_empty() { None } else { Some(value) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};

    #[test]
    fn jwt_introspection_requires_an_explicit_accepted_media_type() {
        let mut headers = HeaderMap::new();
        assert!(!accepts_introspection_jwt(&headers));
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("*/*, application/*, application/jwt"),
        );
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("application/token-introspection+jwt;q=0"),
        );
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static(
                r#"application/json; note="x,application/token-introspection+jwt,y""#,
            ),
        );
        assert!(!accepts_introspection_jwt(&headers));
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("Application/Token-Introspection+jwt"),
        );
        assert!(accepts_introspection_jwt(&headers));
    }

    #[test]
    fn bearer_extractor_rejects_ambiguous_authorization_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
        assert_eq!(extract_bearer_token(&headers).unwrap(), "token");

        headers.append(AUTHORIZATION, HeaderValue::from_static("Basic other"));
        assert_eq!(
            extract_bearer_token(&headers).unwrap_err(),
            QidError::Unauthorized {
                message: "ambiguous Authorization header".to_string()
            }
        );
    }
}
