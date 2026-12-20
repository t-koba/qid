use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qid_core::oauth::{bearer_token, is_supported_grant_type};
use qid_core::web::JsonObject;
use qid_core::{
    config::{DynamicClientRegistrationConfig, RealmConfig},
    error::{QidError, QidResult},
    jwt::{Audience, JwtClaims},
    models::{Client, ClientType},
    plan::RuntimeRealm,
    state::SharedState,
    tenant::RealmId,
};
use qid_storage::{DcrInitialAccessTokenUse, prelude::*};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

use super::{extract_basic_client_auth, oauth_feature_enabled, verify_client_secret};

#[derive(Debug, Deserialize)]
pub struct DynamicClientRegistrationRequest {
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    // Recognize this metadata so registration cannot silently discard it.
    pub introspection_signed_response_alg: Option<String>,
    #[serde(default)]
    pub mtls_certificate_thumbprints: Vec<String>,
    #[serde(
        default = "qid_core::models::default_client_jwks",
        deserialize_with = "qid_core::web::deserialize_preserved_value"
    )]
    pub jwks: serde_json::Value,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
    #[serde(default)]
    pub contacts: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    pub default_max_age: Option<u64>,
    #[serde(default)]
    pub require_auth_time: bool,
    #[serde(default)]
    pub sector_identifier_uri: Option<String>,
    #[serde(default)]
    pub subject_type: Option<String>,
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default)]
    pub backchannel_client_notification_endpoint: Option<String>,
    #[serde(default)]
    pub require_pushed_authorization_requests: bool,
}

#[derive(Debug, Serialize)]
pub struct DynamicClientRegistrationResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id_issued_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_access_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret_expires_at: Option<u64>,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub mtls_certificate_thumbprints: Vec<String>,
    pub jwks: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contacts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_max_age: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_auth_time: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sector_identifier_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_client_notification_endpoint: Option<String>,
    pub require_pushed_authorization_requests: bool,
}

#[derive(Debug)]
struct DynamicClientMetadata {
    client_type: ClientType,
    auth_method: String,
    grant_types: Vec<String>,
}

fn unsupported_par_client_metadata_response() -> Response {
    qid_http::oauth_error_response_with_description(
        axum::http::StatusCode::BAD_REQUEST,
        qid_core::error::ErrorCode::InvalidClientMetadata.as_str(),
        "the client requires PAR but PAR is disabled for its realm",
    )
}

fn validate_callback_destinations<R: Repository>(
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
fn initial_access_token_fingerprint(realm: &str, issuer: &str, jti: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"qid:dcr:initial-access-token-jti:v1\0");
    for part in [realm, issuer, jti] {
        digest.update((part.len() as u64).to_be_bytes());
        digest.update(part.as_bytes());
    }
    digest.finalize().into()
}

pub async fn dynamic_client_registration<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    JsonObject(req): JsonObject<DynamicClientRegistrationRequest>,
) -> Response {
    let (realm, token_use, open_registration_max_clients) =
        super::error_response_or_return!(resolve_registration_context(&state, &headers));
    let metadata = super::error_response_or_return!(validate_dynamic_client_metadata(&req));
    if let Some(response) = validate_callback_destinations(&state, &realm.id, &req) {
        return response;
    }
    if let Some(response) = reject_unsupported_par_metadata(&state, &realm.id, &req) {
        return response;
    }
    let client_id = requested_or_generated_client_id(&req);
    let generated_secret = generated_client_secret(&metadata);
    let client = new_client_record(
        &realm.id,
        client_id.clone(),
        &metadata,
        &req,
        generated_secret.as_deref(),
    );
    super::error_response_or_return!(validate_pairwise_membership(&state, &client));
    if let Err(error) = ensure_client_id_available(&state, &client).await {
        return qid_http::error_response(error);
    }
    let response = super::error_response_or_return!(registration_response(
        &state,
        &realm.issuer,
        client_id,
        &client,
        generated_secret,
        metadata,
        req,
    ));
    super::error_response_or_return!(
        state
            .repo
            .create_client_with_dcr_admission(&client, token_use, open_registration_max_clients)
            .await
    );
    Json(response).into_response()
}

/// Resolve the realm and admission context for a registration request: from
/// its initial access token, or from the one realm open registration allows.
fn resolve_registration_context<'a, R: Repository>(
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

fn initial_access_token_registration_context<'a, R: Repository>(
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

fn decode_initial_access_token<R: Repository>(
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

fn initial_access_token_expiry(claims: &JwtClaims, now: usize) -> QidResult<usize> {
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

fn reject_initial_access_token_not_yet_valid(claims: &JwtClaims, now: usize) -> QidResult<()> {
    if let Some(nbf) = claims.nbf
        && nbf > now + 60
    {
        return Err(QidError::Unauthorized {
            message: "initial access token is not yet valid".to_string(),
        });
    }
    Ok(())
}

fn validate_initial_access_token_audience<R: Repository>(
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

fn registration_realm<'a, R: Repository>(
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

fn enabled_dynamic_client_registration<'a, R: Repository>(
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

fn initial_access_token_use(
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

fn open_registration_context<R: Repository>(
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

fn no_open_registration_realm_error<R: Repository>(state: &SharedState<R>) -> QidError {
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

fn open_registration_cap(open_realm: &RealmConfig) -> Option<usize> {
    open_realm
        .protocols
        .oauth
        .dynamic_client_registration
        .open_registration_max_clients
        .map(|cap| cap.get())
}

fn reject_unsupported_par_metadata<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    req: &DynamicClientRegistrationRequest,
) -> Option<Response> {
    if req.require_pushed_authorization_requests
        && !oauth_feature_enabled(state, realm_id, |oauth| oauth.par.enabled)
    {
        return Some(unsupported_par_client_metadata_response());
    }
    None
}

fn requested_or_generated_client_id(req: &DynamicClientRegistrationRequest) -> String {
    req.client_id
        .clone()
        .unwrap_or_else(|| format!("client_{}", ulid::Ulid::new()))
}

fn generated_client_secret(metadata: &DynamicClientMetadata) -> Option<String> {
    (metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        ))
    .then(|| format!("secret_{}", ulid::Ulid::new()))
}

fn new_client_record(
    realm_id: &str,
    client_id: String,
    metadata: &DynamicClientMetadata,
    req: &DynamicClientRegistrationRequest,
    generated_secret: Option<&str>,
) -> Client {
    Client {
        id: format!("cl_{}", ulid::Ulid::new()),
        realm_id: realm_id.to_string(),
        client_id,
        client_type: metadata.client_type.clone(),
        token_endpoint_auth_method: metadata.auth_method.clone(),
        client_secret_hash: generated_secret.map(qid_core::util::client_secret_hash),
        mtls_certificate_thumbprints: req.mtls_certificate_thumbprints.clone(),
        jwks: req.jwks.clone(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types: metadata.grant_types.clone(),
        client_name: req.client_name.clone(),
        client_uri: req.client_uri.clone(),
        logo_uri: req.logo_uri.clone(),
        contacts: req.contacts.clone(),
        post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        default_max_age: req.default_max_age,
        require_auth_time: req.require_auth_time,
        sector_identifier_uri: req.sector_identifier_uri.clone(),
        subject_type: req.subject_type.clone(),
        backchannel_logout_uri: req.backchannel_logout_uri.clone(),
        frontchannel_logout_uri: req.frontchannel_logout_uri.clone(),
        backchannel_client_notification_endpoint: req
            .backchannel_client_notification_endpoint
            .clone(),
        require_pushed_authorization_requests: req.require_pushed_authorization_requests,
    }
}

async fn ensure_client_id_available<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
) -> QidResult<()> {
    let served_realm_ids: Vec<RealmId> = state
        .config
        .realms
        .iter()
        .map(|realm_config| RealmId::from(realm_config.id.clone()))
        .collect();
    qid_storage::ensure_client_id_unambiguous(
        state.repo.as_ref(),
        &served_realm_ids,
        &client.client_id,
        &RealmId::from(client.realm_id.clone()),
    )
    .await
}

fn registration_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: String,
    client: &Client,
    generated_secret: Option<String>,
    metadata: DynamicClientMetadata,
    req: DynamicClientRegistrationRequest,
) -> QidResult<DynamicClientRegistrationResponse> {
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_id,
            client_id_issued_at: Some(qid_core::util::now_seconds()),
            client_record_id: client.id.clone(),
            client_secret: generated_secret,
            redirect_uris: req.redirect_uris,
            grant_types: metadata.grant_types,
            token_endpoint_auth_method: metadata.auth_method,
            mtls_certificate_thumbprints: req.mtls_certificate_thumbprints,
            jwks: req.jwks,
            client_name: req.client_name,
            client_uri: req.client_uri,
            logo_uri: req.logo_uri,
            contacts: req.contacts,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            default_max_age: req.default_max_age,
            require_auth_time: req.require_auth_time,
            sector_identifier_uri: req.sector_identifier_uri,
            subject_type: req.subject_type,
            backchannel_logout_uri: req.backchannel_logout_uri,
            frontchannel_logout_uri: req.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: req
                .backchannel_client_notification_endpoint
                .clone(),
            require_pushed_authorization_requests: req.require_pushed_authorization_requests,
        },
    )
}

struct DynamicClientRegistrationResponseInput {
    client_id: String,
    client_id_issued_at: Option<u64>,
    client_record_id: String,
    client_secret: Option<String>,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    token_endpoint_auth_method: String,
    mtls_certificate_thumbprints: Vec<String>,
    jwks: serde_json::Value,
    client_name: Option<String>,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    contacts: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    default_max_age: Option<u64>,
    require_auth_time: bool,
    sector_identifier_uri: Option<String>,
    subject_type: Option<String>,
    backchannel_logout_uri: Option<String>,
    frontchannel_logout_uri: Option<String>,
    backchannel_client_notification_endpoint: Option<String>,
    require_pushed_authorization_requests: bool,
}

fn build_dynamic_client_registration_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    input: DynamicClientRegistrationResponseInput,
) -> QidResult<DynamicClientRegistrationResponse> {
    let registration_client_uri = dcr_registration_client_uri(state, &input.client_id);
    let registration_access_token = sign_dcr_registration_access_token(
        state,
        issuer,
        &input.client_id,
        &input.client_record_id,
        &registration_client_uri,
    )?;
    let client_secret_expires_at = input.client_secret.as_ref().map(|_| 0);
    Ok(DynamicClientRegistrationResponse {
        client_id: input.client_id,
        client_id_issued_at: input.client_id_issued_at,
        registration_access_token: Some(registration_access_token),
        registration_client_uri: Some(registration_client_uri),
        client_secret: input.client_secret,
        client_secret_expires_at,
        redirect_uris: input.redirect_uris,
        grant_types: input.grant_types,
        token_endpoint_auth_method: input.token_endpoint_auth_method,
        mtls_certificate_thumbprints: input.mtls_certificate_thumbprints,
        jwks: input.jwks,
        client_name: input.client_name,
        client_uri: input.client_uri,
        logo_uri: input.logo_uri,
        contacts: input.contacts,
        post_logout_redirect_uris: input.post_logout_redirect_uris,
        default_max_age: input.default_max_age,
        require_auth_time: Some(input.require_auth_time),
        sector_identifier_uri: input.sector_identifier_uri,
        subject_type: input.subject_type,
        backchannel_logout_uri: input.backchannel_logout_uri,
        frontchannel_logout_uri: input.frontchannel_logout_uri,
        backchannel_client_notification_endpoint: input.backchannel_client_notification_endpoint,
        require_pushed_authorization_requests: input.require_pushed_authorization_requests,
    })
}

fn dcr_registration_client_uri<R: Repository>(state: &SharedState<R>, client_id: &str) -> String {
    let base = state.plan.public_base_url.trim_end_matches('/');
    let path = state
        .paths
        .dynamic_client_registration_management
        .replace(":client_id", client_id);
    format!("{base}{path}")
}

/// Ties a registration access token to the internal record it was issued for.
///
/// A public `client_id` can be registered again after its client is deleted; the
/// record id cannot, so management requests must present a token from the
/// registration that currently holds the id.
const DCR_CLIENT_RECORD_ID_CLAIM: &str = "client_record_id";

/// A management request for a public id that no longer resolves is
/// unauthenticated, whether the id was absent or ambiguous.
const DCR_MANAGEMENT_CLIENT_UNAUTHORIZED: &str = "DCR management client authentication failed";

fn sign_dcr_registration_access_token<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: &str,
    client_record_id: &str,
    registration_client_uri: &str,
) -> QidResult<String> {
    let now = qid_core::util::now_seconds();
    let exp = now
        .checked_add(
            state
                .config
                .server
                .dcr_registration_access_token_ttl_seconds,
        )
        .ok_or_else(|| QidError::Internal {
            message: "DCR registration access token expiry is out of range".to_string(),
        })?;
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        DCR_CLIENT_RECORD_ID_CLAIM.to_string(),
        serde_json::Value::String(client_record_id.to_string()),
    );
    let claims = JwtClaims {
        iss: Some(issuer.to_string()),
        sub: Some(client_id.to_string()),
        aud: Some(Audience::single(registration_client_uri.to_string())),
        exp: Some(exp as usize),
        nbf: Some(now as usize),
        iat: Some(now as usize),
        jti: Some(format!("rat_{}", ulid::Ulid::new())),
        extra,
    };
    state.signer.sign(&claims).map_err(|e| QidError::Crypto {
        message: format!("failed to sign DCR registration access token: {e}"),
    })
}

/// Both registered redirect URIs and post-logout return URIs become browser
/// navigation targets, so registration applies one shared syntax policy to both.
/// The checked URL is returned so callers can apply policy without reparsing.
fn validate_registered_redirect_uri(uri: &str, field: &str) -> QidResult<url::Url> {
    match qid_core::oauth::validate_redirect_uri_url(uri) {
        Ok(parsed) => Ok(parsed),
        Err(qid_core::oauth::RedirectUriError::Wildcard) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must not contain wildcards"),
        }),
        Err(qid_core::oauth::RedirectUriError::InvalidUrl(_)) => Err(QidError::BadRequest {
            message: format!("{field} {uri} is not a valid URL"),
        }),
        Err(qid_core::oauth::RedirectUriError::Fragment) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must not contain a fragment"),
        }),
        Err(qid_core::oauth::RedirectUriError::InsecureScheme) => Err(QidError::BadRequest {
            message: format!("{field} {uri} must use https except loopback http"),
        }),
    }
}

fn validate_pairwise_membership<R: Repository>(
    state: &SharedState<R>,
    client: &Client,
) -> QidResult<()> {
    let realm = super::token::oauth_realm_config(state, &client.realm_id)?;
    super::trusted_pairwise_sector(realm, client)
        .map(|_| ())
        .map_err(|reason| QidError::BadRequest {
            message: reason.to_string(),
        })
}

/// OIDC Core §8.1 requires a sector URI for pairwise clients with redirect
/// URIs on several hosts. qid only checks local syntax: it never fetches the
/// sector document, so no redirect-URI inclusion or host control is claimed.
fn validate_sector_identifier_uri(uri: &str) -> QidResult<()> {
    let parsed = url::Url::parse(uri).map_err(|_| QidError::BadRequest {
        message: "sector_identifier_uri is not a valid URL".to_string(),
    })?;
    if parsed.scheme() != "https" {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri must use https".to_string(),
        });
    }
    if parsed.host().is_none() {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri must have a host".to_string(),
        });
    }
    Ok(())
}

fn validate_dynamic_client_metadata(
    req: &DynamicClientRegistrationRequest,
) -> QidResult<DynamicClientMetadata> {
    if req.introspection_signed_response_alg.is_some() {
        return Err(QidError::BadRequest {
            message: "introspection_signed_response_alg is set by realm introspection policy, not client registration".to_string(),
        });
    }
    let mut redirect_hosts = BTreeSet::new();
    for redirect_uri in &req.redirect_uris {
        redirect_hosts.insert(
            validate_registered_redirect_uri(redirect_uri, "redirect_uri")?
                .host_str()
                .unwrap_or_default()
                .to_owned(),
        );
    }
    for redirect_uri in &req.post_logout_redirect_uris {
        validate_registered_redirect_uri(redirect_uri, "post_logout_redirect_uri")?;
    }
    if let Some(uri) = req.frontchannel_logout_uri.as_deref() {
        validate_registered_redirect_uri(uri, "frontchannel_logout_uri")?;
    }
    let auth_method = req
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "client_secret_basic".to_string());
    if !matches!(
        auth_method.as_str(),
        "none"
            | "client_secret_basic"
            | "client_secret_post"
            | "private_key_jwt"
            | "tls_client_auth"
            | "self_signed_tls_client_auth"
    ) {
        return Err(QidError::BadRequest {
            message: "unsupported token_endpoint_auth_method".to_string(),
        });
    }
    let client_type = if auth_method == "none" {
        ClientType::Public
    } else {
        ClientType::Confidential
    };
    let grant_types = if req.grant_types.is_empty() {
        vec!["authorization_code".to_string()]
    } else {
        req.grant_types.clone()
    };
    if grant_types
        .iter()
        .any(|g| g == "implicit" || g == "password")
    {
        return Err(QidError::BadRequest {
            message: "implicit and password grants are forbidden for new clients".to_string(),
        });
    }
    if client_type == ClientType::Public && grant_types.iter().any(|g| g == "client_credentials") {
        return Err(QidError::BadRequest {
            message: "public clients cannot use client_credentials".to_string(),
        });
    }
    if grant_types.iter().any(|g| !is_supported_grant_type(g)) {
        return Err(QidError::BadRequest {
            message: "unsupported grant_type".to_string(),
        });
    }
    if matches!(
        auth_method.as_str(),
        "tls_client_auth" | "self_signed_tls_client_auth"
    ) && req.mtls_certificate_thumbprints.is_empty()
    {
        return Err(QidError::BadRequest {
            message: "mTLS clients require mtls_certificate_thumbprints".to_string(),
        });
    }
    if auth_method == "private_key_jwt" {
        validate_client_jwks(&req.jwks)?;
    }
    if let Some(ref subject_type) = req.subject_type
        && subject_type != "public"
        && subject_type != "pairwise"
    {
        return Err(QidError::BadRequest {
            message: "unsupported subject_type".to_string(),
        });
    }
    if let Some(uri) = req.sector_identifier_uri.as_deref() {
        validate_sector_identifier_uri(uri)?;
    } else if req.subject_type.as_deref() == Some("pairwise") && redirect_hosts.len() > 1 {
        return Err(QidError::BadRequest {
            message: "sector_identifier_uri is required for pairwise clients with multiple redirect URI hosts".to_string(),
        });
    }
    Ok(DynamicClientMetadata {
        client_type,
        auth_method,
        grant_types,
    })
}

fn validate_client_jwks(jwks: &serde_json::Value) -> QidResult<()> {
    let keys = jwks
        .get("keys")
        .and_then(|value| value.as_array())
        .ok_or_else(|| QidError::BadRequest {
            message: "private_key_jwt clients require jwks.keys".to_string(),
        })?;
    if keys.is_empty() {
        return Err(QidError::BadRequest {
            message: "private_key_jwt clients require at least one JWK".to_string(),
        });
    }
    for (idx, key) in keys.iter().enumerate() {
        let object = key.as_object().ok_or_else(|| QidError::BadRequest {
            message: format!("jwks.keys[{idx}] must be an object"),
        })?;
        match object.get("kty").and_then(|value| value.as_str()) {
            Some("RSA") => {
                let n_bits = object
                    .get("n")
                    .and_then(|v| v.as_str())
                    .map(rsa_modulus_bit_len)
                    .transpose()?
                    .unwrap_or(0);
                if n_bits < 2048 {
                    return Err(QidError::BadRequest {
                        message: format!(
                            "jwks.keys[{idx}] RSA key size {n_bits} is too small, minimum 2048 bits"
                        ),
                    });
                }
            }
            Some("EC") => match object.get("crv").and_then(|v| v.as_str()) {
                Some("P-256" | "P-384" | "P-521") => {}
                Some(other) => {
                    return Err(QidError::BadRequest {
                        message: format!(
                            "jwks.keys[{idx}] EC curve {other} is unsupported, minimum P-256"
                        ),
                    });
                }
                None => {
                    return Err(QidError::BadRequest {
                        message: format!("jwks.keys[{idx}] EC missing crv"),
                    });
                }
            },
            Some("OKP") => {}
            Some(other) => {
                return Err(QidError::BadRequest {
                    message: format!("jwks.keys[{idx}].kty is unsupported: {other}"),
                });
            }
            None => {
                return Err(QidError::BadRequest {
                    message: format!("jwks.keys[{idx}] missing kty"),
                });
            }
        }
    }
    Ok(())
}

fn rsa_modulus_bit_len(encoded: &str) -> QidResult<usize> {
    let modulus = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|err| QidError::BadRequest {
            message: format!("RSA JWK modulus is not valid base64url: {err}"),
        })?;
    let first_non_zero = modulus
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(modulus.len());
    let significant = &modulus[first_non_zero..];
    let Some(first) = significant.first() else {
        return Ok(0);
    };
    Ok((significant.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
}

fn dcr_management_unauthorized() -> QidError {
    QidError::Unauthorized {
        message: DCR_MANAGEMENT_CLIENT_UNAUTHORIZED.to_string(),
    }
}

async fn authenticate_dcr_management_client<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    client_id: &str,
) -> QidResult<(Client, String, String)> {
    let bearer = extract_bearer_token(headers).map_err(|_| dcr_management_unauthorized())?;
    if let Some(token) = bearer {
        let client = super::find_client_across_realms(state, client_id)
            .await
            .map_err(|error| match error {
                QidError::Unauthorized { .. } => dcr_management_unauthorized(),
                other => other,
            })?;
        validate_dcr_registration_access_token(state, token, client_id, &client.id)
            .map_err(|_| dcr_management_unauthorized())?;
        let issuer = state.require_realm(&client.realm_id)?.issuer.clone();
        let realm_id = client.realm_id.clone();
        return Ok((client, realm_id, issuer));
    }
    let basic = extract_basic_client_auth(headers)
        .map_err(|_| dcr_management_unauthorized())?
        .ok_or_else(dcr_management_unauthorized)?;
    if basic.client_id != client_id {
        return Err(dcr_management_unauthorized());
    }
    let client = super::find_client_across_realms(state, client_id)
        .await
        .map_err(|error| match error {
            QidError::Unauthorized { .. } => dcr_management_unauthorized(),
            other => other,
        })?;
    if client.client_type != ClientType::Confidential {
        return Err(dcr_management_unauthorized());
    }
    verify_client_secret(&client, Some(basic.client_secret.as_str()))
        .map_err(|_| dcr_management_unauthorized())?;
    let issuer = state.require_realm(&client.realm_id)?.issuer.clone();
    let realm_id = client.realm_id.clone();
    Ok((client, realm_id, issuer))
}

fn extract_bearer_token(headers: &HeaderMap) -> QidResult<Option<&str>> {
    bearer_token(headers).map_err(|_| QidError::Unauthorized {
        message: "ambiguous Authorization header".to_string(),
    })
}

fn validate_dcr_registration_access_token<R: Repository>(
    state: &SharedState<R>,
    token: &str,
    client_id: &str,
    client_record_id: &str,
) -> QidResult<()> {
    let claims = state
        .signer
        .decode_signature_only(token)
        .map_err(|e| QidError::Unauthorized {
            message: format!("invalid registration access token: {e}"),
        })?;
    let claims = claims.claims;
    if claims.sub.as_deref() != Some(client_id) {
        return Err(QidError::Unauthorized {
            message: "registration access token subject mismatch".to_string(),
        });
    }
    let expected_audience = dcr_registration_client_uri(state, client_id);
    if !claims.aud_contains(&expected_audience) {
        return Err(QidError::Unauthorized {
            message: "registration access token audience mismatch".to_string(),
        });
    }
    let now = qid_core::util::now_seconds();
    if claims.exp.is_none_or(|exp| exp as u64 <= now) {
        return Err(QidError::Unauthorized {
            message: "registration access token expired".to_string(),
        });
    }
    if claims.nbf.is_some_and(|nbf| nbf as u64 > now + 60) {
        return Err(QidError::Unauthorized {
            message: "registration access token is not yet valid".to_string(),
        });
    }
    if claims
        .extra
        .get(DCR_CLIENT_RECORD_ID_CLAIM)
        .and_then(|id| id.as_str())
        != Some(client_record_id)
    {
        return Err(QidError::Unauthorized {
            message: "registration access token client record mismatch".to_string(),
        });
    }
    Ok(())
}

/// Build the management response from the client authenticated for this request.
///
/// The public client id can be re-registered while this request is in flight;
/// metadata must come from the record the token or client secret authenticated.
fn build_management_get_response<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client: Client,
) -> QidResult<DynamicClientRegistrationResponse> {
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_record_id: client.id.clone(),
            client_id: client.client_id.clone(),
            client_id_issued_at: None,
            client_secret: None,
            redirect_uris: client.redirect_uris,
            grant_types: client.grant_types,
            token_endpoint_auth_method: client.token_endpoint_auth_method,
            mtls_certificate_thumbprints: client.mtls_certificate_thumbprints,
            jwks: client.jwks,
            client_name: client.client_name,
            client_uri: client.client_uri,
            logo_uri: client.logo_uri,
            contacts: client.contacts,
            post_logout_redirect_uris: client.post_logout_redirect_uris,
            default_max_age: client.default_max_age,
            require_auth_time: client.require_auth_time,
            sector_identifier_uri: client.sector_identifier_uri,
            subject_type: client.subject_type,
            backchannel_logout_uri: client.backchannel_logout_uri,
            frontchannel_logout_uri: client.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: client
                .backchannel_client_notification_endpoint,
            require_pushed_authorization_requests: client.require_pushed_authorization_requests,
        },
    )
}

/// Update the authenticated record by its immutable id, never by public client id.
async fn apply_management_update<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: String,
    existing: Client,
    req: DynamicClientRegistrationRequest,
    metadata: DynamicClientMetadata,
) -> QidResult<DynamicClientRegistrationResponse> {
    let generated_secret = (metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        )
        && existing.client_secret_hash.is_none())
    .then(|| format!("secret_{}", ulid::Ulid::new()));
    let client_secret_hash = if metadata.client_type == ClientType::Confidential
        && matches!(
            metadata.auth_method.as_str(),
            "client_secret_basic" | "client_secret_post"
        ) {
        generated_secret
            .as_deref()
            .map(qid_core::util::client_secret_hash)
            .or(existing.client_secret_hash)
    } else {
        None
    };
    let updated = Client {
        id: existing.id,
        realm_id: existing.realm_id,
        client_id: existing.client_id,
        client_type: metadata.client_type,
        token_endpoint_auth_method: metadata.auth_method.clone(),
        client_secret_hash,
        mtls_certificate_thumbprints: req.mtls_certificate_thumbprints.clone(),
        jwks: req.jwks.clone(),
        redirect_uris: req.redirect_uris.clone(),
        grant_types: metadata.grant_types.clone(),
        client_name: req.client_name.clone(),
        client_uri: req.client_uri.clone(),
        logo_uri: req.logo_uri.clone(),
        contacts: req.contacts.clone(),
        post_logout_redirect_uris: req.post_logout_redirect_uris.clone(),
        default_max_age: req.default_max_age,
        require_auth_time: req.require_auth_time,
        sector_identifier_uri: req.sector_identifier_uri.clone(),
        subject_type: req.subject_type.clone(),
        backchannel_logout_uri: req.backchannel_logout_uri.clone(),
        frontchannel_logout_uri: req.frontchannel_logout_uri.clone(),
        backchannel_client_notification_endpoint: req
            .backchannel_client_notification_endpoint
            .clone(),
        require_pushed_authorization_requests: req.require_pushed_authorization_requests,
    };
    validate_pairwise_membership(state, &updated)?;
    state
        .repo
        .update_client(&updated)
        .await
        .map_err(|error| match error {
            QidError::NotFound { .. } => QidError::Unauthorized {
                message: DCR_MANAGEMENT_CLIENT_UNAUTHORIZED.to_string(),
            },
            other => other,
        })?;
    build_dynamic_client_registration_response(
        state,
        issuer,
        DynamicClientRegistrationResponseInput {
            client_record_id: updated.id,
            client_id,
            client_id_issued_at: None,
            client_secret: generated_secret,
            redirect_uris: req.redirect_uris,
            grant_types: metadata.grant_types,
            token_endpoint_auth_method: metadata.auth_method,
            mtls_certificate_thumbprints: req.mtls_certificate_thumbprints,
            jwks: req.jwks,
            client_name: req.client_name,
            client_uri: req.client_uri,
            logo_uri: req.logo_uri,
            contacts: req.contacts,
            post_logout_redirect_uris: req.post_logout_redirect_uris,
            default_max_age: req.default_max_age,
            require_auth_time: req.require_auth_time,
            sector_identifier_uri: req.sector_identifier_uri,
            subject_type: req.subject_type,
            backchannel_logout_uri: req.backchannel_logout_uri,
            frontchannel_logout_uri: req.frontchannel_logout_uri,
            backchannel_client_notification_endpoint: req.backchannel_client_notification_endpoint,
            require_pushed_authorization_requests: req.require_pushed_authorization_requests,
        },
    )
}

/// Delete the authenticated record by its immutable id, never by public client id.
async fn delete_management_client<R: Repository>(
    state: &SharedState<R>,
    realm_id: &RealmId,
    client: &Client,
) -> QidResult<()> {
    state.repo.delete_client(realm_id, &client.id).await
}

pub async fn dynamic_client_registration_get<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let (client, realm_id, issuer) = super::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    match build_management_get_response(&state, &issuer, client) {
        Ok(response) => Json(response).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn dynamic_client_registration_update<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    JsonObject(req): JsonObject<DynamicClientRegistrationRequest>,
) -> Response {
    if req
        .client_id
        .as_deref()
        .is_some_and(|body_client_id| body_client_id != client_id)
    {
        return qid_http::error_response(QidError::BadRequest {
            message: "client_id in request body must match management path".to_string(),
        });
    }
    let metadata = super::error_response_or_return!(validate_dynamic_client_metadata(&req));
    let (existing, realm_id, issuer) = super::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    if let Some(response) = validate_callback_destinations(&state, &realm_id, &req) {
        return response;
    }
    if req.require_pushed_authorization_requests
        && !oauth_feature_enabled(&state, &realm_id, |oauth| oauth.par.enabled)
    {
        return unsupported_par_client_metadata_response();
    }
    match apply_management_update(&state, &issuer, client_id, existing, req, metadata).await {
        Ok(response) => Json(response).into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

pub async fn dynamic_client_registration_delete<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let (client, realm_id, _) = super::error_response_or_return!(
        authenticate_dcr_management_client(&state, &headers, &client_id).await
    );
    if !oauth_feature_enabled(&state, &realm_id, |oauth| {
        oauth.dynamic_client_registration.enabled
    }) {
        return qid_http::error_response(QidError::BadRequest {
            message: "dynamic client registration is disabled".to_string(),
        });
    }
    let client_realm_id = RealmId::from(realm_id);
    match delete_management_client(&state, &client_realm_id, &client).await {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(e) => qid_http::error_response(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Body,
        http::{
            HeaderMap, HeaderValue, Method, Request, StatusCode, header::AUTHORIZATION,
            header::CONTENT_TYPE,
        },
    };
    use qid_storage::{FileRepository, SqlRepository};
    use tower::ServiceExt;

    #[test]
    fn dcr_bearer_extractor_rejects_ambiguous_authorization_fields() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token"));
        assert_eq!(extract_bearer_token(&headers).unwrap(), Some("token"));

        headers.append(AUTHORIZATION, HeaderValue::from_static("Basic other"));
        assert!(extract_bearer_token(&headers).is_err());
    }

    #[test]
    fn dcr_rejects_rsa_jwk_by_actual_modulus_bits() {
        let weak_modulus = URL_SAFE_NO_PAD.encode([0x7fu8; 192]);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "n": weak_modulus,
                "e": "AQAB"
            }]
        });
        let err = validate_client_jwks(&jwks).unwrap_err();
        assert!(err.to_string().contains("1535"));
    }

    fn dcr_request_with_subject_type(
        subject_type: Option<&str>,
    ) -> DynamicClientRegistrationRequest {
        serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://client.example.com/cb"],
            "subject_type": subject_type,
        }))
        .unwrap()
    }

    fn dcr_request_with_redirect_uri(redirect_uri: &str) -> DynamicClientRegistrationRequest {
        serde_json::from_value(serde_json::json!({
            "redirect_uris": [redirect_uri],
        }))
        .unwrap()
    }

    #[test]
    fn dcr_rejects_client_introspection_algorithm_overrides() {
        let req = serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://client.example.com/cb"],
            "introspection_signed_response_alg": "RS256",
        }))
        .unwrap();
        let error = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(error.message().contains("realm introspection policy"));
    }

    #[test]
    fn dcr_rejects_redirect_uri_with_fragment() {
        let req = dcr_request_with_redirect_uri("https://client.example.com/cb#frag");
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("must not contain a fragment"));
    }

    #[test]
    fn dcr_rejects_redirect_uri_with_wildcard() {
        let req = dcr_request_with_redirect_uri("https://*.example.com/cb");
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("must not contain wildcards"));
    }

    #[test]
    fn dcr_rejects_spoofed_loopback_redirect_uri() {
        let req = dcr_request_with_redirect_uri("http://127.evil.example/cb");
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("must use https"));
    }

    #[test]
    fn dcr_accepts_https_and_localhost_http_redirect_uris() {
        for redirect_uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
            let req = dcr_request_with_redirect_uri(redirect_uri);
            validate_dynamic_client_metadata(&req).unwrap();
        }
    }

    fn dcr_request_with_post_logout_redirect_uri(uri: &str) -> DynamicClientRegistrationRequest {
        serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://client.example.com/cb"],
            "post_logout_redirect_uris": [uri],
        }))
        .unwrap()
    }

    #[test]
    fn dcr_rejects_unsafe_post_logout_redirect_uri() {
        for (uri, reason) in [
            (
                "https://client.example.com/cb#frag",
                "must not contain a fragment",
            ),
            ("https://*.example.com/cb", "must not contain wildcards"),
            ("http://127.evil.example/cb", "must use https"),
            ("not a url", "is not a valid URL"),
        ] {
            let req = dcr_request_with_post_logout_redirect_uri(uri);
            let err = validate_dynamic_client_metadata(&req).unwrap_err();
            assert!(
                err.to_string().contains("post_logout_redirect_uri"),
                "{uri}: {err}"
            );
            assert!(err.to_string().contains(reason), "{uri}: {err}");
        }
    }

    #[test]
    fn dcr_accepts_https_and_localhost_http_post_logout_redirect_uris() {
        for uri in ["https://client.example.com/cb", "http://localhost:3000/cb"] {
            let req = dcr_request_with_post_logout_redirect_uri(uri);
            validate_dynamic_client_metadata(&req).unwrap();
        }
    }

    fn dcr_request_with_frontchannel_logout_uri(uri: &str) -> DynamicClientRegistrationRequest {
        serde_json::from_value(serde_json::json!({
            "redirect_uris": ["https://client.example.com/cb"],
            "frontchannel_logout_uri": uri,
        }))
        .unwrap()
    }

    #[test]
    fn dcr_validates_frontchannel_logout_uri() {
        for (uri, reason) in [
            (
                "https://client.example.com/logout#frag",
                "must not contain a fragment",
            ),
            ("https://*.example.com/logout", "must not contain wildcards"),
            ("http://127.evil.example/logout", "must use https"),
            ("javascript:alert(1)", "must use https"),
            ("data:text/html,logout", "must use https"),
            ("not a url", "is not a valid URL"),
        ] {
            let req = dcr_request_with_frontchannel_logout_uri(uri);
            let err = validate_dynamic_client_metadata(&req).unwrap_err();
            assert!(
                err.to_string().contains("frontchannel_logout_uri"),
                "{uri}: {err}"
            );
            assert!(err.to_string().contains(reason), "{uri}: {err}");
        }
        for uri in [
            "https://client.example.com/logout?tenant=1",
            "http://localhost:3000/logout",
        ] {
            let req = dcr_request_with_frontchannel_logout_uri(uri);
            validate_dynamic_client_metadata(&req).unwrap();
        }
    }

    #[test]
    fn dcr_rejects_ephemeral_subject_type() {
        let req = dcr_request_with_subject_type(Some("ephemeral"));
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("unsupported subject_type"));
    }

    #[test]
    fn dcr_rejects_unknown_subject_type() {
        let req = dcr_request_with_subject_type(Some("other"));
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("unsupported subject_type"));
    }

    #[test]
    fn dcr_accepts_public_pairwise_and_default_subject_type() {
        for subject_type in [None, Some("public"), Some("pairwise")] {
            let req = dcr_request_with_subject_type(subject_type);
            validate_dynamic_client_metadata(&req).unwrap();
        }
    }

    fn dcr_request_with_sector_metadata(
        subject_type: Option<&str>,
        sector_identifier_uri: Option<&str>,
        redirect_uris: &[&str],
    ) -> DynamicClientRegistrationRequest {
        serde_json::from_value(serde_json::json!({
            "redirect_uris": redirect_uris,
            "subject_type": subject_type,
            "sector_identifier_uri": sector_identifier_uri,
        }))
        .unwrap()
    }

    #[test]
    fn dcr_accepts_https_sector_identifier_uri() {
        let req = dcr_request_with_sector_metadata(
            Some("pairwise"),
            Some("https://sector.example.net/sector.json"),
            &["https://client.example.com/cb"],
        );
        validate_dynamic_client_metadata(&req).unwrap();
    }

    #[test]
    fn dcr_rejects_malformed_and_non_https_sector_identifier_uri() {
        for uri in [
            "::not-a-url::",
            "http://sector.example.net/sector.json",
            "https://",
        ] {
            let req = dcr_request_with_sector_metadata(
                Some("public"),
                Some(uri),
                &["https://client.example.com/cb"],
            );
            let err = validate_dynamic_client_metadata(&req).unwrap_err();
            assert!(
                err.to_string().contains("sector_identifier_uri"),
                "{uri}: {err}"
            );
            assert!(!err.to_string().contains(uri), "{uri}: {err}");
        }
    }

    #[test]
    fn dcr_requires_sector_uri_for_multi_host_pairwise() {
        let req = dcr_request_with_sector_metadata(
            Some("pairwise"),
            None,
            &["https://one.example.com/cb", "https://two.example.org/cb"],
        );
        let err = validate_dynamic_client_metadata(&req).unwrap_err();
        assert!(err.to_string().contains("sector_identifier_uri"), "{err}");
        assert!(err.to_string().contains("required"), "{err}");
    }

    #[test]
    fn dcr_accepts_multi_host_pairwise_with_valid_sector_uri() {
        let req = dcr_request_with_sector_metadata(
            Some("pairwise"),
            Some("https://sector.example.net/sector.json"),
            &["https://one.example.com/cb", "https://two.example.org/cb"],
        );
        validate_dynamic_client_metadata(&req).unwrap();
    }

    #[test]
    fn dcr_allows_multi_host_public_and_single_host_pairwise_without_sector_uri() {
        for (subject_type, redirect_uris) in [
            (
                None,
                &["https://one.example.com/cb", "https://two.example.org/cb"][..],
            ),
            (
                Some("public"),
                &["https://one.example.com/cb", "https://two.example.org/cb"][..],
            ),
            (
                Some("pairwise"),
                &[
                    "https://client.example.com/cb",
                    "https://client.example.com/other",
                ][..],
            ),
        ] {
            let req = dcr_request_with_sector_metadata(subject_type, None, redirect_uris);
            validate_dynamic_client_metadata(&req).unwrap();
        }
    }

    #[test]
    fn dcr_accepts_rsa_jwk_with_2048_bit_modulus() {
        let mut modulus = vec![0u8; 256];
        modulus[0] = 0x80;
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "n": URL_SAFE_NO_PAD.encode(modulus),
                "e": "AQAB"
            }]
        });
        validate_client_jwks(&jwks).unwrap();
    }

    fn dcr_binding_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
        let mut config = qid_core::test_helpers::test_config();
        let dcr = &mut config.realms[0].protocols.oauth.dynamic_client_registration;
        dcr.enabled = true;
        dcr.allow_open_registration = true;
        Arc::new(
            SharedState::new(
                config,
                repo,
                Arc::new(qid_crypto::LocalSigner::from_secret(
                    "test",
                    b"test-secret-for-tests",
                )),
                serde_json::json!({ "keys": [] }),
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn dcr_registration_access_token_honors_configured_ttl() {
        let path = std::env::temp_dir().join(format!("qid_dcr_rat_ttl_{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        let mut config = qid_core::test_helpers::test_config();
        config.server.dcr_registration_access_token_ttl_seconds = 7200;
        let state = Arc::new(
            SharedState::new(
                config,
                repo,
                Arc::new(qid_crypto::LocalSigner::from_secret(
                    "test",
                    b"test-secret-for-tests",
                )),
                serde_json::json!({ "keys": [] }),
            )
            .unwrap(),
        );
        let rat = sign_dcr_registration_access_token(
            &state,
            "https://id.example.com",
            "ttl-client",
            "record-1",
            "https://id.example.com/oauth2/register/ttl-client",
        )
        .unwrap();
        let data = state.signer.decode_signature_only(&rat).unwrap();
        let exp = data.claims.exp.expect("RAT carries exp");
        let iat = data.claims.iat.expect("RAT carries iat");
        assert_eq!(exp - iat, 7200);
        let _ = std::fs::remove_file(&path);
    }

    fn dcr_binding_client(id: &str, public_id: &str, name: &str) -> Client {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "realm_id": "test",
            "client_id": public_id,
            "client_type": "public",
            "token_endpoint_auth_method": "none",
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code"],
            "client_name": name,
        }))
        .unwrap()
    }

    /// A registration is authenticated before the public client id can be
    /// replaced. Every management operation must then address that record,
    /// even though the public id already names a different registration.
    async fn assert_dcr_management_uses_authenticated_record<R: Repository>(
        state: &Arc<SharedState<R>>,
        repo: &R,
    ) {
        const PUBLIC_ID: &str = "dcr-race-client";
        const ISSUER: &str = "https://id.example.com";
        let realm = RealmId::from("test");
        let client_a = dcr_binding_client("client-a", PUBLIC_ID, "registration-a");
        repo.create_client(&client_a).await.unwrap();

        let rat = sign_dcr_registration_access_token(
            state,
            ISSUER,
            PUBLIC_ID,
            &client_a.id,
            &dcr_registration_client_uri(state, PUBLIC_ID),
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {rat}")).unwrap(),
        );
        let (authenticated, _, _) = authenticate_dcr_management_client(state, &headers, PUBLIC_ID)
            .await
            .unwrap();
        assert_eq!(authenticated.id, client_a.id);

        // Simulate the delete/re-register race after authentication: B now owns
        // the public id, while the authenticated registration is still A.
        repo.delete_client(&realm, &client_a.id).await.unwrap();
        let client_b = dcr_binding_client("client-b", PUBLIC_ID, "registration-b");
        repo.create_client(&client_b).await.unwrap();

        let get = build_management_get_response(state, ISSUER, authenticated.clone()).unwrap();
        assert_eq!(get.client_name.as_deref(), Some("registration-a"));
        let claims = state
            .signer
            .decode_signature_only(get.registration_access_token.as_deref().unwrap())
            .unwrap();
        assert_eq!(
            claims
                .claims
                .extra
                .get(DCR_CLIENT_RECORD_ID_CLAIM)
                .and_then(|id| id.as_str()),
            Some(client_a.id.as_str())
        );

        let update_req: DynamicClientRegistrationRequest =
            serde_json::from_value(serde_json::json!({
                "client_id": PUBLIC_ID,
                "redirect_uris": ["https://app.example.com/updated"],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
                "client_name": "updated-by-a",
            }))
            .unwrap();
        let metadata = validate_dynamic_client_metadata(&update_req).unwrap();
        let race_error = apply_management_update(
            state,
            ISSUER,
            PUBLIC_ID.to_string(),
            authenticated.clone(),
            update_req,
            metadata,
        )
        .await
        .expect_err("an update of a deleted registration must not report success");
        assert!(
            matches!(race_error, QidError::Unauthorized { .. }),
            "{race_error}"
        );

        // A delete after authentication must also fail when the public id is
        // free; FileRepository could otherwise reinsert the deleted record.
        const FREE_PUBLIC_ID: &str = "dcr-race-free-client";
        let client_c = dcr_binding_client("client-c", FREE_PUBLIC_ID, "registration-c");
        repo.create_client(&client_c).await.unwrap();
        let rat_c = sign_dcr_registration_access_token(
            state,
            ISSUER,
            FREE_PUBLIC_ID,
            &client_c.id,
            &dcr_registration_client_uri(state, FREE_PUBLIC_ID),
        )
        .unwrap();
        let mut headers_c = HeaderMap::new();
        headers_c.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {rat_c}")).unwrap(),
        );
        let (authenticated_c, _, _) =
            authenticate_dcr_management_client(state, &headers_c, FREE_PUBLIC_ID)
                .await
                .unwrap();
        repo.delete_client(&realm, &client_c.id).await.unwrap();
        let free_update_req: DynamicClientRegistrationRequest =
            serde_json::from_value(serde_json::json!({
                "client_id": FREE_PUBLIC_ID,
                "redirect_uris": ["https://app.example.com/updated"],
                "grant_types": ["authorization_code"],
                "token_endpoint_auth_method": "none",
            }))
            .unwrap();
        let free_metadata = validate_dynamic_client_metadata(&free_update_req).unwrap();
        let free_error = apply_management_update(
            state,
            ISSUER,
            FREE_PUBLIC_ID.to_string(),
            authenticated_c,
            free_update_req,
            free_metadata,
        )
        .await
        .expect_err("an update of a deleted registration must not restore it");
        assert!(
            matches!(free_error, QidError::Unauthorized { .. }),
            "{free_error}"
        );

        delete_management_client(state, &realm, &authenticated)
            .await
            .unwrap();
        let clients = repo.list_clients(&realm).await.unwrap();
        assert!(clients.iter().all(|client| client.id != client_a.id));
        assert!(clients.iter().all(|client| client.id != client_c.id));
        let b_after = clients
            .iter()
            .find(|client| client.id == client_b.id)
            .expect("registration B must survive management of registration A");
        assert_eq!(b_after.client_name.as_deref(), Some("registration-b"));
        assert_eq!(b_after.redirect_uris, client_b.redirect_uris);
    }

    /// A management request authenticated by a RAT for a client that has since
    /// been deleted must fail as unauthorized for GET, PUT and DELETE alike.
    async fn assert_dcr_missing_client_management_is_unauthorized<R: Repository>(
        state: &Arc<SharedState<R>>,
        repo: &R,
    ) {
        const PUBLIC_ID: &str = "dcr-missing-client";
        const ISSUER: &str = "https://id.example.com";
        let realm = RealmId::from("test");
        let client = dcr_binding_client("deleted-client", PUBLIC_ID, "deleted");
        repo.create_client(&client).await.unwrap();

        let rat = sign_dcr_registration_access_token(
            state,
            ISSUER,
            PUBLIC_ID,
            &client.id,
            &dcr_registration_client_uri(state, PUBLIC_ID),
        )
        .unwrap();
        repo.delete_client(&realm, &client.id).await.unwrap();

        let app = crate::routes(&state.paths, state.config.server.max_dcr_request_bytes)
            .with_state(state.clone());
        let path = state
            .paths
            .dynamic_client_registration_management
            .replace(":client_id", PUBLIC_ID);
        let update_body = serde_json::json!({
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        })
        .to_string();
        for (method, body) in [
            (Method::GET, ""),
            (Method::PUT, update_body.as_str()),
            (Method::DELETE, ""),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(&path)
                        .header(AUTHORIZATION, format!("Bearer {rat}"))
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method}");
        }
    }

    #[tokio::test]
    async fn dcr_missing_client_management_is_unauthorized_with_file_repository() {
        let path =
            std::env::temp_dir().join(format!("qid_dcr_missing_client_{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            repo.as_ref(),
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_binding_state(repo.clone());
        assert_dcr_missing_client_management_is_unauthorized(&state, &repo).await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn dcr_missing_client_management_is_unauthorized_with_sql_repository() {
        let path =
            std::env::temp_dir().join(format!("qid_dcr_missing_client_{}.db", ulid::Ulid::new()));
        let url = format!("sqlite:{}", path.display());
        let repo = SqlRepository::connect(&url).await.unwrap();
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            &repo,
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_binding_state(Arc::new(repo.clone()));
        assert_dcr_missing_client_management_is_unauthorized(&state, &repo).await;
        repo.close().await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn dcr_management_uses_authenticated_record_with_file_repository() {
        let path =
            std::env::temp_dir().join(format!("qid_dcr_record_binding_{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            repo.as_ref(),
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_binding_state(repo.clone());
        assert_dcr_management_uses_authenticated_record(&state, &repo).await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn dcr_management_uses_authenticated_record_with_sql_repository() {
        let path =
            std::env::temp_dir().join(format!("qid_dcr_record_binding_{}.db", ulid::Ulid::new()));
        let url = format!("sqlite:{}", path.display());
        let repo = SqlRepository::connect(&url).await.unwrap();
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            &repo,
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_binding_state(Arc::new(repo.clone()));
        assert_dcr_management_uses_authenticated_record(&state, &repo).await;
        repo.close().await;
        let _ = std::fs::remove_file(&path);
    }

    fn dcr_disabled_state<R: Repository>(repo: Arc<R>) -> Arc<SharedState<R>> {
        Arc::new(
            SharedState::new(
                qid_core::test_helpers::test_config(),
                repo,
                Arc::new(qid_crypto::LocalSigner::from_secret(
                    "test",
                    b"test-secret-for-tests",
                )),
                serde_json::json!({ "keys": [] }),
            )
            .unwrap(),
        )
    }

    async fn dcr_management_status_and_body<R: Repository>(
        app: &Router,
        state: &Arc<SharedState<R>>,
        method: Method,
        client_id: &str,
        auth: Option<String>,
        body: Option<String>,
    ) -> (StatusCode, serde_json::Value) {
        use http_body_util::BodyExt as _;
        let path = state
            .paths
            .dynamic_client_registration_management
            .replace(":client_id", client_id);
        let mut builder = Request::builder().method(method).uri(&path);
        if let Some(auth) = auth {
            builder = builder.header(AUTHORIZATION, auth);
        }
        if body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        let request = builder.body(Body::from(body.unwrap_or_default())).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    async fn assert_dcr_disabled_management_hides_existence<R: Repository>(
        state: &Arc<SharedState<R>>,
    ) {
        const PUBLIC_ID: &str = "dcr-disabled-client";
        const MISSING_ID: &str = "dcr-disabled-missing";
        const ISSUER: &str = "https://id.example.com";
        let client = dcr_binding_client("disabled-client-record", PUBLIC_ID, "disabled");
        state.repo.create_client(&client).await.unwrap();
        let rat = sign_dcr_registration_access_token(
            state,
            ISSUER,
            PUBLIC_ID,
            &client.id,
            &dcr_registration_client_uri(state, PUBLIC_ID),
        )
        .unwrap();
        let app = crate::routes(&state.paths, state.config.server.max_dcr_request_bytes)
            .with_state(state.clone());
        let put_body = serde_json::json!({
            "redirect_uris": ["https://client.example.com/cb"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none",
        })
        .to_string();
        for (method, body) in [
            (Method::GET, None),
            (Method::PUT, Some(put_body.clone())),
            (Method::DELETE, None),
        ] {
            let (existing_no_auth, existing_no_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                PUBLIC_ID,
                None,
                body.clone(),
            )
            .await;
            let (missing_no_auth, missing_no_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                MISSING_ID,
                None,
                body.clone(),
            )
            .await;
            assert_eq!(existing_no_auth, StatusCode::UNAUTHORIZED, "{method}");
            assert_eq!(missing_no_auth, StatusCode::UNAUTHORIZED, "{method}");
            assert_eq!(existing_no_body, missing_no_body, "{method}");

            let (existing_bad, existing_bad_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                PUBLIC_ID,
                Some("Bearer invalid-token".to_string()),
                body.clone(),
            )
            .await;
            let (missing_bad, missing_bad_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                MISSING_ID,
                Some("Bearer invalid-token".to_string()),
                body.clone(),
            )
            .await;
            assert_eq!(existing_bad, StatusCode::UNAUTHORIZED, "{method}");
            assert_eq!(missing_bad, StatusCode::UNAUTHORIZED, "{method}");
            assert_eq!(existing_bad_body, missing_bad_body, "{method}");
            assert_eq!(existing_bad_body, existing_no_body, "{method}");

            let (mismatched_status, mismatched_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                MISSING_ID,
                Some(format!("Bearer {rat}")),
                body.clone(),
            )
            .await;
            assert_eq!(mismatched_status, StatusCode::UNAUTHORIZED, "{method}");
            assert_eq!(mismatched_body, missing_no_body, "{method}");

            let (valid_status, valid_body) = dcr_management_status_and_body(
                &app,
                state,
                method.clone(),
                PUBLIC_ID,
                Some(format!("Bearer {rat}")),
                body.clone(),
            )
            .await;
            assert_eq!(valid_status, StatusCode::BAD_REQUEST, "{method}");
            assert!(
                valid_body
                    .to_string()
                    .contains("dynamic client registration is disabled"),
                "{method}: {valid_body}"
            );
        }
    }

    #[tokio::test]
    async fn dcr_disabled_management_hides_existence_with_file_repository() {
        let path =
            std::env::temp_dir().join(format!("qid_dcr_disabled_{}.json", ulid::Ulid::new()));
        let repo = Arc::new(FileRepository::new(path.to_str().unwrap()).await.unwrap());
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            repo.as_ref(),
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_disabled_state(repo.clone());
        assert_dcr_disabled_management_hides_existence(&state).await;
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn dcr_disabled_management_hides_existence_with_sql_repository() {
        let path = std::env::temp_dir().join(format!("qid_dcr_disabled_{}.db", ulid::Ulid::new()));
        let url = format!("sqlite:{}", path.display());
        let repo = SqlRepository::connect(&url).await.unwrap();
        repo.migrate().await.unwrap();
        RealmRepository::create_realm(
            &repo,
            &"tenant-1".into(),
            &"test".into(),
            "https://id.example.com",
            None,
        )
        .await
        .unwrap();
        let state = dcr_disabled_state(Arc::new(repo.clone()));
        assert_dcr_disabled_management_hides_existence(&state).await;
        repo.close().await;
        let _ = std::fs::remove_file(&path);
    }
}
