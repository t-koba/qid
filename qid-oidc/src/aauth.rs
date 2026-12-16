//! AAuth Person Server (draft-hardt-oauth-aauth-protocol-11, steps 1-2, 5b-5c).
//!
//! Paths follow draft-hardt-oauth-aauth-protocol-11 section 11.2 (metadata
//! documents at well-known URLs; the Person Server document is
//! `aauth-person.json`) and section 11.4 (JWKS discovery), as published in
//! OpenID AAuth Protocol 1.0 draft 00. Discovery advertises `issuer` and
//! `jwks_uri`, plus `person_token_endpoint` only when person-token issuance
//! is operational (subject secret configured and a real signer present).
//! Step 5b adds internal person-token consent interactions (signed agent
//! polling plus browser-session user decisions); step 5c issues person-token
//! JWTs on the active-grant path.

use axum::{
    Extension, Form, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use qid_core::{
    config::{normalize_person_server_origin, person_server_host_key},
    state::SharedState,
};
use rand::RngCore as _;
use std::collections::HashMap;
use std::sync::Arc;

/// Person Server Metadata path (draft §11.2.2 / §15.3 well-known registration).
pub const PERSON_SERVER_METADATA_PATH: &str = "/.well-known/aauth-person.json";
/// Person Server JWKS path on the Person Server host (draft §11.4).
pub const PERSON_SERVER_JWKS_PATH: &str = "/.well-known/jwks.json";

/// Person-token request path (step 5b agent entrypoint).
///
/// The CSRF layer exempts exactly this path (see `is_csrf_exempt_path` in
/// qid-http, kept in sync with this constant): the agent request is
/// signature-authenticated and never a browser-cookie flow. The
/// interaction and consent paths below stay under CSRF protection.
pub const PERSON_TOKEN_PATH: &str = "/person-token";
/// Browser-session interaction decision paths (never CSRF-exempt).
pub const PERSON_TOKEN_INTERACTION_PATH: &str = "/person-token/interaction";
/// No-JS sign-in form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{email, password, return_to}`
/// posting to the Person Server host. It authenticates through the shared
/// password-login core (`qid_session::api::password`) so the host-only
/// session cookie issuance is identical to the JSON password API, then
/// `303` redirects to the validated same-host `return_to`.
pub const PERSON_TOKEN_FORM_SIGNIN_PATH: &str = "/person-token/interaction/signin";
/// No-JS push-completion form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{challenge_id, user_id,
/// return_to}` posting to the Person Server host. It resumes the
/// password-push challenge the sign-in form started (same
/// `qid_session::push` cores as the JSON `push/complete` API), completing
/// the host-only session cookie issuance identically and `303` redirecting
/// to the validated same-host `return_to` once the device has approved.
/// The challenge identifier travels only in the form body (never the URL);
/// the server-issued binding travels only in the `HttpOnly` push cookie,
/// so a challenge cannot be swapped across users or browsers.
pub const PERSON_TOKEN_FORM_PUSH_PATH: &str = "/person-token/interaction/signin/push";
/// No-JS consent decision form endpoint (never CSRF-exempt).
///
/// Plain `application/x-www-form-urlencoded` `{code, decision}` posting to
/// the Person Server host. It invokes the same decide core as the JSON
/// handler below, then `303` redirects back to the interaction URL, which
/// renders the decided state for HTML clients.
pub const PERSON_TOKEN_FORM_DECIDE_PATH: &str = "/person-token/interaction/decide";
/// Signed agent polling path template (never CSRF-exempt).
pub const PERSON_TOKEN_PENDING_PATH: &str = "/person-token/pending/:id";
/// Browser-session consent listing path (never CSRF-exempt).
pub const PERSON_TOKEN_CONSENTS_PATH: &str = "/person-token/consents";
/// Browser-session consent revocation path (never CSRF-exempt).
pub const PERSON_TOKEN_CONSENT_REVOKE_PATH: &str = "/person-token/consents/revoke";

/// Routes serving the Person Server discovery and consent surfaces.
///
/// Discovery advertises `issuer` and `jwks_uri`, plus `person_token_endpoint`
/// only when issuance is operational; the 5b consent endpoints exist
/// internally and are not advertised. Every route is served
/// on the Person Server host only. Signature verification replays are
/// recorded in shared storage, so replicas sharing the store share replay
/// state (see [`verify_agent_request`]).
pub fn routes<R: qid_storage::prelude::Repository>() -> Router<Arc<SharedState<R>>> {
    Router::new()
        .route(
            PERSON_SERVER_METADATA_PATH,
            axum::routing::get(person_server_metadata::<R>),
        )
        .route(
            PERSON_SERVER_JWKS_PATH,
            axum::routing::get(person_server_jwks::<R>),
        )
        .route(
            PERSON_TOKEN_PATH,
            axum::routing::post(post_person_token::<R>),
        )
        .route(
            PERSON_TOKEN_INTERACTION_PATH,
            axum::routing::get(get_person_token_interaction::<R>)
                .post(post_person_token_interaction::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_SIGNIN_PATH,
            axum::routing::post(post_person_token_interaction_signin::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_PUSH_PATH,
            axum::routing::post(post_person_token_interaction_push::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_DECIDE_PATH,
            axum::routing::post(post_person_token_interaction_decide::<R>),
        )
        .route(
            PERSON_TOKEN_PENDING_PATH,
            axum::routing::get(poll_person_token::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENTS_PATH,
            axum::routing::get(list_person_token_consents::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            axum::routing::post(revoke_person_token_consent::<R>),
        )
}

/// Realm whose configured Person Server issuer matches the request Host.
fn realm_for_host<'a, R>(
    state: &'a SharedState<R>,
    host: Option<&str>,
) -> Option<&'a qid_core::config::RealmConfig> {
    let host = host?;
    let (req_host, req_port) = split_host_header(host)?;
    state.config.realms.iter().find(|realm| {
        let Some(issuer) = realm.protocols.aauth.person_server_issuer.as_deref() else {
            return false;
        };
        let Some((issuer_host, issuer_port)) = person_server_host_key(issuer) else {
            return false;
        };
        req_host == issuer_host && req_port == issuer_port
    })
}

/// Split a Host header value into lowercased host plus effective port.
///
/// Handles `host`, `host:port`, and bracketed IPv6 (`[::1]`, `[::1]:8443`).
/// An absent port means the default HTTPS port 443.
fn split_host_header(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    // Drop any trailing dot on the hostname form.
    if let Some(stripped) = value.strip_prefix('[') {
        let (host, rest) = stripped.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if let Some(port) = rest.strip_prefix(':') {
            port.parse::<u16>().ok()?
        } else if rest.is_empty() {
            443
        } else {
            return None;
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    // Non-bracketed form: at most one colon separating an optional port.
    if value.chars().filter(|c| *c == ':').count() > 1 {
        return None;
    }
    match value.split_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return None;
            }
            Some((host.to_ascii_lowercase(), port.parse::<u16>().ok()?))
        }
        None => Some((value.to_ascii_lowercase(), 443)),
    }
}

fn host_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({"error": "not_found"})),
    )
}

async fn person_server_metadata<R: qid_storage::prelude::Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(realm) = realm_for_host(&state, host_header(&headers).as_deref()) else {
        return not_found().into_response();
    };
    let Some(issuer) = realm.protocols.aauth.normalized_person_server_issuer() else {
        return not_found().into_response();
    };
    // Configured identifiers have no trailing slash (draft 11.1.1).
    let jwks_uri = format!("{issuer}{PERSON_SERVER_JWKS_PATH}");
    // Direct profile: always `issuer` and `jwks_uri`, plus
    // `person_token_endpoint` only when issuance is operational (a subject
    // secret is configured for the realm and the signer holds a key).
    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "issuer".to_owned(),
        serde_json::Value::String(issuer.clone()),
    );
    metadata.insert("jwks_uri".to_owned(), serde_json::Value::String(jwks_uri));
    if state.aauth_subject_secret(&realm.id).is_some() && state.signer.algorithm() != "none" {
        metadata.insert(
            "person_token_endpoint".to_owned(),
            serde_json::Value::String(format!("{issuer}{PERSON_TOKEN_PATH}")),
        );
    }
    Json(serde_json::Value::Object(metadata)).into_response()
}

async fn person_server_jwks<R: qid_storage::prelude::Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let Some(_) = realm_for_host(&state, host_header(&headers).as_deref()) else {
        return not_found().into_response();
    };
    // Serve the realm signer keys through the existing JWKS machinery.
    Json(state.jwks.clone()).into_response()
}

#[cfg(test)]
#[path = "aauth/tests.rs"]
mod tests;

mod signature;

use self::signature::verify_content_digest;
#[cfg(test)]
use self::signature::{P256_ORDER_HALF, signature_base};
pub use signature::{
    AAUTH_SIGNATURE_FRESHNESS_WINDOW_SECONDS, AauthSignedRequest, AauthVerifyError,
    PendingAauthPostReplay, extract_signed_request, record_verified_post_request,
    verify_agent_post_request, verify_agent_request,
};

// ---------------------------------------------------------------------------
// Person-token consent interactions (step 5b).
//
// The agent asks for a person token with a signed `POST /person-token`.
// Without an active consent grant, the Person Server records a pending
// interaction and tells the agent out of band (via the `AAuth-Requirement`
// header) where the user can see the user code and decide. The user
// approves or denies from a browser session; the agent polls the signed
// `GET /person-token/pending/:id` endpoint until the decision lands.
// Consents can be listed and revoked from the same browser session.
//
// Discovery advertises `issuer` and `jwks_uri`, plus `person_token_endpoint`
// only when issuance is operational; the consent endpoints above exist
// internally and stay unadvertised. A signed request that reaches an active
// grant is issued a person-token JWT (step 5c).
//
// Error bodies are `application/problem+json` (`{error, detail?, status?}`)
// except for signature verification failures, which keep the §5.4
// `AAuth-Error` denial shape, and the poll `denied` body below.
// ---------------------------------------------------------------------------

/// Problem response: `application/problem+json` with the machine `error`,
/// an optional human `detail`, and the numeric `status`.
fn problem(status: StatusCode, error: &str, detail: Option<&str>) -> Response {
    let mut body = serde_json::Map::new();
    body.insert(
        "error".to_owned(),
        serde_json::Value::String(error.to_owned()),
    );
    if let Some(detail) = detail {
        body.insert(
            "detail".to_owned(),
            serde_json::Value::String(detail.to_owned()),
        );
    }
    body.insert(
        "status".to_owned(),
        serde_json::Value::from(status.as_u16()),
    );
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        )],
        Json(serde_json::Value::Object(body)),
    )
        .into_response()
}

/// Build a response header value without panicking: inputs here are ULIDs,
/// normalized origins, and generated codes, so construction cannot fail, but
/// a failure still closes as a server problem instead of panicking.
fn header_value(value: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(value).ok()
}

/// `Cache-Control: no-store` for responses that carry consent material.
fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers
}

/// Require an active browser session for `realm`.
///
/// Mirrors `qid_resource::session_auth` locally: the session cookie named by
/// the realm's `browser_session.cookie_name` must identify a stored session
/// that is still active (`qid_session::session_is_active`) and bound to the
/// same realm. Anything else is a 401 problem with no disclosure.
async fn active_session<R>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm: &qid_core::config::RealmConfig,
) -> Result<qid_core::models::Session, Response>
where
    R: qid_storage::prelude::Repository,
{
    let denied = || {
        problem(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            Some("authentication required"),
        )
    };
    let cookie = qid_http::extract_cookie(headers, &realm.sessions.browser.cookie_name);
    let Some(cookie) = cookie else {
        return Err(denied());
    };
    let session = state
        .repo
        .get_session(&cookie)
        .await
        .map_err(|_| problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None))?;
    let Some(session) = session else {
        return Err(denied());
    };
    if session.realm_id != realm.id {
        return Err(denied());
    }
    if !qid_session::session_is_active(&session, qid_core::util::now_seconds()) {
        return Err(denied());
    }
    Ok(session)
}

/// Resolve the Person Server realm, issuer, and realm id for a request, or
/// answer 404 when the host maps to no realm or the realm disables the
/// surface. Callers match on the `Result` and return the response directly.
fn person_token_scope<R>(
    state: &SharedState<R>,
    headers: &HeaderMap,
) -> Option<(
    qid_core::config::RealmConfig,
    String,
    qid_core::tenant::RealmId,
)>
where
    R: qid_storage::prelude::Repository,
{
    let realm = realm_for_host(state, host_header(headers).as_deref())?;
    let issuer = realm.protocols.aauth.normalized_person_server_issuer()?;
    Some((
        realm.clone(),
        issuer,
        qid_core::tenant::RealmId::from(realm.id.as_str()),
    ))
}

/// Crockford base-32 alphabet (no `I`, `L`, `O`, or `U`).
const INTERACTION_CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Domain separator for interaction code hashes.
const INTERACTION_CODE_HASH_LABEL: &str = "aauth-person-token-code-v1";

/// Generate a fresh interaction user code: 16 Crockford symbols derived
/// from 10 `OsRng` bytes (80 bits as sixteen 5-bit groups), returned as the
/// grouped display form (`XXXX-XXXX-XXXX-XXXX`) and the normalized form.
fn generate_interaction_code() -> (String, String) {
    let mut bytes = [0u8; 10];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut symbols = String::with_capacity(16);
    let mut accumulator: u32 = 0;
    let mut held: u32 = 0;
    for byte in bytes {
        accumulator = (accumulator << 8) | u32::from(byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            let index = ((accumulator >> held) & 31) as usize;
            symbols.push(INTERACTION_CODE_ALPHABET[index] as char);
        }
    }
    debug_assert_eq!(held, 0);
    debug_assert_eq!(symbols.len(), 16);
    let grouped = format!(
        "{}-{}-{}-{}",
        &symbols[0..4],
        &symbols[4..8],
        &symbols[8..12],
        &symbols[12..16]
    );
    (grouped, symbols)
}

/// Normalize a user-entered interaction code: trim, drop `-`/space
/// separators, uppercase, and fold the visually ambiguous Crockford inputs
/// (`I`/`L` to `1`, `O` to `0`). Anything that is not then 16 Crockford
/// symbols is rejected.
fn normalize_interaction_code(raw: &str) -> Option<String> {
    let mut normalized = String::with_capacity(16);
    for character in raw.trim().chars() {
        if character == '-' || character == ' ' {
            continue;
        }
        normalized.push(match character.to_ascii_uppercase() {
            'I' | 'L' => '1',
            'O' => '0',
            other => other,
        });
    }
    if normalized.len() != 16 {
        return None;
    }
    if !normalized
        .bytes()
        .all(|byte| INTERACTION_CODE_ALPHABET.contains(&byte))
    {
        return None;
    }
    Some(normalized)
}

/// Opaque lookup key for an interaction code: the SHA-256 of the
/// domain-separated normalized code, base64url without padding. The raw
/// code is never stored.
fn interaction_code_hash(normalized: &str) -> String {
    qid_core::util::sha256_base64url(format!("{INTERACTION_CODE_HASH_LABEL}:{normalized}"))
}

/// Escape `"` and `\` for the quoted-string parameters of the
/// `AAuth-Requirement` header.
fn escape_header_quoted(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if character == '"' || character == '\\' {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// Signed agent entrypoint: open a consent interaction for `resource`, or
/// report the active grant state.
///
/// Verification runs first: any signature failure answers with the §5.4
/// denial. The JSON body must be an object with a canonical
/// `normalize_person_server_origin` `resource`; the `mission_s256`,
/// `upstream_token`, and `subagent_token` fields must be absent or null,
/// unknown fields are rejected, `capabilities` must be an array of strings
/// when present, and `justification` is accepted and ignored. An active
/// grant for the exact (realm, issuer, agent, key, user, resource) tuple is
/// issued a person-token JWT (`200` with `person_token` and `expires_in`,
/// draft sections 7.1.2 and 11.6.3); without one the agent must name the
/// `interaction` capability, otherwise the user is unreachable (`403`).
/// Otherwise a pending interaction is stored and the agent is told where to
/// send the user and which code to show them (`202` with `Location`,
/// `Retry-After`, and `AAuth-Requirement`).
async fn post_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let now = qid_core::util::now_seconds();
    let signed = match extract_signed_request("POST", PERSON_TOKEN_PATH, &headers) {
        Ok(signed) => signed,
        Err(error) => return error.denial_response(),
    };
    let (enrollment, pending) = match verify_agent_post_request(
        state.repo.as_ref(),
        &realm_id,
        &issuer,
        &signed,
        now,
    )
    .await
    {
        Ok(verified) => verified,
        Err(error) => return error.denial_response(),
    };
    // The signature covers the presented digest; the digest must equal the
    // raw body bytes before anything is parsed or acted on, and before the
    // replay entry is recorded, so a wrong-body capture never consumes the
    // genuine request's replay slot.
    if let Err(error) =
        verify_content_digest(signed.content_digest.as_deref().unwrap_or_default(), &body)
    {
        return error.denial_response();
    }
    if let Err(error) = record_verified_post_request(state.repo.as_ref(), &pending, now).await {
        return error.denial_response();
    }
    let invalid = |detail: &str| problem(StatusCode::BAD_REQUEST, "invalid_request", Some(detail));
    let value: serde_json::Value = match qid_core::web::parse_json_object(&body) {
        Ok(value) => value,
        Err(_) => return invalid("invalid JSON body"),
    };
    let Some(object) = value.as_object() else {
        return invalid("body must be a JSON object");
    };
    for key in object.keys() {
        match key.as_str() {
            "resource" | "capabilities" | "justification" | "mission_s256" | "upstream_token"
            | "subagent_token" => {}
            _ => return invalid("unknown field"),
        }
    }
    for key in ["mission_s256", "upstream_token", "subagent_token"] {
        if object.get(key).is_some_and(|value| !value.is_null()) {
            return invalid("field is not supported");
        }
    }
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return invalid("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return invalid("invalid resource origin");
    };
    let capabilities: Option<Vec<String>> = match object.get("capabilities") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Array(items)) => {
            let mut capabilities = Vec::with_capacity(items.len());
            for item in items {
                let Some(capability) = item.as_str() else {
                    return invalid("capabilities must be strings");
                };
                capabilities.push(capability.to_owned());
            }
            Some(capabilities)
        }
        Some(_) => return invalid("capabilities must be an array"),
    };
    // `justification` is accepted and ignored.
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    let grant = match state
        .repo
        .aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            &enrollment.agent_id,
            &thumbprint,
            &enrollment.user_id,
            &resource,
            now,
        )
        .await
    {
        Ok(grant) => grant,
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    if let Some(grant) = grant {
        // Active-grant issuance (step 5c, draft sections 7.1.2 and 11.6.3):
        // the token lives at most one hour and never outlives the agent
        // enrollment or the consent grant.
        let exp = now
            .saturating_add(3600)
            .min(enrollment.expires_at_epoch_seconds)
            .min(grant.expires_at);
        if exp > now {
            let secret = match state.aauth_subject_secret(&realm.id) {
                Some(secret) => secret,
                None => {
                    return problem(
                        StatusCode::NOT_IMPLEMENTED,
                        "unsupported",
                        Some("person-token issuance is not configured"),
                    );
                }
            };
            if state.signer.algorithm() == "none" {
                return problem(
                    StatusCode::NOT_IMPLEMENTED,
                    "unsupported",
                    Some("person-token issuance is not configured"),
                );
            }
            let Some(sub) = qid_core::aauth::pairwise_subject_for_issuer(
                secret,
                &issuer,
                &enrollment.user_id,
                &resource,
            ) else {
                return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
            };
            // The enrolled JWK is validated public-only at enrollment time;
            // strip a private `d` member defensively if one ever arrives here.
            let mut cnf_jwk = enrollment.public_key_jwk.clone();
            if let Some(object) = cnf_jwk.as_object_mut() {
                object.remove("d");
            }
            let mut extra = std::collections::HashMap::new();
            extra.insert(
                "dwk".to_owned(),
                serde_json::Value::String("aauth-person.json".to_owned()),
            );
            extra.insert("cnf".to_owned(), serde_json::json!({ "jwk": cnf_jwk }));
            let claims = qid_core::jwt::JwtClaims {
                iss: Some(issuer.clone()),
                sub: Some(sub),
                aud: Some(qid_core::jwt::Audience::Single(resource.clone())),
                exp: Some(exp as usize),
                nbf: None,
                iat: Some(now as usize),
                jti: Some(ulid::Ulid::new().to_string()),
                extra,
            };
            let token = match state.signer.sign_with_typ(&claims, "aa-person+jwt") {
                Ok(token) => token,
                Err(_) => {
                    return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
                }
            };
            let headers = no_store_headers();
            return (
                StatusCode::OK,
                headers,
                Json(serde_json::json!({
                    "person_token": token,
                    "expires_in": exp - now,
                })),
            )
                .into_response();
        }
    }
    if !capabilities
        .as_ref()
        .is_some_and(|capabilities| capabilities.iter().any(|item| item == "interaction"))
    {
        return problem(
            StatusCode::FORBIDDEN,
            "user_unreachable",
            Some("user interaction is required"),
        );
    }
    let (grouped, normalized) = generate_interaction_code();
    let expires_at = now
        .saturating_add(qid_core::aauth::AAUTH_PERSON_TOKEN_INTERACTION_TTL_SECONDS)
        .min(enrollment.expires_at_epoch_seconds);
    let interaction = qid_core::aauth::PersonTokenInteraction {
        id: ulid::Ulid::new().to_string(),
        code_hash: interaction_code_hash(&normalized),
        realm_id: realm.id.clone(),
        person_server_issuer: issuer.clone(),
        agent_id: enrollment.agent_id.clone(),
        agent_key_thumbprint: thumbprint,
        user_id: enrollment.user_id.clone(),
        resource,
        status: qid_core::aauth::PersonTokenInteractionStatus::Pending,
        created_at: now,
        expires_at,
        decided_at: None,
    };
    if state
        .repo
        .put_aauth_person_token_interaction(&interaction)
        .await
        .is_err()
    {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    }
    let requirement = format!(
        "requirement=interaction; url=\"{}\"; code=\"{}\"",
        escape_header_quoted(&format!("{issuer}/person-token/interaction")),
        escape_header_quoted(&grouped),
    );
    let mut response_headers = no_store_headers();
    response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    let Some(location) = header_value(&format!("/person-token/pending/{}", interaction.id)) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    response_headers.insert(header::LOCATION, location);
    let Some(requirement) = header_value(&requirement) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    response_headers.insert("aauth-requirement", requirement);
    (
        StatusCode::ACCEPTED,
        response_headers,
        Json(serde_json::json!({
            "status": "pending",
            "expires_at": interaction.expires_at,
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Browser consent pages (step 5b user interaction on the Person Server host).
//
// A real browser redirected to the Person Server host has no session there:
// the session cookie is host-only, so a main-host session never crosses
// over. The pages below close that gap without JavaScript so they work under
// the production `script-src 'none'` CSP and with plain form posts. The
// single Axum router already serves every host (Person Server scope is the
// per-handler `realm_for_host` match). Sign-in posts
// `application/x-www-form-urlencoded` credentials to a Person Server form
// endpoint that reuses the shared password-login core
// (`qid_session::api::password::authenticate_password_login` plus
// `establish_session`), so the host-only session cookie issuance is
// identical to the JSON password API. Consent posts approve/deny forms to a
// form decide endpoint that invokes the same decide core as the JSON
// handler. CSRF needs no token: like every other browser-cookie route, the
// interaction and form paths stay under the Origin/Referer same-origin CSRF
// layer, and the forms are same-origin POSTs. The JSON contracts are
// unchanged for API clients.
// ---------------------------------------------------------------------------

/// Whether the client prefers the browser pages: any `Accept` entry naming
/// `text/html`. API clients send no such entry and keep the JSON contract.
fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.to_ascii_lowercase().contains("text/html"))
}

/// Same-host relative return targets only: reject absolute URLs,
/// protocol-relative URLs, and anything that could escape the host or break
/// out of the page. There is no existing `return_to` semantic to reuse (the
/// password API takes `{email, password}` only), so this check is the whole
/// rule: safe targets navigate, anything else falls back.
fn is_safe_return_path(target: &str) -> bool {
    if target.is_empty() || !target.starts_with('/') || target.starts_with("//") {
        return false;
    }
    if target.contains(['\\', '"', '\'', '<', '>', ':', ' ', '\t']) {
        return false;
    }
    !target.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

/// Post-login target for the browser pages: the validated `return_to` query
/// value, else the interaction URL for the presented `code` (or the bare
/// interaction path when no code was given). Always a relative path.
fn interaction_return_target(query: &HashMap<String, String>) -> String {
    if let Some(candidate) = query.get("return_to")
        && is_safe_return_path(candidate)
    {
        return candidate.clone();
    }
    match query.get("code") {
        Some(code) => format!(
            "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
            urlencoding::encode(code)
        ),
        None => PERSON_TOKEN_INTERACTION_PATH.to_owned(),
    }
}

/// HTML envelope for the browser pages: `text/html` with `no-store`, like
/// the JSON consent responses.
fn html_response(status: StatusCode, page: String) -> Response {
    let mut headers = no_store_headers();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (status, headers, page).into_response()
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Generic error page mirroring the JSON problem body: the machine `error`
/// and optional human `detail`, nothing else.
fn html_error_page(error: &str, detail: Option<&str>) -> String {
    let detail = detail
        .map(|detail| format!("<p>{}</p>", html_escape(detail)))
        .unwrap_or_default();
    format!(
        "<!doctype html><html><body><h1>Person-token request</h1><p>{}</p>{detail}</body></html>",
        html_escape(error),
    )
}

/// Sign-in page for browsers without a session on this host: a plain
/// `POST` form (no JavaScript) to the Person Server form endpoint on this
/// same host (whose `Set-Cookie` stays host-only: no `Domain` is ever set).
/// Success `303` redirects to the server-validated relative return target.
/// No interaction details are embedded: validity is checked only after
/// login. Credentials travel in the form body only, never in the URL.
fn signin_page(form_action: &str, return_to: &str, error: Option<&str>) -> String {
    let message = error
        .map(|message| format!("<p>{}</p>", html_escape(message)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html><body><h1>Sign in to continue</h1><p>This person-token request needs a signed-in user on this host. Sign in below; you will return to your request afterwards.</p>{message}<form method="post" action="{}"><label>Email <input name="email" type="email" autocomplete="username"/></label> <label>Password <input name="password" type="password" autocomplete="current-password"/></label> <input type="hidden" name="return_to" value="{}"/><button>Sign in</button></form></body></html>"#,
        html_escape(form_action),
        html_escape(return_to),
    )
}

/// Push-approval pending page for no-JS browsers (Person Server host only).
///
/// Rendered as the `202` body of the form sign-in when the password is
/// valid but a push device is enrolled, and re-rendered by the
/// push-completion form while the device has not approved yet. It shows the
/// display-only transaction number the device delivery also carries so the
/// holder can match the login on the device, plus the expiry, and a plain
/// `POST` completion form. The challenge identifier travels only as hidden
/// form fields in the body (never the URL); the server-issued binding
/// travels only in the `HttpOnly` push cookie set with this page, so the
/// completion request binds the same browser, user, and challenge the JSON
/// `push/complete` API binds via its `{user_id, challenge_id}` body plus
/// binding cookie. No `<script>` is emitted, so the page works under
/// `script-src 'none'`.
fn push_pending_page(
    return_to: &str,
    challenge_id: &str,
    user_id: &str,
    transaction_number: &str,
    expires_at: u64,
    status: Option<&str>,
) -> String {
    let status = status
        .map(|message| format!("<p>{}</p>", html_escape(message)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html><html><body><h1>Approve sign-in on your device</h1><p>A push approval was sent to your device. Transaction number <b>{}</b> expires at {}.</p>{}<form method="post" action="{}"><input type="hidden" name="challenge_id" value="{}"/><input type="hidden" name="user_id" value="{}"/><input type="hidden" name="return_to" value="{}"/><button>I have approved</button></form></body></html>"#,
        html_escape(transaction_number),
        expires_at,
        status,
        html_escape(PERSON_TOKEN_FORM_PUSH_PATH),
        html_escape(challenge_id),
        html_escape(user_id),
        html_escape(return_to),
    )
}

/// Terminal push page without a completion form (expired, denied, or
/// already used): same no-JS envelope as [`push_pending_page`] so holders
/// see why no session was created, still with no session cookie and no
/// script. The holder signs in again to start a fresh challenge.
fn push_terminal_page(transaction_number: &str, expires_at: u64, status: &str) -> String {
    format!(
        r#"<!doctype html><html><body><h1>Push approval</h1><p>Transaction number <b>{}</b> expires at {}.</p><p>{}</p><p>Sign in again to start a new approval.</p></body></html>"#,
        html_escape(transaction_number),
        expires_at,
        html_escape(status),
    )
}

/// Consent page for the bound user: the same fields the JSON lookup returns
/// (agent, resource, interaction id, expiry) with plain approve/deny forms
/// (no JavaScript) posting to the form decide endpoint. After the decision
/// the completion view says how the token reaches the agent: the agent polls
/// `GET /person-token/pending/:id` and then calls `POST /person-token` to be
/// issued the token. The browser itself never receives a token.
fn consent_page(
    agent_id: &str,
    resource: &str,
    interaction_id: &str,
    code: &str,
    expires_at: u64,
) -> String {
    format!(
        r#"<!doctype html><html><body><h1>Approve person-token access?</h1><p>Agent <b>{}</b> requests access to resource <b>{}</b>.</p><p>Interaction <b>{}</b> expires at {}.</p><form method="post" action="{}"><input type="hidden" name="code" value="{}"/><input type="hidden" name="decision" value="approve"/><button>Approve</button></form> <form method="post" action="{}"><input type="hidden" name="code" value="{}"/><input type="hidden" name="decision" value="deny"/><button>Deny</button></form></body></html>"#,
        html_escape(agent_id),
        html_escape(resource),
        html_escape(interaction_id),
        expires_at,
        html_escape(PERSON_TOKEN_FORM_DECIDE_PATH),
        html_escape(code),
        html_escape(PERSON_TOKEN_FORM_DECIDE_PATH),
        html_escape(code),
    )
}

/// Decided completion view for HTML clients after the form decide `303`.
///
/// The JSON lookup keeps its `410 invalid_code` contract for decided
/// interactions; only the browser page renders this state. It states how the
/// agent observes the outcome: the agent polls
/// `GET /person-token/pending/:id` and then calls `POST /person-token` when
/// approved, and sees the denial when polling when denied.
fn decided_page(agent_id: &str, resource: &str, interaction_id: &str, approved: bool) -> String {
    let pending_path = format!("/person-token/pending/{interaction_id}");
    let message = if approved {
        format!(
            "Approved. The agent polls GET {} and then calls POST /person-token to receive its token.",
            html_escape(&pending_path)
        )
    } else {
        format!(
            "Denied. The agent sees the denial when it polls GET {}.",
            html_escape(&pending_path)
        )
    };
    format!(
        "<!doctype html><html><body><h1>Person-token request decided</h1><p>Agent <b>{}</b> for resource <b>{}</b>.</p><p>Interaction <b>{}</b>.</p><p>{}</p></body></html>",
        html_escape(agent_id),
        html_escape(resource),
        html_escape(interaction_id),
        message,
    )
}

/// Browser-session interaction lookup by user code.
///
/// Requires an active same-realm session first (401 otherwise). The `code`
/// query parameter normalizes as [`normalize_interaction_code`]; anything
/// else is `410 invalid_code`, as are unknown codes, codes bound to another
/// user, and non-pending interactions. A pending interaction past its expiry
/// is `408 expired`.
///
/// Browsers asking for HTML (`Accept: text/html`) get no-JS pages instead of
/// JSON (working under `script-src 'none'`): without a session, a `401`
/// sign-in page with a plain `POST` form to the form sign-in endpoint that
/// `303` redirects to the interaction; with a session, a `200` consent page
/// with plain approve/deny forms posting to the form decide endpoint, and
/// the decided completion state after the redirect. The JSON contract is
/// unchanged for other clients.
async fn get_person_token_interaction<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let html = wants_html(&headers);
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => {
            if !html {
                return response;
            }
            // No interaction lookup without a session: the sign-in page
            // carries no agent, resource, or validity details.
            return html_response(
                StatusCode::UNAUTHORIZED,
                signin_page(
                    PERSON_TOKEN_FORM_SIGNIN_PATH,
                    &interaction_return_target(&query),
                    None,
                ),
            );
        }
    };
    let now = qid_core::util::now_seconds();
    let invalid_code = || {
        if html {
            html_response(StatusCode::GONE, html_error_page("invalid_code", None))
        } else {
            problem(StatusCode::GONE, "invalid_code", None)
        }
    };
    let server_error = || {
        if html {
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            )
        } else {
            problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
        }
    };
    let Some(code_raw) = query.get("code") else {
        return invalid_code();
    };
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return invalid_code();
    };
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(
            &realm_id,
            &issuer,
            &interaction_code_hash(&normalized),
        )
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return invalid_code(),
        Err(_) => return server_error(),
    };
    if interaction.user_id != session.user_id {
        return invalid_code();
    }
    if interaction.status != qid_core::aauth::PersonTokenInteractionStatus::Pending {
        if html {
            use qid_core::aauth::PersonTokenInteractionStatus as Status;
            match interaction.status {
                Status::Approved => {
                    return html_response(
                        StatusCode::OK,
                        decided_page(
                            &interaction.agent_id,
                            &interaction.resource,
                            &interaction.id,
                            true,
                        ),
                    );
                }
                Status::Denied => {
                    return html_response(
                        StatusCode::OK,
                        decided_page(
                            &interaction.agent_id,
                            &interaction.resource,
                            &interaction.id,
                            false,
                        ),
                    );
                }
                _ => return invalid_code(),
            }
        }
        return invalid_code();
    }
    if now >= interaction.expires_at {
        if html {
            return html_response(
                StatusCode::REQUEST_TIMEOUT,
                html_error_page("expired", Some("interaction expired")),
            );
        }
        return problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        );
    }
    if html {
        return html_response(
            StatusCode::OK,
            consent_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                code_raw,
                interaction.expires_at,
            ),
        );
    }
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({
            "interaction_id": interaction.id,
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "status": "pending",
            "created_at": interaction.created_at,
            "expires_at": interaction.expires_at,
        })),
    )
        .into_response()
}

/// Shared decide core behind the JSON and form decision endpoints.
///
/// Resolves the code, validates the decision, and commits the decision
/// atomically with its audit event through the single storage call. Both
/// surfaces invoke this one function so the decision semantics cannot drift;
/// only the success rendering differs (JSON body vs `303` redirect). The
/// error triple mirrors the JSON problem contract (`status`, `error`,
/// `detail`) so the form handler renders the same statuses as HTML.
struct DecideSuccess {
    interaction_id: String,
    agent_id: String,
    resource: String,
    expires_at: u64,
    grant_expires_at: Option<u64>,
    approved: bool,
    code_raw: String,
}

async fn decide_interaction_core<R>(
    state: &SharedState<R>,
    realm: &qid_core::config::RealmConfig,
    issuer: &str,
    realm_id: &qid_core::tenant::RealmId,
    session: &qid_core::models::Session,
    code_raw: &str,
    decision_raw: &str,
) -> Result<DecideSuccess, (StatusCode, &'static str, Option<String>)>
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::aauth::{
        PersonTokenConsentDecision, PersonTokenConsentDecisionOutcome, PersonTokenInteractionStatus,
    };
    let invalid_code = || (StatusCode::GONE, "invalid_code", None::<String>);
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return Err(invalid_code());
    };
    let decision = match decision_raw {
        "approve" => PersonTokenConsentDecision::Approve,
        "deny" => PersonTokenConsentDecision::Deny,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny".to_string()),
            ));
        }
    };
    let now = qid_core::util::now_seconds();
    let code_hash = interaction_code_hash(&normalized);
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(realm_id, issuer, &code_hash)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(invalid_code()),
        Err(_) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                None::<String>,
            ));
        }
    };
    if interaction.user_id != session.user_id {
        return Err((
            StatusCode::FORBIDDEN,
            "invalid_code",
            Some("code is not bound to this session".to_string()),
        ));
    }
    let action = match decision {
        PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
        PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
    };
    let audit = qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: action.to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json: serde_json::json!({
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "interaction_id": interaction.id,
        }),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    match state
        .repo
        .decide_aauth_person_token_interaction(
            realm_id,
            issuer,
            &code_hash,
            &session.user_id,
            decision,
            now,
            &audit,
        )
        .await
    {
        Err(_) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            None::<String>,
        )),
        Ok(PersonTokenConsentDecisionOutcome::Decided { interaction, grant }) => {
            let approved = interaction.status == PersonTokenInteractionStatus::Approved;
            Ok(DecideSuccess {
                interaction_id: interaction.id.clone(),
                agent_id: interaction.agent_id.clone(),
                resource: interaction.resource.clone(),
                expires_at: interaction.expires_at,
                grant_expires_at: grant.map(|grant| grant.expires_at),
                approved,
                code_raw: code_raw.to_owned(),
            })
        }
        Ok(PersonTokenConsentDecisionOutcome::UserMismatch) => Err((
            StatusCode::FORBIDDEN,
            "invalid_code",
            Some("code is not bound to this session".to_string()),
        )),
        Ok(PersonTokenConsentDecisionOutcome::NotFound) => Err(invalid_code()),
        Ok(PersonTokenConsentDecisionOutcome::Unavailable(existing)) => match existing.status {
            PersonTokenInteractionStatus::Approved
            | PersonTokenInteractionStatus::Denied
            | PersonTokenInteractionStatus::Superseded => Err(invalid_code()),
            _ => Err((
                StatusCode::CONFLICT,
                "interaction_unavailable",
                Some("interaction can no longer be decided".to_string()),
            )),
        },
    }
}

/// No-JS sign-in form endpoint: plain `POST` with form-encoded credentials.
///
/// Reuses the shared password-login core and cookie issuance with the JSON
/// password API, under the same session and CSRF checks as every other
/// browser-cookie route (the interaction paths stay under the
/// Origin/Referer same-origin layer; this form endpoint passes through it
/// unchanged). Success sets the host-only session cookie and `303`
/// redirects to the validated same-host `return_to` (never the credentials).
/// Failures re-render the sign-in page with a generic message at the same
/// status the password API would answer, without echoing credentials.
async fn post_person_token_interaction_signin<R>(
    State(state): State<Arc<SharedState<R>>>,
    Extension(limiter): Extension<Arc<qid_session::PasswordAttemptLimiter>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, _issuer, _realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let target = fields
        .get("return_to")
        .filter(|candidate| is_safe_return_path(candidate))
        .cloned()
        .unwrap_or_else(|| PERSON_TOKEN_INTERACTION_PATH.to_owned());
    let render_failure = |status: StatusCode, message: &str| {
        html_response(
            status,
            signin_page(PERSON_TOKEN_FORM_SIGNIN_PATH, &target, Some(message)),
        )
    };
    let (email, password) = match (fields.get("email"), fields.get("password")) {
        (Some(email), Some(password)) if !email.is_empty() && !password.is_empty() => {
            (email.clone(), password.clone())
        }
        _ => return render_failure(StatusCode::BAD_REQUEST, "Sign-in failed."),
    };
    let auth_result = match qid_session::api::password::authenticate_password_login(
        &state, &realm.id, &email, &password, &limiter,
    )
    .await
    {
        Ok(auth_result) => auth_result,
        Err(error) => {
            let status =
                StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::UNAUTHORIZED);
            // Mirror the password API status without enumerating users or
            // echoing the submitted credentials.
            let message = match status {
                StatusCode::TOO_MANY_REQUESTS => "Too many sign-in attempts; try again later.",
                StatusCode::UNAUTHORIZED => "Sign-in failed.",
                _ => "Sign-in failed.",
            };
            let status = if status == StatusCode::UNAUTHORIZED
                || status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::BAD_REQUEST
            {
                status
            } else {
                StatusCode::UNAUTHORIZED
            };
            // Server-side failures (storage/config) keep a generic 500 page
            // rather than the sign-in form so operators can distinguish them.
            if error.status_code() >= 500 {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                );
            }
            return render_failure(status, message);
        }
    };
    // A password login that still needs a push approval cannot finish
    // here. Mirror the JSON password API push branch (`push::start`):
    // start a challenge with the same `qid_session::push` cores
    // (`prepare` + `send`), bind it to this browser with the same
    // `HttpOnly` push cookie, and render a no-JS approval-pending page
    // instead of a session.
    let needs_push = match qid_session::auth::push_factor_satisfied(
        state.repo.as_ref(),
        &realm.id.clone().into(),
        &auth_result.user.id,
        &auth_result.amr,
    )
    .await
    {
        Ok(needs) => !needs,
        Err(_) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
    };
    if needs_push {
        // Same fail-closed cookie guard as the JSON `push::start`: the
        // push binding must never collide with a browser-session name.
        if state
            .plan
            .realms
            .iter()
            .any(|r| r.browser_session.cookie_name == qid_session::push::PASSWORD_PUSH_COOKIE)
        {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
        let binding = qid_session::push::secret();
        let pending = match qid_session::push::prepare(
            &state,
            &realm.id,
            &auth_result.user.id,
            qid_session::push::password_push_verifier(&binding),
        )
        .await
        {
            Ok(pending) => pending,
            Err(error) => {
                // Mirror the password API surface generically: provider or
                // quota failures must not enumerate enrollment or delivery
                // state beyond the existing generic sign-in message.
                if error.status_code() >= 500 {
                    return html_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        html_error_page("server_error", None),
                    );
                }
                return render_failure(StatusCode::UNAUTHORIZED, "Sign-in failed.");
            }
        };
        let challenge = match pending.send(&state).await {
            Ok(challenge) => challenge,
            Err(error) => {
                if error.status_code() >= 500 {
                    return html_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        html_error_page("server_error", None),
                    );
                }
                return render_failure(StatusCode::UNAUTHORIZED, "Sign-in failed.");
            }
        };
        let ttl = challenge.expires_at.saturating_sub(challenge.created_at);
        let cookie = match HeaderValue::from_str(&format!(
            "{}={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
            qid_session::push::PASSWORD_PUSH_COOKIE,
            binding,
            ttl
        )) {
            Ok(cookie) => cookie,
            Err(_) => {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                );
            }
        };
        let page = push_pending_page(
            &target,
            &challenge.id,
            &challenge.user_id,
            &qid_session::push::transaction_number(&challenge),
            challenge.expires_at,
            Some("Approve on your device, then press the button below."),
        );
        let mut headers_out = no_store_headers();
        headers_out.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers_out.insert(header::SET_COOKIE, cookie);
        return (StatusCode::ACCEPTED, headers_out, page).into_response();
    }
    let established = match qid_session::api::password::establish_session(
        &state,
        &realm.id,
        &headers,
        auth_result,
    )
    .await
    {
        Ok(response) => response,
        Err(_) => {
            return html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                html_error_page("server_error", None),
            );
        }
    };
    let set_cookie = established.headers().get(header::SET_COOKIE).cloned();
    let mut headers_out = no_store_headers();
    if let Some(cookie) = set_cookie {
        headers_out.insert(header::SET_COOKIE, cookie);
    }
    let location = HeaderValue::from_str(&target)
        .unwrap_or_else(|_| HeaderValue::from_static(PERSON_TOKEN_INTERACTION_PATH));
    headers_out.insert(header::LOCATION, location);
    (StatusCode::SEE_OTHER, headers_out).into_response()
}

/// No-JS push-completion form endpoint: plain `POST` with form-encoded
/// `{challenge_id, user_id, return_to}` plus the `HttpOnly` push binding
/// cookie the sign-in form set.
///
/// It resumes the challenge the sign-in form started through the same
/// `qid_session::push` cores as the JSON `push/complete` API
/// (`complete_password`) and the same `establish_session` cookie issuance
/// as every password login, under the same session and CSRF checks as
/// every other browser-cookie route (same-origin form POSTs pass through
/// the Origin/Referer layer unchanged). When the device has approved, it
/// sets the host-only session cookie, clears the push binding cookie, and
/// `303` redirects to the validated same-host `return_to`. While the
/// device has not approved yet it re-renders the approval-pending page
/// with a status line at `202` and no session cookie; expired, denied, or
/// already-used challenges render the terminal page (no completion form,
/// no session cookie). Failures that cannot name a holder-bound challenge
/// (missing/invalid binding, unknown challenge, realm or user mismatch)
/// answer the generic `401` HTML error, exactly as the JSON API answers
/// `401 invalid` without distinguishing them. Credentials never appear in
/// the URL: the challenge identifier travels only in the form body.
/// Challenge binding equivalence with the JSON API: the JSON body carries
/// `{user_id, challenge_id}` and the binding cookie carries the
/// server-issued secret whose verifier is stored in the challenge; the
/// form carries the identical `{user_id, challenge_id}` as server-issued
/// hidden fields shown only to the credential holder plus the identical
/// cookie. Swapping either hidden field or the cookie fails the atomic
/// `redeem_push_login` browser-binding, owner, expiry, decision, and
/// one-use checks, just as swapping the JSON fields or cookie does.
async fn post_person_token_interaction_push<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::models::PushDecision;

    let Some((realm, _issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let target = fields
        .get("return_to")
        .filter(|candidate| is_safe_return_path(candidate))
        .cloned()
        .unwrap_or_else(|| PERSON_TOKEN_INTERACTION_PATH.to_owned());
    let unauthorized = || {
        html_response(
            StatusCode::UNAUTHORIZED,
            html_error_page("unauthorized", None),
        )
    };
    let server_error = || {
        html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        )
    };
    let (challenge_id, user_id) = match (fields.get("challenge_id"), fields.get("user_id")) {
        (Some(challenge_id), Some(user_id)) if !challenge_id.is_empty() && !user_id.is_empty() => {
            (challenge_id.clone(), user_id.clone())
        }
        _ => {
            return html_response(
                StatusCode::BAD_REQUEST,
                html_error_page("invalid_request", None),
            );
        }
    };
    // Same fail-closed cookie guard as the JSON push completion.
    if state
        .plan
        .realms
        .iter()
        .any(|r| r.browser_session.cookie_name == qid_session::push::PASSWORD_PUSH_COOKIE)
    {
        return server_error();
    }
    let binding = qid_http::extract_cookie(&headers, qid_session::push::PASSWORD_PUSH_COOKIE)
        .filter(|value| qid_session::push::valid_binding_format(value));
    let Some(binding) = binding else {
        return unauthorized();
    };
    let challenge = match state
        .repo
        .get_push_login(&realm_id, &user_id, &challenge_id)
        .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return unauthorized(),
        Err(_) => return server_error(),
    };
    // The storage key already scopes by realm and user, but the loaded
    // record must still name this realm and user: a swapped hidden field
    // must not complete another user's challenge.
    if challenge.realm_id != realm.id || challenge.user_id != user_id {
        return unauthorized();
    }
    let verifier = qid_session::push::password_push_verifier(&binding);
    if !qid_core::util::constant_time_eq(
        verifier.as_bytes(),
        challenge.browser_binding_verifier.as_bytes(),
    ) {
        return unauthorized();
    }
    let transaction = qid_session::push::transaction_number(&challenge);
    let now = qid_core::util::now_seconds();
    if challenge.consumed_at.is_some() {
        return html_response(
            StatusCode::GONE,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "This approval has already been used.",
            ),
        );
    }
    if now >= challenge.expires_at {
        return html_response(
            StatusCode::GONE,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "This approval has expired.",
            ),
        );
    }
    if challenge.decision == Some(PushDecision::Deny) {
        return html_response(
            StatusCode::FORBIDDEN,
            push_terminal_page(
                &transaction,
                challenge.expires_at,
                "The sign-in was denied on your device.",
            ),
        );
    }
    if challenge.decision != Some(PushDecision::Approve) {
        // Still pending (no decision yet): no session cookie, keep the
        // push binding cookie the browser already holds.
        return html_response(
            StatusCode::ACCEPTED,
            push_pending_page(
                &target,
                &challenge.id,
                &challenge.user_id,
                &transaction,
                challenge.expires_at,
                Some(
                    "Still waiting for your approval. Approve on your device, then press the button again.",
                ),
            ),
        );
    }
    // Approved: the same atomic redeem as the JSON API (owner, expiry,
    // decision, browser binding, and one-use checked in storage). Only
    // this server-issued challenge plus atomic device approval may
    // produce pwd+push AMR.
    let auth_result =
        match qid_session::push::complete_password(&state, &challenge, &verifier).await {
            Ok(auth_result) => auth_result,
            Err(error) => {
                if error.status_code() >= 500 {
                    return server_error();
                }
                return html_response(
                    StatusCode::GONE,
                    push_terminal_page(
                        &transaction,
                        challenge.expires_at,
                        "This approval is no longer valid.",
                    ),
                );
            }
        };
    let established = match qid_session::api::password::establish_session(
        &state,
        &realm.id,
        &headers,
        auth_result,
    )
    .await
    {
        Ok(response) => response,
        Err(_) => return server_error(),
    };
    let set_cookie = established.headers().get(header::SET_COOKIE).cloned();
    let mut headers_out = no_store_headers();
    if let Some(cookie) = set_cookie {
        headers_out.insert(header::SET_COOKIE, cookie);
    }
    // Clear the one-use push binding, mirroring the JSON completion.
    if let Ok(clear) = HeaderValue::from_str(&format!(
        "{}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0",
        qid_session::push::PASSWORD_PUSH_COOKIE
    )) {
        headers_out.append(header::SET_COOKIE, clear);
    }
    let location = HeaderValue::from_str(&target)
        .unwrap_or_else(|_| HeaderValue::from_static(PERSON_TOKEN_INTERACTION_PATH));
    headers_out.insert(header::LOCATION, location);
    (StatusCode::SEE_OTHER, headers_out).into_response()
}

/// No-JS consent decision form endpoint: plain `POST` with form-encoded
/// `{code, decision}`.
///
/// Invokes the same [`decide_interaction_core`] as the JSON handler under
/// the same session and CSRF checks (same-origin form POSTs pass through
/// the Origin/Referer layer unchanged). Success `303` redirects back to the
/// interaction URL, which renders the decided completion state for HTML
/// clients. Failures render the HTML error page at the same status the JSON
/// handler would answer.
async fn post_person_token_interaction_decide<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let render_failure = |status: StatusCode, error: &str, detail: Option<String>| {
        html_response(status, html_error_page(error, detail.as_deref()))
    };
    let (code_raw, decision_raw) = match (fields.get("code"), fields.get("decision")) {
        (Some(code), Some(decision)) => (code.clone(), decision.clone()),
        (None, _) => {
            return render_failure(StatusCode::GONE, "invalid_code", None);
        }
        (_, None) => {
            return render_failure(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny".to_string()),
            );
        }
    };
    match decide_interaction_core(
        &state,
        &realm,
        &issuer,
        &realm_id,
        &session,
        &code_raw,
        &decision_raw,
    )
    .await
    {
        Ok(success) => {
            let location_value = format!(
                "{PERSON_TOKEN_INTERACTION_PATH}?code={}",
                urlencoding::encode(&success.code_raw)
            );
            let mut headers_out = no_store_headers();
            match HeaderValue::from_str(&location_value) {
                Ok(location) => {
                    headers_out.insert(header::LOCATION, location);
                }
                Err(_) => {
                    return render_failure(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
                }
            }
            (StatusCode::SEE_OTHER, headers_out).into_response()
        }
        Err((status, error, detail)) => render_failure(status, error, detail),
    }
}

/// Browser-session interaction decision.
///
/// The session is required first; the body carries `{code, decision}` where
/// the code normalizes as [`normalize_interaction_code`] (`410
/// invalid_code` otherwise) and the decision is exactly `approve` or `deny`
/// (`400 invalid_request` otherwise). Unknown codes are `410`, and a code
/// bound to another user is `403 invalid_code` without touching storage.
/// The decision commits atomically with its audit event: approve returns
/// the interaction and grant expiries, deny returns the denial, a raced or
/// replayed code is `410 invalid_code`, an unknown code is `410`, a user
/// mismatch is `403 invalid_code`, and an interaction that can no longer be
/// decided is `409 interaction_unavailable`.
async fn post_person_token_interaction<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let invalid_code = || problem(StatusCode::GONE, "invalid_code", None);
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("invalid JSON body"),
            );
        }
    };
    let Some(object) = value.as_object() else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("body must be a JSON object"),
        );
    };
    let Some(code_raw) = object.get("code").and_then(|value| value.as_str()) else {
        return invalid_code();
    };
    let Some(decision_raw) = object.get("decision").and_then(|value| value.as_str()) else {
        // A missing decision is `400`; a present-but-undecidable code stays
        // `410`. This matches the shared core: unknown decision strings are
        // invalid requests, while unknown codes are invalid codes.
        let decision_value = object.get("decision");
        if decision_value.is_none() {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("decision must be approve or deny"),
            );
        }
        return match decide_interaction_core(
            &state, &realm, &issuer, &realm_id, &session, code_raw, "",
        )
        .await
        {
            Ok(_) => invalid_code(),
            Err((status, error, detail)) => problem(status, error, detail.as_deref()),
        };
    };
    match decide_interaction_core(
        &state,
        &realm,
        &issuer,
        &realm_id,
        &session,
        code_raw,
        decision_raw,
    )
    .await
    {
        Ok(success) => {
            if success.approved {
                (
                    StatusCode::OK,
                    no_store_headers(),
                    Json(serde_json::json!({
                        "status": "approved",
                        "interaction_id": success.interaction_id,
                        "agent_id": success.agent_id,
                        "resource": success.resource,
                        "expires_at": success.expires_at,
                        "grant_expires_at": success.grant_expires_at.unwrap_or(success.expires_at),
                    })),
                )
                    .into_response()
            } else {
                (
                    StatusCode::OK,
                    no_store_headers(),
                    Json(serde_json::json!({
                        "status": "denied",
                        "interaction_id": success.interaction_id,
                        "agent_id": success.agent_id,
                        "resource": success.resource,
                    })),
                )
                    .into_response()
            }
        }
        Err((status, error, detail)) => problem(status, error, detail.as_deref()),
    }
}

/// Signed agent poll for one interaction.
///
/// Verifies the agent signature first (denial on error), then loads the
/// interaction by id. A missing interaction or one bound to another agent
/// or key is `404 not_found` with no disclosure. Pending interactions
/// report `202` with `Retry-After`; approved ones report `200` without any
/// token; denied ones report the denial; superseded codes are `410
/// invalid_code`; expired interactions (pending past expiry or otherwise
/// expired) are `408 expired`.
async fn poll_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    use qid_core::aauth::PersonTokenInteractionStatus;
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let _ = &realm;
    let now = qid_core::util::now_seconds();
    let path = format!("/person-token/pending/{id}");
    let signed = match extract_signed_request("GET", &path, &headers) {
        Ok(signed) => signed,
        Err(error) => return error.denial_response(),
    };
    let enrollment =
        match verify_agent_request(state.repo.as_ref(), &realm_id, &issuer, &signed, now).await {
            Ok(enrollment) => enrollment,
            Err(error) => return error.denial_response(),
        };
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_id(&realm_id, &issuer, &id)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "not_found", None),
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None);
    };
    if interaction.agent_id != enrollment.agent_id || interaction.agent_key_thumbprint != thumbprint
    {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    }
    match interaction.status {
        PersonTokenInteractionStatus::Pending => {
            if now < interaction.expires_at {
                let mut response_headers = no_store_headers();
                response_headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                (
                    StatusCode::ACCEPTED,
                    response_headers,
                    Json(serde_json::json!({
                        "status": "pending",
                        "expires_at": interaction.expires_at,
                    })),
                )
                    .into_response()
            } else {
                problem(
                    StatusCode::REQUEST_TIMEOUT,
                    "expired",
                    Some("interaction expired"),
                )
            }
        }
        PersonTokenInteractionStatus::Approved => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "status": "approved",
                "agent_id": interaction.agent_id,
                "resource": interaction.resource,
                "expires_at": interaction.expires_at,
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Denied => (
            StatusCode::FORBIDDEN,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            Json(serde_json::json!({
                "error": "denied",
                "status": "denied",
                "detail": "the user denied the interaction",
            })),
        )
            .into_response(),
        PersonTokenInteractionStatus::Superseded => problem(StatusCode::GONE, "invalid_code", None),
        PersonTokenInteractionStatus::Expired => problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        ),
    }
}

/// Browser-session consent listing: every grant for the session user under
/// this issuer, including revoked and expired rows with their `active` state.
async fn list_person_token_consents<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let grants = match state
        .repo
        .list_aauth_person_token_consent_grants(&realm_id, &issuer, &session.user_id)
        .await
    {
        Ok(grants) => grants,
        Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
    };
    let consents = grants
        .iter()
        .map(|grant| {
            serde_json::json!({
                "agent_id": grant.agent_id,
                "agent_key_thumbprint": grant.agent_key_thumbprint,
                "resource": grant.resource,
                "granted_at": grant.granted_at,
                "expires_at": grant.expires_at,
                "revoked_at": grant.revoked_at,
                "active": grant.is_active_at(now),
            })
        })
        .collect::<Vec<_>>();
    (
        StatusCode::OK,
        no_store_headers(),
        Json(serde_json::json!({ "consents": consents })),
    )
        .into_response()
}

/// Browser-session consent revocation (CSRF-protected like every other
/// session route): the body names `{agent_id, agent_key_thumbprint,
/// resource}` with a canonical resource origin. The revocation commits
/// atomically with its audit event; unknown grants are `404 not_found`.
async fn revoke_person_token_consent<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let session = match active_session(&state, &headers, &realm).await {
        Ok(session) => session,
        Err(response) => return response,
    };
    let now = qid_core::util::now_seconds();
    let invalid = |detail: &str| problem(StatusCode::BAD_REQUEST, "invalid_request", Some(detail));
    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return invalid("invalid JSON body"),
    };
    let Some(object) = value.as_object() else {
        return invalid("body must be a JSON object");
    };
    let Some(agent_id) = object
        .get("agent_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return invalid("agent_id is required");
    };
    let Some(agent_key_thumbprint) = object
        .get("agent_key_thumbprint")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return invalid("agent_key_thumbprint is required");
    };
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return invalid("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return invalid("invalid resource origin");
    };
    let audit = qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: "aauth.person_token_consent.revoked".to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json: serde_json::json!({
            "agent_id": agent_id,
            "resource": resource,
        }),
        created_at: now,
        previous_hash: None,
        event_hash: None,
    };
    match state
        .repo
        .revoke_aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            agent_id,
            agent_key_thumbprint,
            &session.user_id,
            &resource,
            now,
            &audit,
        )
        .await
    {
        Err(_) => problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None),
        Ok(false) => problem(StatusCode::NOT_FOUND, "not_found", None),
        Ok(true) => (
            StatusCode::OK,
            no_store_headers(),
            Json(serde_json::json!({
                "revoked": true,
                "agent_id": agent_id,
                "resource": resource,
            })),
        )
            .into_response(),
    }
}
