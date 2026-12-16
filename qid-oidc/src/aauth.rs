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
            axum::routing::get(interaction::get_person_token_interaction::<R>)
                .post(interaction::post_person_token_interaction::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_SIGNIN_PATH,
            axum::routing::post(interaction::post_person_token_interaction_signin::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_PUSH_PATH,
            axum::routing::post(interaction::post_person_token_interaction_push::<R>),
        )
        .route(
            PERSON_TOKEN_FORM_DECIDE_PATH,
            axum::routing::post(interaction::post_person_token_interaction_decide::<R>),
        )
        .route(
            PERSON_TOKEN_PENDING_PATH,
            axum::routing::get(interaction::poll_person_token::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENTS_PATH,
            axum::routing::get(interaction::list_person_token_consents::<R>),
        )
        .route(
            PERSON_TOKEN_CONSENT_REVOKE_PATH,
            axum::routing::post(interaction::revoke_person_token_consent::<R>),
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

mod interaction;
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
