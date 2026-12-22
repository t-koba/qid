use super::*;
use qid_core::util::html_escape;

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
pub(super) async fn get_person_token_interaction<R>(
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
    let Some(code_raw) = query.get("code") else {
        return invalid_code_response(html);
    };
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return invalid_code_response(html);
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
        Ok(None) => return invalid_code_response(html),
        Err(_) => return server_error_response(html),
    };
    if interaction.user_id != session.user_id {
        return invalid_code_response(html);
    }
    if interaction.status != qid_core::aauth::PersonTokenInteractionStatus::Pending {
        if html {
            return decided_interaction_response(&interaction);
        }
        return invalid_code_response(html);
    }
    if now >= interaction.expires_at {
        return expired_interaction_response(html);
    }
    pending_interaction_response(html, &interaction, code_raw)
}

/// replayed code is `410 invalid_code`, an unknown code is `410`, a user
/// mismatch is `403 invalid_code`, and an interaction that can no longer be
/// decided is `409 interaction_unavailable`.
pub(super) async fn post_person_token_interaction<R>(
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
    let value = match qid_core::web::parse_json_object(&body) {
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
        return problem(StatusCode::GONE, "invalid_code", None);
    };
    let Some(decision_raw) = object.get("decision").and_then(|value| value.as_str()) else {
        // A missing decision is `400`; a present-but-undecidable code stays
        // `410`. This matches the shared core: unknown decision strings are
        // invalid requests, while unknown codes are invalid codes.
        if object.get("decision").is_none() {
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
            Ok(_) => problem(StatusCode::GONE, "invalid_code", None),
            Err((status, error, detail)) => problem(status, error, detail.as_deref()),
        };
    };
    decide_response(
        decide_interaction_core(
            &state,
            &realm,
            &issuer,
            &realm_id,
            &session,
            code_raw,
            decision_raw,
        )
        .await,
    )
}

pub(super) use consents::{list_person_token_consents, revoke_person_token_consent};
pub(super) use decide::post_person_token_interaction_decide;
pub(super) use poll::poll_person_token;
pub(super) use push::post_person_token_interaction_push;
pub(super) use signin::post_person_token_interaction_signin;

use decide::decide_interaction_core;
use pages::{html_response, interaction_return_target, signin_page, wants_html};
use responses::{
    decide_response, decided_interaction_response, expired_interaction_response,
    invalid_code_response, pending_interaction_response, server_error_response,
};

mod consents;
mod decide;
mod pages;
mod poll;
mod push;
mod responses;
mod signin;
