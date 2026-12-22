use super::pages::{
    html_error_page, is_safe_return_path, push_challenge_page, push_pending_page,
    push_terminal_page,
};
use super::signin::signin_failure;
use super::*;

/// Starts a push approval challenge for a password sign-in and answers the
/// no-JS approval-pending page.
pub(super) async fn start_push_approval<R>(
    state: &Arc<SharedState<R>>,
    realm: &qid_core::config::RealmConfig,
    user_id: &str,
    target: &str,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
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
        state,
        &realm.id,
        user_id,
        qid_session::push::password_push_verifier(&binding),
    )
    .await
    {
        Ok(pending) => pending,
        Err(error) => return push_start_failure(&error, target),
    };
    let challenge = match pending.send(state).await {
        Ok(challenge) => challenge,
        Err(error) => return push_start_failure(&error, target),
    };
    let ttl = challenge.expires_at.saturating_sub(challenge.created_at);
    let Some(cookie) = push_binding_cookie(&binding, ttl) else {
        return html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        );
    };
    push_pending_response(target, &challenge, cookie)
}

fn push_start_failure(error: &qid_core::QidError, target: &str) -> Response {
    // Mirror the password API surface generically: provider or
    // quota failures must not enumerate enrollment or delivery
    // state beyond the existing generic sign-in message.
    if error.status_code() >= 500 {
        return html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        );
    }
    signin_failure(StatusCode::UNAUTHORIZED, target, "Sign-in failed.")
}

fn push_binding_cookie(binding: &str, ttl: u64) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{}={}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={}",
        qid_session::push::PASSWORD_PUSH_COOKIE,
        binding,
        ttl
    ))
    .ok()
}

fn push_pending_response(
    target: &str,
    challenge: &qid_core::models::PushLoginChallenge,
    cookie: HeaderValue,
) -> Response {
    let page = push_pending_page(
        target,
        &challenge.id,
        &challenge.user_id,
        &qid_session::push::transaction_number(challenge),
        challenge.expires_at,
        Some("Approve on your device, then press the button below."),
    );
    let mut headers_out = no_store_headers();
    headers_out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers_out.insert(header::SET_COOKIE, cookie);
    (StatusCode::ACCEPTED, headers_out, page).into_response()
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
pub(in crate::aauth) async fn post_person_token_interaction_push<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Form(fields): Form<HashMap<String, String>>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
    let Some((realm, _issuer, realm_id)) = person_token_scope(&state, &headers) else {
        return problem(StatusCode::NOT_FOUND, "not_found", None);
    };
    let target = interaction_target(&fields);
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
        return interaction_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    let (challenge, verifier) = match load_bound_push_challenge(
        &state,
        &headers,
        &realm,
        &realm_id,
        &user_id,
        &challenge_id,
    )
    .await
    {
        Ok(bound) => bound,
        Err(response) => return response,
    };
    let transaction = qid_session::push::transaction_number(&challenge);
    let now = qid_core::util::now_seconds();
    if let Some(response) = push_challenge_page(&challenge, &transaction, &target, now) {
        return response;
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
                    return interaction_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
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
        Err(_) => return interaction_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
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

pub(super) fn interaction_target(fields: &HashMap<String, String>) -> String {
    fields
        .get("return_to")
        .filter(|candidate| is_safe_return_path(candidate))
        .cloned()
        .unwrap_or_else(|| PERSON_TOKEN_INTERACTION_PATH.to_owned())
}

fn interaction_error(status: StatusCode, code: &str) -> Response {
    html_response(status, html_error_page(code, None))
}

async fn load_bound_push_challenge<R>(
    state: &Arc<SharedState<R>>,
    headers: &HeaderMap,
    realm: &qid_core::config::RealmConfig,
    realm_id: &qid_core::tenant::RealmId,
    user_id: &str,
    challenge_id: &str,
) -> Result<(qid_core::models::PushLoginChallenge, String), Response>
where
    R: qid_storage::prelude::Repository,
{
    let binding = qid_http::extract_cookie(headers, qid_session::push::PASSWORD_PUSH_COOKIE)
        .filter(|value| qid_session::push::valid_binding_format(value));
    let Some(binding) = binding else {
        return Err(interaction_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let challenge = match state
        .repo
        .get_push_login(realm_id, user_id, challenge_id)
        .await
    {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return Err(interaction_error(StatusCode::UNAUTHORIZED, "unauthorized")),
        Err(_) => {
            return Err(interaction_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
            ));
        }
    };
    // The storage key already scopes by realm and user, but the loaded
    // record must still name this realm and user: a swapped hidden field
    // must not complete another user's challenge.
    if challenge.realm_id != realm.id || challenge.user_id != user_id {
        return Err(interaction_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let verifier = qid_session::push::password_push_verifier(&binding);
    if !qid_core::util::constant_time_eq(
        verifier.as_bytes(),
        challenge.browser_binding_verifier.as_bytes(),
    ) {
        return Err(interaction_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    Ok((challenge, verifier))
}
