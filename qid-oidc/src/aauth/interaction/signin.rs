use super::pages::html_error_page;
use super::push::interaction_target;
use super::push::start_push_approval;
use super::*;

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
pub(in crate::aauth) async fn post_person_token_interaction_signin<R>(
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
    let target = interaction_target(&fields);
    let (email, password) = match (fields.get("email"), fields.get("password")) {
        (Some(email), Some(password)) if !email.is_empty() && !password.is_empty() => {
            (email.clone(), password.clone())
        }
        _ => return signin_failure(StatusCode::BAD_REQUEST, &target, "Sign-in failed."),
    };
    let auth_result = match authenticate_person_token_signin(
        &state, &realm, &email, &password, &limiter, &target,
    )
    .await
    {
        Ok(auth_result) => auth_result,
        Err(response) => return response,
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
        return start_push_approval(&state, &realm, &auth_result.user.id, &target).await;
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

pub(super) fn signin_failure(status: StatusCode, target: &str, message: &str) -> Response {
    html_response(
        status,
        signin_page(PERSON_TOKEN_FORM_SIGNIN_PATH, target, Some(message)),
    )
}

async fn authenticate_person_token_signin<R>(
    state: &Arc<SharedState<R>>,
    realm: &qid_core::config::RealmConfig,
    email: &str,
    password: &str,
    limiter: &Arc<qid_session::PasswordAttemptLimiter>,
    target: &str,
) -> Result<qid_session::auth::AuthResult, Response>
where
    R: qid_storage::prelude::Repository,
{
    match qid_session::api::password::authenticate_password_login(
        state, &realm.id, email, password, limiter,
    )
    .await
    {
        Ok(auth_result) => Ok(auth_result),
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
                return Err(html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                ));
            }
            Err(signin_failure(status, target, message))
        }
    }
}
