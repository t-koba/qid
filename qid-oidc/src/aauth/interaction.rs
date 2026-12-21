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

fn invalid_code_response(html: bool) -> Response {
    if html {
        html_response(StatusCode::GONE, html_error_page("invalid_code", None))
    } else {
        problem(StatusCode::GONE, "invalid_code", None)
    }
}

fn server_error_response(html: bool) -> Response {
    if html {
        html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            html_error_page("server_error", None),
        )
    } else {
        problem(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
    }
}

fn decided_interaction_response(interaction: &qid_core::aauth::PersonTokenInteraction) -> Response {
    use qid_core::aauth::PersonTokenInteractionStatus as Status;

    match interaction.status {
        Status::Approved => html_response(
            StatusCode::OK,
            decided_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                true,
            ),
        ),
        Status::Denied => html_response(
            StatusCode::OK,
            decided_page(
                &interaction.agent_id,
                &interaction.resource,
                &interaction.id,
                false,
            ),
        ),
        _ => invalid_code_response(true),
    }
}

fn expired_interaction_response(html: bool) -> Response {
    if html {
        html_response(
            StatusCode::REQUEST_TIMEOUT,
            html_error_page("expired", Some("interaction expired")),
        )
    } else {
        problem(
            StatusCode::REQUEST_TIMEOUT,
            "expired",
            Some("interaction expired"),
        )
    }
}

fn pending_interaction_response(
    html: bool,
    interaction: &qid_core::aauth::PersonTokenInteraction,
    code_raw: &str,
) -> Response {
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
) -> Result<DecideSuccess, DecideError>
where
    R: qid_storage::prelude::Repository,
{
    let Some(normalized) = normalize_interaction_code(code_raw) else {
        return Err(invalid_code());
    };
    let decision = parse_consent_decision(decision_raw)?;
    let now = qid_core::util::now_seconds();
    let code_hash = interaction_code_hash(&normalized);
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_code_hash(realm_id, issuer, &code_hash)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(invalid_code()),
        Err(_) => return Err(server_error()),
    };
    if interaction.user_id != session.user_id {
        return Err(not_bound_to_session());
    }
    let audit = consent_audit_event(realm, session, interaction, &decision, now);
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
        Err(_) => Err(server_error()),
        Ok(outcome) => decide_success(outcome, code_raw),
    }
}

/// A decide error as the endpoints render it: status, code and optional detail.
type DecideError = (StatusCode, &'static str, Option<String>);

fn invalid_code() -> DecideError {
    (StatusCode::GONE, "invalid_code", None)
}

fn server_error() -> DecideError {
    (StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
}

fn not_bound_to_session() -> DecideError {
    (
        StatusCode::FORBIDDEN,
        "invalid_code",
        Some("code is not bound to this session".to_string()),
    )
}

fn parse_consent_decision(
    decision_raw: &str,
) -> Result<qid_core::aauth::PersonTokenConsentDecision, DecideError> {
    use qid_core::aauth::PersonTokenConsentDecision;

    match decision_raw {
        "approve" => Ok(PersonTokenConsentDecision::Approve),
        "deny" => Ok(PersonTokenConsentDecision::Deny),
        _ => Err((
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("decision must be approve or deny".to_string()),
        )),
    }
}

fn consent_audit_event(
    realm: &qid_core::config::RealmConfig,
    session: &qid_core::models::Session,
    interaction: qid_core::aauth::PersonTokenInteraction,
    decision: &qid_core::aauth::PersonTokenConsentDecision,
    now: u64,
) -> qid_core::models::AuditEvent {
    use qid_core::aauth::PersonTokenConsentDecision;

    let action = match decision {
        PersonTokenConsentDecision::Approve => "aauth.person_token_consent.granted",
        PersonTokenConsentDecision::Deny => "aauth.person_token_consent.denied",
    };
    person_token_audit_event(
        realm,
        session,
        action,
        serde_json::json!({
            "agent_id": interaction.agent_id,
            "resource": interaction.resource,
            "interaction_id": interaction.id,
        }),
        now,
    )
}

fn decide_success(
    outcome: qid_core::aauth::PersonTokenConsentDecisionOutcome,
    code_raw: &str,
) -> Result<DecideSuccess, DecideError> {
    use qid_core::aauth::{PersonTokenConsentDecisionOutcome, PersonTokenInteractionStatus};

    match outcome {
        PersonTokenConsentDecisionOutcome::Decided { interaction, grant } => {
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
        PersonTokenConsentDecisionOutcome::UserMismatch => Err(not_bound_to_session()),
        PersonTokenConsentDecisionOutcome::NotFound => Err(invalid_code()),
        PersonTokenConsentDecisionOutcome::Unavailable(existing) => match existing.status {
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
pub(super) async fn post_person_token_interaction_signin<R>(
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

fn signin_failure(status: StatusCode, target: &str, message: &str) -> Response {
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

/// Starts a push approval challenge for a password sign-in and answers the
/// no-JS approval-pending page.
async fn start_push_approval<R>(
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
            return signin_failure(StatusCode::UNAUTHORIZED, target, "Sign-in failed.");
        }
    };
    let challenge = match pending.send(state).await {
        Ok(challenge) => challenge,
        Err(error) => {
            if error.status_code() >= 500 {
                return html_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    html_error_page("server_error", None),
                );
            }
            return signin_failure(StatusCode::UNAUTHORIZED, target, "Sign-in failed.");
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
        target,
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
pub(super) async fn post_person_token_interaction_push<R>(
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

fn interaction_target(fields: &HashMap<String, String>) -> String {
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

fn push_challenge_page(
    challenge: &qid_core::models::PushLoginChallenge,
    transaction: &str,
    target: &str,
    now: u64,
) -> Option<Response> {
    use qid_core::models::PushDecision;

    if challenge.consumed_at.is_some() {
        return Some(html_response(
            StatusCode::GONE,
            push_terminal_page(
                transaction,
                challenge.expires_at,
                "This approval has already been used.",
            ),
        ));
    }
    if now >= challenge.expires_at {
        return Some(html_response(
            StatusCode::GONE,
            push_terminal_page(
                transaction,
                challenge.expires_at,
                "This approval has expired.",
            ),
        ));
    }
    if challenge.decision == Some(PushDecision::Deny) {
        return Some(html_response(
            StatusCode::FORBIDDEN,
            push_terminal_page(
                transaction,
                challenge.expires_at,
                "The sign-in was denied on your device.",
            ),
        ));
    }
    if challenge.decision != Some(PushDecision::Approve) {
        // Still pending (no decision yet): no session cookie, keep the
        // push binding cookie the browser already holds.
        return Some(html_response(
            StatusCode::ACCEPTED,
            push_pending_page(
                target,
                &challenge.id,
                &challenge.user_id,
                transaction,
                challenge.expires_at,
                Some(
                    "Still waiting for your approval. Approve on your device, then press the button again.",
                ),
            ),
        ));
    }
    None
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
pub(super) async fn post_person_token_interaction_decide<R>(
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

fn decide_response(result: Result<DecideSuccess, DecideError>) -> Response {
    match result {
        Ok(success) => decide_success_response(success),
        Err((status, error, detail)) => problem(status, error, detail.as_deref()),
    }
}

fn decide_success_response(success: DecideSuccess) -> Response {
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

/// Signed agent poll for one interaction.
///
/// Verifies the agent signature first (denial on error), then loads the
/// interaction by id. A missing interaction or one bound to another agent
/// or key is `404 not_found` with no disclosure. Pending interactions
/// report `202` with `Retry-After`; approved ones report `200` without any
/// token; denied ones report the denial; superseded codes are `410
/// invalid_code`; expired interactions (pending past expiry or otherwise
/// expired) are `408 expired`.
pub(super) async fn poll_person_token<R>(
    State(state): State<Arc<SharedState<R>>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response
where
    R: qid_storage::prelude::Repository,
{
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
    match load_bound_interaction(&state, &realm_id, &issuer, &id, &enrollment).await {
        Ok(interaction) => poll_status_response(interaction, now),
        Err(response) => response,
    }
}

async fn load_bound_interaction<R>(
    state: &SharedState<R>,
    realm_id: &qid_core::tenant::RealmId,
    issuer: &str,
    id: &str,
    enrollment: &qid_core::aauth::AgentEnrollment,
) -> Result<qid_core::aauth::PersonTokenInteraction, Response>
where
    R: qid_storage::prelude::Repository,
{
    let interaction = match state
        .repo
        .aauth_person_token_interaction_by_id(realm_id, issuer, id)
        .await
    {
        Ok(Some(interaction)) => interaction,
        Ok(None) => return Err(problem(StatusCode::NOT_FOUND, "not_found", None)),
        Err(_) => {
            return Err(problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                None,
            ));
        }
    };
    let Some(thumbprint) = qid_core::aauth::jwk_thumbprint(&enrollment.public_key_jwk) else {
        return Err(problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            None,
        ));
    };
    if interaction.agent_id != enrollment.agent_id || interaction.agent_key_thumbprint != thumbprint
    {
        return Err(problem(StatusCode::NOT_FOUND, "not_found", None));
    }
    Ok(interaction)
}

fn poll_status_response(
    interaction: qid_core::aauth::PersonTokenInteraction,
    now: u64,
) -> Response {
    use qid_core::aauth::PersonTokenInteractionStatus;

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
pub(super) async fn list_person_token_consents<R>(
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
pub(super) async fn revoke_person_token_consent<R>(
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
    let (agent_id, agent_key_thumbprint, resource) = match parse_consent_revocation(&body) {
        Ok(parsed) => parsed,
        Err(detail) => return invalid(detail),
    };
    let audit = person_token_audit_event(
        &realm,
        &session,
        "aauth.person_token_consent.revoked",
        serde_json::json!({
            "agent_id": agent_id,
            "resource": resource,
        }),
        now,
    );
    match state
        .repo
        .revoke_aauth_person_token_consent_grant(
            &realm_id,
            &issuer,
            &agent_id,
            &agent_key_thumbprint,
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

fn parse_consent_revocation(body: &[u8]) -> Result<(String, String, String), &'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid JSON body")?;
    let Some(object) = value.as_object() else {
        return Err("body must be a JSON object");
    };
    let Some(agent_id) = object
        .get("agent_id")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return Err("agent_id is required");
    };
    let Some(agent_key_thumbprint) = object
        .get("agent_key_thumbprint")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
    else {
        return Err("agent_key_thumbprint is required");
    };
    let Some(resource_raw) = object.get("resource").and_then(|value| value.as_str()) else {
        return Err("resource is required");
    };
    let Some(resource) = normalize_person_server_origin(resource_raw) else {
        return Err("invalid resource origin");
    };
    Ok((
        agent_id.to_owned(),
        agent_key_thumbprint.to_owned(),
        resource,
    ))
}

fn person_token_audit_event(
    realm: &qid_core::config::RealmConfig,
    session: &qid_core::models::Session,
    action: &str,
    metadata_json: serde_json::Value,
    now: u64,
) -> qid_core::models::AuditEvent {
    qid_core::models::AuditEvent {
        id: ulid::Ulid::new().to_string(),
        realm_id: Some(realm.id.clone()),
        actor: session.user_id.clone(),
        action: action.to_owned(),
        target_type: "user".to_owned(),
        target_id: session.user_id.clone(),
        reason: String::new(),
        metadata_json,
        created_at: now,
        previous_hash: None,
        event_hash: None,
    }
}
