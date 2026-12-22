use super::*;

/// Whether the client prefers the browser pages: any `Accept` entry naming
/// `text/html`. API clients send no such entry and keep the JSON contract.
pub(super) fn wants_html(headers: &HeaderMap) -> bool {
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
pub(super) fn is_safe_return_path(target: &str) -> bool {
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
pub(super) fn interaction_return_target(query: &HashMap<String, String>) -> String {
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
pub(super) fn html_response(status: StatusCode, page: String) -> Response {
    let mut headers = no_store_headers();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    (status, headers, page).into_response()
}

/// Generic error page mirroring the JSON problem body: the machine `error`
/// and optional human `detail`, nothing else.
pub(super) fn html_error_page(error: &str, detail: Option<&str>) -> String {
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
pub(super) fn signin_page(form_action: &str, return_to: &str, error: Option<&str>) -> String {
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
pub(super) fn push_pending_page(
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
pub(super) fn push_terminal_page(
    transaction_number: &str,
    expires_at: u64,
    status: &str,
) -> String {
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
pub(super) fn consent_page(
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
pub(super) fn decided_page(
    agent_id: &str,
    resource: &str,
    interaction_id: &str,
    approved: bool,
) -> String {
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

pub(super) fn push_challenge_page(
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
