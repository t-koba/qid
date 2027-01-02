use super::super::metadata::realm_by_issuer;
use super::super::*;
use super::LogoutRequest;
use qid_core::models::Session;
use qid_core::util::html_escape;

const LOGOUT_CONFIRMATION_TYP: &str = "qid-logout-confirmation+jwt";

#[derive(Deserialize)]
pub(in crate::discovery) struct LogoutState {
    pub(super) state: Option<String>,
    #[serde(skip)]
    pub(super) confirmation: Option<LogoutBinding>,
}

pub(super) struct LogoutBinding {
    pub(super) issuer: String,
    pub(super) session_id_hash: Option<String>,
}

#[derive(Default)]
pub(super) struct ValidatedLogoutHint {
    pub(super) realm_id: Option<String>,
    pub(super) issuer: Option<String>,
    pub(super) session_id: Option<String>,
}

/// SHA-256 of the session id, base64url-encoded without padding.
///
/// The confirmation token binds to this hash so it never carries the raw
/// session credential (the `HttpOnly` cookie value). Same encoding as the
/// DPoP `jkt` thumbprint via [`util::sha256_base64url`].
fn session_id_hash(id: &str) -> String {
    util::sha256_base64url(id.as_bytes())
}

fn logout_confirmation<R: Repository>(
    state: &SharedState<R>,
    issuer: &str,
    client_id: &str,
    redirect: Option<&str>,
    round_trip: &LogoutState,
    session_id_hash: Option<&str>,
) -> Response {
    let now = util::now_seconds() as usize;
    let claims = JwtClaims {
        iss: Some(issuer.into()),
        sub: None,
        aud: None,
        iat: Some(now),
        nbf: Some(now),
        exp: Some(now + 300),
        jti: Some(ulid::Ulid::new().to_string()),
        extra: HashMap::from([
            ("client_id".into(), json!(client_id)),
            ("post_logout_redirect_uri".into(), json!(redirect)),
            ("state".into(), json!(round_trip.state)),
            ("session_id_hash".into(), json!(session_id_hash)),
        ]),
    };
    let Ok(token) = state.signer.sign_with_typ(&claims, LOGOUT_CONFIRMATION_TYP) else {
        return qid_http::error_response(internal_error("failed to sign logout confirmation"));
    };
    let action = html_escape(&state.paths.logout);
    let client = html_escape(client_id);
    let page = format!(
        r#"<!doctype html><title>Confirm logout</title>
<p>Logging out of {client} will end your session.</p>
<form method="POST" action="{action}">
<input type="hidden" name="confirm_token" value="{token}">
<button type="submit">Log out</button></form>"#
    );
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        axum::response::Html(page),
    )
        .into_response()
}

pub(super) fn confirmed_logout<R: Repository>(
    state: &SharedState<R>,
    token: &str,
) -> Option<(LogoutRequest, LogoutState)> {
    let data = state.signer.decode_signature_only(token).ok()?;
    let claims = data.claims;
    let now = util::now_seconds() as usize;
    if data.header.typ.as_deref() != Some(LOGOUT_CONFIRMATION_TYP)
        || claims.exp? <= now
        || claims.nbf? > now
    {
        return None;
    }
    let mut extra = claims.extra;
    Some((
        LogoutRequest {
            id_token_hint: None,
            client_id: Some(extra.get("client_id")?.as_str()?.to_owned()),
            post_logout_redirect_uri: serde_json::from_value(
                extra.remove("post_logout_redirect_uri")?,
            )
            .ok()?,
        },
        LogoutState {
            state: serde_json::from_value(extra.remove("state")?).ok()?,
            confirmation: Some(LogoutBinding {
                issuer: claims.iss?,
                session_id_hash: serde_json::from_value(extra.remove("session_id_hash")?).ok()?,
            }),
        },
    ))
}

/// Binds the logout prompt and its answer to the same live session, not a stale
/// cookie. Only a hint with the active session's `sid` bypasses the prompt.
pub(super) fn bind_logout_confirmation<R: Repository>(
    state: &SharedState<R>,
    form: &LogoutRequest,
    round_trip: Option<&LogoutState>,
    logout_issuer: Option<&str>,
    hint_session_id: Option<&str>,
    session: &mut Option<Session>,
) -> Option<Response> {
    *session = session.take().filter(|s| s.is_active(util::now_seconds()));
    if hint_session_id.is_some_and(|sid| session.as_ref().is_some_and(|s| s.id == sid)) {
        return None;
    }
    let (Some(query), Some(issuer)) = (round_trip, logout_issuer) else {
        return None;
    };
    let Some(client_id) = form.client_id.as_deref() else {
        return form.id_token_hint.as_ref().map(|_| {
            qid_http::error_response(bad_request(
                "client_id is required to confirm an unbound logout hint",
            ))
        });
    };
    let current_hash = session.as_ref().map(|s| session_id_hash(&s.id));
    let Some(bound) = query.confirmation.as_ref() else {
        return Some(logout_confirmation(
            state,
            issuer,
            client_id,
            form.post_logout_redirect_uri.as_deref(),
            query,
            current_hash.as_deref(),
        ));
    };
    if bound.session_id_hash != current_hash {
        return Some(qid_http::error_response(bad_request(
            "invalid logout confirmation",
        )));
    }
    None
}

/// RP-Initiated Logout 1.0 §2.4: validates `id_token_hint` and resolves its
/// realm. An expired hint is accepted only when its `sid` matches the browser
/// session; only an unambiguous audience can supply a missing `client_id`.
pub(super) fn validate_logout_hint<R: Repository>(
    state: &SharedState<R>,
    form: &mut LogoutRequest,
    round_trip: Option<&LogoutState>,
    cookie_header: Option<&str>,
) -> Result<ValidatedLogoutHint, qid_core::error::QidError> {
    let Some(hint) = form.id_token_hint.as_deref() else {
        return Ok(ValidatedLogoutHint::default());
    };
    let (data, expired) = match state.signer.decode_signature_only(hint) {
        Ok(data) => (data, false),
        Err(error) => match state.signer.decode_signature_allow_expired(hint) {
            Ok(data) => (data, true),
            Err(_) => {
                return Err(bad_request(format!(
                    "id_token_hint signature validation failed: {error}"
                )));
            }
        },
    };
    let claims = &data.claims;
    let Some(realm) = claims
        .iss
        .as_deref()
        .and_then(|iss| realm_by_issuer(state, iss))
    else {
        return Err(bad_request(
            "id_token_hint iss does not match a configured realm issuer",
        ));
    };
    if claims.sub.is_none() {
        return Err(bad_request("id_token_hint missing sub"));
    }
    if let Some(ref client_id) = form.client_id
        && !claims.aud_contains(client_id)
    {
        return Err(bad_request("id_token_hint aud does not match client_id"));
    }
    if round_trip.is_some() && form.client_id.is_none() {
        form.client_id = match claims.aud.as_ref() {
            Some(Audience::Single(id)) => Some(id.clone()),
            Some(Audience::Multiple(ids)) if ids.len() == 1 => ids.first().cloned(),
            _ => None,
        };
    }
    let hint_session_id = match claims.extra.get("sid") {
        Some(serde_json::Value::String(sid)) => Some(sid.clone()),
        Some(_) => return Err(bad_request("id_token_hint sid must be a string")),
        None => None,
    };
    let current_sid = state.realm(&realm.id).and_then(|runtime_realm| {
        cookie_header.and_then(|cookie| {
            qid_http::parse_cookie(cookie, &runtime_realm.browser_session.cookie_name)
        })
    });
    if let (Some(hint_sid), Some(current_sid)) =
        (hint_session_id.as_deref(), current_sid.as_deref())
        && hint_sid != current_sid
    {
        return Err(bad_request(
            "id_token_hint sid does not match current session",
        ));
    }
    let matching_session = matches!(
        (hint_session_id.as_deref(), current_sid.as_deref()),
        (Some(hint_sid), Some(current_sid)) if hint_sid == current_sid
    );
    if expired && !matching_session {
        return Err(bad_request(
            "expired id_token_hint must match the current session",
        ));
    }
    Ok(ValidatedLogoutHint {
        realm_id: Some(realm.id.clone()),
        issuer: Some(realm.issuer.clone()),
        session_id: hint_session_id,
    })
}
