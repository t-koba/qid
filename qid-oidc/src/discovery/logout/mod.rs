//! OIDC logout and session-termination handlers.

use super::metadata::realm_by_issuer;
use super::*;
use qid_core::models::Session;
use qid_core::util::html_escape;

use confirmation::{LogoutState, bind_logout_confirmation, confirmed_logout, validate_logout_hint};
use participants::{
    LogoutRevocation, load_logout_participants, logout_delivery_settings, revoke_logout_session,
    terminate_backchannel_sessions,
};

#[derive(Debug, Deserialize)]
pub(super) struct LogoutRequest {
    pub(super) id_token_hint: Option<String>,
    pub(super) client_id: Option<String>,
    pub(super) post_logout_redirect_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct BackchannelLogoutRequest {
    pub(super) logout_token: String,
}

// Only authoritative local termination is fallible here. RP notifications remain
// a separate, best-effort phase after these operations succeed.

// Direct POST requests that need confirmation resume through signed
// round-trip parameters, so the browser cannot change the client or redirect.
#[derive(Deserialize)]
pub(super) struct LogoutPost {
    confirm_token: Option<String>,
    #[serde(flatten)]
    request: LogoutRequest,
}

pub(super) async fn logout_get<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: axum::http::HeaderMap,
    Query(form): Query<LogoutRequest>,
    Query(round_trip): Query<LogoutState>,
) -> Response {
    let mut form = form;
    form.id_token_hint = form.id_token_hint.filter(|hint| !hint.is_empty());
    logout_with_sessions(&state, state.repo.as_ref(), headers, form, Some(round_trip)).await
}

pub(super) async fn logout<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    headers: axum::http::HeaderMap,
    Form(post): Form<LogoutPost>,
) -> Response {
    let (form, round_trip) = if let Some(token) = post.confirm_token {
        let Some((form, bound)) = confirmed_logout(&state, &token) else {
            return qid_http::error_response(bad_request("invalid logout confirmation"));
        };
        (form, Some(bound))
    } else {
        let mut form = post.request;
        form.id_token_hint = form.id_token_hint.filter(|hint| !hint.is_empty());
        let round_trip = form.id_token_hint.is_none().then_some(LogoutState {
            state: None,
            confirmation: None,
        });
        (form, round_trip)
    };
    logout_with_sessions(&state, state.repo.as_ref(), headers, form, round_trip).await
}

pub(super) async fn logout_with_sessions<
    R: Repository,
    S: SessionRepository + OidcLogoutDeliveryRepository,
>(
    state: &SharedState<R>,
    sessions: &S,
    headers: axum::http::HeaderMap,
    mut form: LogoutRequest,
    round_trip: Option<LogoutState>,
) -> Response {
    let cookie_header = qid_http::combined_cookie_header(&headers);

    let (logout_realm_id, logout_issuer) = match validate_logout_hint(
        state,
        &mut form,
        round_trip.as_ref(),
        cookie_header.as_deref(),
    ) {
        Ok(resolved) => resolved,
        Err(error) => return qid_http::error_response(error),
    };
    let (logout_realm_id, logout_issuer) = match logout_realm_from_client(
        state,
        logout_realm_id,
        logout_issuer,
        form.client_id.as_deref(),
    )
    .await
    {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let Some(realm_id) = logout_realm_id.as_deref() else {
        return qid_http::error_response(bad_request(
            "logout requires id_token_hint or client_id to determine realm",
        ));
    };
    if !oidc_logout_enabled(state, logout_realm_id.as_deref()) {
        return qid_http::error_response(bad_request("OIDC logout is disabled"));
    }

    let confirmation = round_trip.as_ref().and_then(|q| q.confirmation.as_ref());
    if let Some(bound) = confirmation
        && Some(bound.issuer.as_str()) != logout_issuer.as_deref()
    {
        return qid_http::error_response(bad_request("invalid logout confirmation issuer"));
    }
    let (mut session, foreign_session, cookie_name) =
        match load_logout_session(state, sessions, realm_id, cookie_header.as_deref()).await {
            Ok(loaded) => loaded,
            Err(response) => return response,
        };
    if let Some(response) = bind_logout_confirmation(
        state,
        &form,
        round_trip.as_ref(),
        logout_issuer.as_deref(),
        &mut session,
    ) {
        return response;
    }

    // Discover recipients before revocation so a storage read failure cannot
    // silently turn an RP logout into a local-only logout.
    let delivery = logout_delivery_settings(state, realm_id, session.is_some());
    let (clients_with_logout_uris, expected_family_ids) = match load_logout_participants(
        state,
        realm_id,
        session.as_ref(),
        delivery.needs_durable_recipients,
    )
    .await
    {
        Ok(participants) => participants,
        Err(response) => return response,
    };

    let (redirect_uri, redirect_error) =
        logout_redirect(state, realm_id, &form, round_trip.as_ref()).await;

    // Local logout and callback-intent admission share one repository commit.
    let LogoutRevocation {
        iframes,
        delivery_capacity_exceeded,
    } = match revoke_logout_session(
        state,
        sessions,
        realm_id,
        session.as_ref(),
        &delivery,
        logout_issuer.as_deref(),
        clients_with_logout_uris,
        expected_family_ids,
        confirmation,
    )
    .await
    {
        Ok(revocation) => revocation,
        Err(response) => return response,
    };

    if let Some(error) = redirect_error
        && !delivery_capacity_exceeded
    {
        return qid_http::error_response(error);
    }

    let clear_cookie = match clear_logout_cookie(cookie_name) {
        Ok(cookie) => cookie,
        Err(err) => {
            return qid_http::error_response(internal_error(format!(
                "failed to build logout cookie header: {err}"
            )));
        }
    };

    // A validated redirect is the completion target, not a shortcut: without
    // frontchannel work the browser redirects immediately, otherwise it visits
    // the RP logout pages first via a best-effort completion page.
    let mut resp = logout_response(
        &form,
        round_trip.as_ref(),
        redirect_uri.as_deref(),
        &iframes,
        delivery_capacity_exceeded,
    );
    if !foreign_session {
        resp.headers_mut().insert(header::SET_COOKIE, clear_cookie);
    }
    resp
}

/// Falls back to the client registration to determine the logout realm when the
/// request carries no `id_token_hint`.
async fn logout_realm_from_client<R: Repository>(
    state: &SharedState<R>,
    mut logout_realm_id: Option<String>,
    mut logout_issuer: Option<String>,
    client_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), Response> {
    if logout_realm_id.is_none()
        && let Some(client_id) = client_id
    {
        let realm = match logout_client_realm(state, client_id).await {
            Ok(realm) => realm,
            Err(error) => return Err(qid_http::error_response(error)),
        };
        logout_realm_id = Some(realm.id.clone());
        logout_issuer = Some(realm.issuer.clone());
    }
    Ok((logout_realm_id, logout_issuer))
}

fn oidc_logout_enabled<R: Repository>(
    state: &SharedState<R>,
    logout_realm_id: Option<&str>,
) -> bool {
    state
        .config
        .realms
        .iter()
        .filter(|realm| logout_realm_id.is_none_or(|realm_id| realm.id == realm_id))
        .any(|realm| {
            realm.protocols.oidc.enabled
                && (realm.protocols.oidc.logout.backchannel
                    || realm.protocols.oidc.logout.frontchannel)
        })
}

/// Loads the browser session named by the logout cookie. A session of another
/// realm is dropped from the result, which keeps its cookie intact.
async fn load_logout_session<'a, R: Repository, S: SessionRepository>(
    state: &'a SharedState<R>,
    sessions: &S,
    realm_id: &str,
    cookie_header: Option<&str>,
) -> Result<(Option<Session>, bool, &'a str), Response> {
    let Some(realm) = state.realm(realm_id) else {
        return Err(qid_http::error_response(bad_request(
            "logout realm is not available at runtime",
        )));
    };
    let cookie_name = &realm.browser_session.cookie_name;
    let session_id = cookie_header.and_then(|c| qid_http::parse_cookie(c, cookie_name));
    let session = match session_id.as_deref() {
        Some(sid) => match sessions.get_session(sid).await {
            Ok(session) => session,
            Err(error) => return Err(qid_http::error_response(error)),
        },
        None => None,
    };
    let foreign_session = session.as_ref().is_some_and(|s| s.realm_id != realm_id);
    let session = session.filter(|s| s.realm_id == realm_id);
    Ok((session, foreign_session, cookie_name))
}

/// Validates the requested post-logout redirect and carries the round-trip
/// state on it. The error is returned rather than responded so the caller can
/// finish the local logout first.
async fn logout_redirect<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    form: &LogoutRequest,
    round_trip: Option<&LogoutState>,
) -> (Option<String>, Option<qid_core::error::QidError>) {
    let (mut redirect_uri, redirect_error) = match validate_post_logout_redirect_uri(
        state,
        round_trip.map(|_| realm_id),
        form.client_id.as_deref(),
        form.post_logout_redirect_uri.as_deref(),
    )
    .await
    {
        Ok(redirect_uri) => (redirect_uri, None),
        Err(error) => (None, Some(error)),
    };
    if let (Some(uri), Some(value)) = (
        &mut redirect_uri,
        round_trip.and_then(|q| q.state.as_deref()),
    ) {
        uri.push(if uri.contains('?') { '&' } else { '?' });
        uri.push_str("state=");
        uri.push_str(&urlencoding::encode(value));
    }
    (redirect_uri, redirect_error)
}

fn clear_logout_cookie(cookie_name: &str) -> Result<HeaderValue, header::InvalidHeaderValue> {
    HeaderValue::from_str(&format!(
        "{}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax; Secure",
        cookie_name
    ))
}

fn logout_response(
    form: &LogoutRequest,
    round_trip: Option<&LogoutState>,
    redirect_uri: Option<&str>,
    iframes: &str,
    delivery_capacity_exceeded: bool,
) -> Response {
    if delivery_capacity_exceeded {
        let continue_link = redirect_uri
            .map(|uri| {
                let target = html_escape(uri);
                format!(r#"<p><a href="{target}">Continue</a></p>"#)
            })
            .unwrap_or_default();
        let html = format!(
            r#"<!doctype html>
<html>
  <head><title>Logout warning</title></head>
  <body>
    <p>Logout warning: local qid logout completed, but the back-channel callback batch was not queued because it would exceed the configured queue capacity. Some relying parties may remain signed in.</p>
    {iframes}
    {continue_link}
  </body>
</html>"#,
        );
        let mut response =
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response();
        *response.status_mut() = axum::http::StatusCode::SERVICE_UNAVAILABLE;
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    } else if let (Some(_), Some(uri)) = (form.client_id.as_ref(), redirect_uri.as_ref()) {
        if iframes.is_empty() {
            let mut response = Redirect::temporary(uri).into_response();
            if round_trip.is_some() {
                *response.status_mut() = axum::http::StatusCode::FOUND;
            }
            response
        } else {
            let target = html_escape(uri);
            let html = format!(
                r#"<!doctype html>
<html>
  <head><meta http-equiv="refresh" content="1;url={target}"></head>
  <body>
    {iframes}
    <p><a href="{target}">Continue</a></p>
  </body>
</html>"#,
            );
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
        }
    } else {
        let html = format!(
            r#"<!doctype html>
<html>
  <body>
    {}
  </body>
</html>"#,
            iframes
        );
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
    }
}

pub(super) async fn backchannel_logout<R: Repository>(
    State(state): State<Arc<SharedState<R>>>,
    Form(form): Form<BackchannelLogoutRequest>,
) -> Response {
    backchannel_logout_with_sessions(&state, state.repo.as_ref(), form).await
}

pub(super) async fn backchannel_logout_with_sessions<R: Repository, S: SessionRepository>(
    state: &SharedState<R>,
    sessions: &S,
    form: BackchannelLogoutRequest,
) -> Response {
    // OIDC Back-Channel Logout 1.0 §2.2 mandates signature verification using the
    // issuer's published key material. The decode() call below verifies the
    // signature with the OP's active signer and enforces exp validation
    // (default behaviour of jsonwebtoken::Validation).
    let token_data = match state.signer.decode_signature_only(&form.logout_token) {
        Ok(d) => d,
        Err(e) => {
            return qid_http::oauth_error_response_with_description(
                axum::http::StatusCode::UNAUTHORIZED,
                "invalid_token",
                &format!("invalid logout_token signature: {e}"),
            );
        }
    };
    let claims = &token_data.claims;

    let iss = match claims.iss.as_deref() {
        Some(v) => v,
        None => {
            return qid_http::oauth_error_response_with_description(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_request",
                "logout_token missing iss",
            );
        }
    };

    // The logout_token's `iss` MUST identify a realm of this OP.
    let Some(logout_realm) = realm_by_issuer(state, iss) else {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            "logout_token iss does not match any configured realm",
        );
    };
    if !logout_realm.protocols.oidc.enabled || !logout_realm.protocols.oidc.logout.backchannel {
        return qid_http::error_response(bad_request("OIDC backchannel logout is disabled"));
    }

    // The logout_token's `aud` MUST identify a registered client of this OP.
    let mut aud_known = false;
    for aud in claims.audiences() {
        aud_known = aud_known
            || state
                .repo
                .get_client_by_client_id(&RealmId::from(logout_realm.id.clone()), aud)
                .await
                .ok()
                .flatten()
                .is_some();
    }
    if !aud_known {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::UNAUTHORIZED,
            "invalid_token",
            "logout_token aud does not match any registered client",
        );
    }

    // OIDC Back-Channel Logout 1.0 §2.6: logout_token MUST NOT contain a nonce.
    if claims.extra.contains_key("nonce") {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request",
            "logout_token must not contain nonce",
        );
    }

    // OIDC Back-Channel Logout 1.0 §2.2: events claim must contain
    // http://schemas.openid.net/event/backchannel-logout.
    let events_valid = claims
        .extra
        .get("events")
        .and_then(|events| events.get("http://schemas.openid.net/event/backchannel-logout"))
        .is_some();
    if !events_valid {
        return qid_http::oauth_error_response_with_description(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_request",
            "logout_token events claim missing backchannel-logout",
        );
    }

    // Extract sid or sub from the logout_token claims
    let sid = claims.extra.get("sid").and_then(|v| v.as_str());
    let sub = claims.sub.as_deref();

    if sid.is_none() && sub.is_none() {
        return qid_http::error_response(bad_request("logout_token must contain sid or sub"));
    }

    if let Err(error) = terminate_backchannel_sessions(sessions, &logout_realm.id, sid, sub).await {
        return qid_http::error_response(error);
    }

    tracing::info!(
        sid = sid,
        sub = sub,
        iss = iss,
        "backchannel_logout: sessions revoked"
    );

    Json(json!({ "result": "acknowledged" })).into_response()
}

async fn validate_post_logout_redirect_uri<R: Repository>(
    state: &SharedState<R>,
    expected_realm: Option<&str>,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
) -> QidResult<Option<String>> {
    let Some(redirect_uri) = redirect_uri else {
        return Ok(None);
    };
    let client_id = client_id
        .ok_or_else(|| bad_request("client_id is required for post_logout_redirect_uri"))?;
    let mut found = None;
    for realm in &state.config.realms {
        if let Some(client) = state
            .repo
            .get_client_by_client_id(&RealmId::from(realm.id.clone()), client_id)
            .await?
        {
            if found.is_some() {
                return Err(bad_request("logout client realm is ambiguous"));
            }
            found = Some(client);
        }
    }
    let client = found
        .filter(|client| expected_realm.is_none_or(|realm| client.realm_id == realm))
        .ok_or_else(|| bad_request("unknown logout client"))?;
    if !client
        .post_logout_redirect_uris
        .iter()
        .any(|registered| registered == redirect_uri)
    {
        return Err(bad_request(
            "post_logout_redirect_uri is not registered for client",
        ));
    }
    Ok(Some(redirect_uri.to_string()))
}

async fn logout_client_realm<'a, R: Repository>(
    state: &'a SharedState<R>,
    client_id: &str,
) -> QidResult<&'a qid_core::config::RealmConfig> {
    let mut found = None;
    for realm in &state.config.realms {
        if state
            .repo
            .get_client_by_client_id(&RealmId::from(realm.id.clone()), client_id)
            .await?
            .is_some()
        {
            if found.is_some() {
                return Err(bad_request("logout client realm is ambiguous"));
            }
            found = Some(realm);
        }
    }
    found.ok_or_else(|| bad_request("unknown logout client"))
}

mod confirmation;
mod participants;
