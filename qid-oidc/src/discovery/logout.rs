//! OIDC logout and session-termination handlers.

use super::metadata::realm_by_issuer;
use super::*;
use qid_core::models::{Client, Session, TokenFamily};
use qid_core::util::html_escape;
use std::collections::HashSet;

const MAX_LOGOUT_PARTICIPANT_RETRIES: usize = 3;

async fn logout_participants<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    session: &Session,
    needs_durable_recipients: bool,
) -> QidResult<(Vec<(Client, Option<String>)>, Option<Vec<String>>)> {
    let registered_clients = match state
        .repo
        .list_clients(&RealmId::from(realm_id.to_owned()))
        .await
    {
        Ok(clients) => clients
            .into_iter()
            .filter(|client| {
                client.backchannel_logout_uri.is_some() || client.frontchannel_logout_uri.is_some()
            })
            .collect::<Vec<_>>(),
        Err(error) if needs_durable_recipients => return Err(error),
        Err(error) => {
            tracing::warn!(realm_id = %realm_id, error = %error, "logout callback registrations could not be listed");
            Vec::new()
        }
    };
    if registered_clients.is_empty() {
        return Ok((Vec::new(), None));
    }
    let (session_families, expected_family_ids) = match state
        .repo
        .list_token_families_for_session(realm_id, &session.id)
        .await
    {
        Ok(families) => {
            let ids = families.iter().map(|family| family.id.clone()).collect();
            (families, Some(ids))
        }
        Err(error) if needs_durable_recipients => return Err(error),
        Err(error) => {
            tracing::warn!(realm_id = %realm_id, error = %error,
                "logout participants could not be listed");
            (Vec::new(), None)
        }
    };
    let mut families_by_registration: HashMap<String, Vec<&TokenFamily>> = HashMap::new();
    for family in &session_families {
        if family.realm_id == realm_id
            && family.user_id == session.user_id
            && family.session_id.as_deref() == Some(session.id.as_str())
            && let Some(registration_id) = &family.client_registration_id
        {
            families_by_registration
                .entry(registration_id.clone())
                .or_default()
                .push(family);
        }
    }
    let mut participants = Vec::new();
    for client in registered_clients {
        let families = families_by_registration
            .get(&client.id)
            .into_iter()
            .flatten()
            .copied()
            .filter(|family| family.client_id == client.client_id)
            .collect::<Vec<_>>();
        if families.is_empty() {
            continue;
        }
        let subject = if client.backchannel_logout_uri.is_some() {
            let mut subjects = HashSet::new();
            for family in families {
                let subject = match family.pairwise_subject.as_deref() {
                    Some(subject) => Some(subject),
                    None if client.subject_type.as_deref() != Some("pairwise") => {
                        Some(family.user_id.as_str())
                    }
                    None => None,
                };
                let Some(subject) = subject else {
                    return Err(internal_error(
                        "pairwise logout subject is missing for a participating RP",
                    ));
                };
                subjects.insert(subject.to_owned());
            }
            if subjects.len() != 1 {
                return Err(internal_error(
                    "participating RP has ambiguous logout subjects",
                ));
            }
            subjects.into_iter().next()
        } else {
            None
        };
        participants.push((client, subject));
    }
    Ok((participants, expected_family_ids))
}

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
async fn terminate_backchannel_sessions<S: SessionRepository>(
    repo: &S,
    realm_id: &str,
    sid: Option<&str>,
    sub: Option<&str>,
    invalidate: impl Fn(&str),
) -> QidResult<()> {
    if let Some(sid) = sid {
        let revoked = repo.revoke_session(sid, Some(realm_id)).await?;
        if revoked
            || repo
                .get_session(sid)
                .await?
                .is_some_and(|session| session.realm_id == realm_id)
        {
            invalidate(sid);
        }
    }
    if let Some(sub) = sub {
        let sessions = repo.list_sessions(realm_id, Some(sub)).await?;
        #[cfg(test)]
        let repo = logout_tests::ObservedSessions(repo);
        for session in sessions.iter().filter(|session| !session.revoked) {
            repo.revoke_session(&session.id, Some(realm_id)).await?;
            invalidate(&session.id);
        }
    }
    Ok(())
}

const LOGOUT_CONFIRMATION_TYP: &str = "qid-logout-confirmation+jwt";

// Direct POST retains its original form and redirect semantics. Confirmation
// resumes the GET flow, using only the signed round-trip parameters.
#[derive(Deserialize)]
pub(super) struct LogoutPost {
    confirm_token: Option<String>,
    #[serde(flatten)]
    request: LogoutRequest,
}

#[derive(Deserialize)]
pub(super) struct LogoutState {
    state: Option<String>,
    #[serde(skip)]
    confirmation: Option<LogoutBinding>,
}

struct LogoutBinding {
    issuer: String,
    session_id_hash: Option<String>,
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

fn confirmed_logout<R: Repository>(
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
        (post.request, None)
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

/// RP-Initiated Logout 1.0 §2.4: validates `id_token_hint` when present and
/// resolves the realm and issuer it names. An unambiguous audience becomes the
/// `client_id` when the confirmation round trip needs one.
fn validate_logout_hint<R: Repository>(
    state: &SharedState<R>,
    form: &mut LogoutRequest,
    round_trip: Option<&LogoutState>,
    cookie_header: Option<&str>,
) -> Result<(Option<String>, Option<String>), qid_core::error::QidError> {
    let mut logout_realm_id = None;
    let mut logout_issuer = None;
    let Some(hint) = form.id_token_hint.as_deref() else {
        return Ok((logout_realm_id, logout_issuer));
    };
    match state.signer.decode_signature_only(hint) {
        Ok(data) => {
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
            logout_realm_id = Some(realm.id.clone());
            logout_issuer = Some(realm.issuer.clone());
            // Validate sub is present
            if claims.sub.is_none() {
                return Err(bad_request("id_token_hint missing sub"));
            }
            // Validate aud if client_id is provided
            if let Some(ref client_id) = form.client_id
                && !claims.aud_contains(client_id)
            {
                return Err(bad_request("id_token_hint aud does not match client_id"));
            }
            // Only an unambiguous audience identifies the redirect client.
            if round_trip.is_some() && form.client_id.is_none() {
                form.client_id = match claims.aud.as_ref() {
                    Some(Audience::Single(id)) => Some(id.clone()),
                    Some(Audience::Multiple(ids)) if ids.len() == 1 => ids.first().cloned(),
                    _ => None,
                };
            }
            // RP-Initiated Logout 1.0 §2.5: if id_token_hint contains a sid claim,
            // validate it matches the current browser session.
            if let Some(claims_sid) = claims.extra.get("sid").and_then(|v| v.as_str()) {
                let current_sid = state.realm(&realm.id).and_then(|runtime_realm| {
                    cookie_header.and_then(|cookie| {
                        qid_http::parse_cookie(cookie, &runtime_realm.browser_session.cookie_name)
                    })
                });
                if let Some(current_sid) = current_sid
                    && claims_sid != current_sid.as_str()
                {
                    return Err(bad_request(
                        "id_token_hint sid does not match current session",
                    ));
                }
            }
        }
        Err(e) => {
            return Err(bad_request(format!(
                "id_token_hint signature validation failed: {e}"
            )));
        }
    }
    Ok((logout_realm_id, logout_issuer))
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

/// Binds the logout prompt and its answer to the same live session, not a stale
/// cookie. Renders the confirmation page when no answer is bound yet.
fn bind_logout_confirmation<R: Repository>(
    state: &SharedState<R>,
    form: &LogoutRequest,
    round_trip: Option<&LogoutState>,
    logout_issuer: Option<&str>,
    session: &mut Option<Session>,
) -> Option<Response> {
    if form.id_token_hint.is_some() {
        return None;
    }
    let (Some(query), Some(client_id), Some(issuer)) =
        (round_trip, form.client_id.as_deref(), logout_issuer)
    else {
        return None;
    };
    *session = session.take().filter(|s| s.is_active(util::now_seconds()));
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

struct LogoutDeliverySettings {
    backchannel_enabled: bool,
    frontchannel_enabled: bool,
    max_pending_deliveries: usize,
    needs_durable_recipients: bool,
}

fn logout_delivery_settings<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    has_session: bool,
) -> LogoutDeliverySettings {
    let logout_config = state
        .config
        .realms
        .iter()
        .find(|realm| realm.id == realm_id);
    let backchannel_enabled =
        logout_config.is_some_and(|realm| realm.protocols.oidc.logout.backchannel);
    let frontchannel_enabled =
        logout_config.is_some_and(|realm| realm.protocols.oidc.logout.frontchannel);
    let max_pending_deliveries = logout_config
        .map(|realm| realm.protocols.oidc.logout.max_pending_deliveries)
        .unwrap_or_default();
    LogoutDeliverySettings {
        backchannel_enabled,
        frontchannel_enabled,
        max_pending_deliveries,
        needs_durable_recipients: has_session && backchannel_enabled,
    }
}

/// Logout recipients of the browser session; without a session there is nothing
/// to notify.
async fn load_logout_participants<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    session: Option<&Session>,
    needs_durable_recipients: bool,
) -> Result<(Vec<(Client, Option<String>)>, Option<Vec<String>>), Response> {
    let Some(session) = session else {
        return Ok((Vec::new(), Some(Vec::new())));
    };
    match logout_participants(state, realm_id, session, needs_durable_recipients).await {
        Ok(result) => Ok(result),
        Err(error) => Err(qid_http::error_response(error)),
    }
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

struct LogoutRevocation {
    iframes: String,
    delivery_capacity_exceeded: bool,
}

/// Terminates the browser session and admits the callback batch in one
/// repository commit, retrying while the participant snapshot changes.
#[allow(clippy::too_many_arguments)]
async fn revoke_logout_session<R, S>(
    state: &SharedState<R>,
    sessions: &S,
    realm_id: &str,
    session: Option<&Session>,
    settings: &LogoutDeliverySettings,
    logout_issuer: Option<&str>,
    mut clients_with_logout_uris: Vec<(Client, Option<String>)>,
    mut expected_family_ids: Option<Vec<String>>,
    confirmation: Option<&LogoutBinding>,
) -> Result<LogoutRevocation, Response>
where
    R: Repository,
    S: SessionRepository + OidcLogoutDeliveryRepository,
{
    let mut iframes = String::new();
    let mut delivery_capacity_exceeded = false;
    if let Some(session) = session {
        for attempt in 0..MAX_LOGOUT_PARTICIPANT_RETRIES {
            let attempt_iframes = if settings.frontchannel_enabled
                && let Some(issuer) = logout_issuer
            {
                frontchannel_logout_iframes(realm_id, issuer, &clients_with_logout_uris)
            } else {
                String::new()
            };

            let mut deliveries = Vec::new();
            if settings.backchannel_enabled
                && let Some(issuer) = logout_issuer
            {
                deliveries = backchannel_logout_deliveries(
                    state,
                    realm_id,
                    &session.id,
                    issuer,
                    &clients_with_logout_uris,
                );
            }

            match sessions
                .revoke_session_and_enqueue_oidc_logout_deliveries(
                    &session.id,
                    realm_id,
                    expected_family_ids.as_deref(),
                    &deliveries,
                    settings.max_pending_deliveries,
                )
                .await
            {
                Ok(OidcLogoutRevocationResult::Revoked(_)) => {
                    iframes = attempt_iframes;
                    state.session_cache_delete(&session.id);
                    break;
                }
                Ok(OidcLogoutRevocationResult::RevokedDeliveriesNotAdmitted(_)) => {
                    iframes = attempt_iframes;
                    state.session_cache_delete(&session.id);
                    delivery_capacity_exceeded = true;
                    break;
                }
                Ok(OidcLogoutRevocationResult::SessionUnavailable) => {
                    state.session_cache_delete(&session.id);
                    if confirmation.is_some() {
                        return Err(qid_http::error_response(bad_request(
                            "invalid logout confirmation",
                        )));
                    }
                    break;
                }
                Ok(OidcLogoutRevocationResult::ParticipantsChanged) => {
                    if attempt + 1 == MAX_LOGOUT_PARTICIPANT_RETRIES {
                        return Err(qid_http::error_response(qid_core::error::QidError::Conflict {
                            message: "OIDC logout participants changed during token issuance; retry logout".into(),
                        }));
                    }
                    match logout_participants(
                        state,
                        realm_id,
                        session,
                        settings.needs_durable_recipients,
                    )
                    .await
                    {
                        Ok((participants, family_ids)) => {
                            clients_with_logout_uris = participants;
                            expected_family_ids = family_ids;
                        }
                        Err(error) => return Err(qid_http::error_response(error)),
                    }
                }
                Err(error) => {
                    // A commit error may have an uncertain outcome. Evict the local
                    // cache so the next request reloads the authoritative row.
                    state.session_cache_delete(&session.id);
                    return Err(qid_http::error_response(error));
                }
            }
        }
    }
    Ok(LogoutRevocation {
        iframes,
        delivery_capacity_exceeded,
    })
}

fn frontchannel_logout_iframes(
    realm_id: &str,
    issuer: &str,
    clients: &[(Client, Option<String>)],
) -> String {
    let mut iframes = String::new();
    for (client, _) in clients {
        if let Some(uri) = &client.frontchannel_logout_uri {
            // Never expose the internal browser cookie as an RP sid.
            let Some(iframe_src) = frontchannel_iframe_url(uri, issuer) else {
                tracing::warn!(
                    realm_id = %realm_id,
                    client_id = %client.client_id,
                    "frontchannel_logout_uri is not a valid browser navigation target; skipping iframe"
                );
                continue;
            };
            iframes.push_str(&format!(
                r#"<iframe src="{}" style="display:none;"></iframe>"#,
                html_escape(&iframe_src)
            ));
        }
    }
    iframes
}

fn backchannel_logout_deliveries<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    session_id: &str,
    issuer: &str,
    clients: &[(Client, Option<String>)],
) -> Vec<OidcLogoutDeliveryRecord> {
    let issued_at = util::now_seconds();
    let expires_at = issued_at.saturating_add(300);
    let mut deliveries = Vec::new();
    for (client, _) in clients {
        let Some(uri) = &client.backchannel_logout_uri else {
            continue;
        };
        let policy = state
            .config
            .realms
            .iter()
            .find(|realm| realm.id == client.realm_id && realm.id == realm_id)
            .map(|realm| &realm.client_callback_destinations.backchannel_logout);
        let Some(policy) = policy else {
            tracing::warn!(realm_id = %realm_id, client_id = %client.client_id,
                purpose = "backchannel_logout", reason = "realm_mismatch",
                "callback delivery skipped");
            continue;
        };
        if let Err(reason) = policy.authorize(uri) {
            tracing::warn!(
                realm_id = %realm_id,
                client_id = %client.client_id,
                purpose = "backchannel_logout",
                reason = %reason,
                "callback delivery skipped"
            );
            continue;
        }
        deliveries.push(OidcLogoutDeliveryRecord {
            id: ulid::Ulid::new().to_string(),
            realm_id: realm_id.to_owned(),
            session_id: session_id.to_owned(),
            client_registration_id: client.id.clone(),
            client_id: client.client_id.clone(),
            callback_uri: uri.to_owned(),
            issuer: issuer.to_owned(),
            jti: ulid::Ulid::new().to_string(),
            issued_at,
            expires_at,
            available_at: issued_at,
            attempts: 0,
            lease_until: None,
            lease_token: None,
        });
    }
    deliveries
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

fn frontchannel_iframe_url(uri: &str, issuer: &str) -> Option<String> {
    let mut url = qid_core::oauth::validate_redirect_uri_url(uri).ok()?;
    url.query_pairs_mut().append_pair("iss", issuer);
    Some(url.to_string())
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

    if let Err(error) =
        terminate_backchannel_sessions(sessions, &logout_realm.id, sid, sub, |sid| {
            state.session_cache_delete(sid)
        })
        .await
    {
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
