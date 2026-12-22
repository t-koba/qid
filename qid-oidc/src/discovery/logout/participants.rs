use super::super::*;
use super::confirmation::LogoutBinding;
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

pub(super) async fn terminate_backchannel_sessions<S: SessionRepository>(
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

pub(super) struct LogoutDeliverySettings {
    backchannel_enabled: bool,
    frontchannel_enabled: bool,
    max_pending_deliveries: usize,
    pub(super) needs_durable_recipients: bool,
}

pub(super) fn logout_delivery_settings<R: Repository>(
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
pub(super) async fn load_logout_participants<R: Repository>(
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

pub(super) struct LogoutRevocation {
    pub(super) iframes: String,
    pub(super) delivery_capacity_exceeded: bool,
}

/// Terminates the browser session and admits the callback batch in one
/// repository commit, retrying while the participant snapshot changes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn revoke_logout_session<R, S>(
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

fn frontchannel_iframe_url(uri: &str, issuer: &str) -> Option<String> {
    let mut url = qid_core::oauth::validate_redirect_uri_url(uri).ok()?;
    url.query_pairs_mut().append_pair("iss", issuer);
    Some(url.to_string())
}
