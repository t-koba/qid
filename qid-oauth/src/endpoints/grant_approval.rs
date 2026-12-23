//! Checks shared by the browser approval of device authorization and CIBA grants.

use super::*;
use axum::http::HeaderMap;

/// A browser approval handles only a grant that is unconsumed and unexpired.
/// Anything else answers like an unknown grant, so a swept or already redeemed
/// grant cannot be approved.
pub(crate) fn ensure_grant_is_live(
    consumed: bool,
    expires_at: u64,
    now: u64,
    resource: &str,
) -> QidResult<()> {
    if consumed || expires_at <= now {
        return Err(QidError::NotFound {
            resource: resource.to_string(),
        });
    }
    Ok(())
}

/// The browser session behind an approval page: the realm's cookie, a stored
/// session and an active one. A missing or expired session is refused the
/// same way on every approval page.
pub(crate) async fn require_browser_session<R: Repository>(
    state: &SharedState<R>,
    headers: &HeaderMap,
    realm: &qid_core::plan::RuntimeRealm,
) -> QidResult<Session> {
    let cookie_name = &realm.browser_session.cookie_name;
    let session_id =
        qid_http::extract_cookie(headers, cookie_name).ok_or_else(|| QidError::Unauthorized {
            message: "authentication required: missing session cookie".to_string(),
        })?;
    let session =
        state
            .repo
            .get_session(&session_id)
            .await?
            .ok_or_else(|| QidError::Unauthorized {
                message: "invalid or expired session".to_string(),
            })?;
    if !qid_session::browser::session_is_active(&session, qid_core::util::now_seconds()) {
        return Err(QidError::Unauthorized {
            message: "session is no longer active".to_string(),
        });
    }
    Ok(session)
}

/// ...and only while the client registration the grant was issued to is the
/// current one, so a replaced registration cannot be approved.
pub(crate) async fn ensure_registration_is_current<R: Repository>(
    state: &SharedState<R>,
    realm_id: &str,
    client_id: &str,
    client_registration_id: Option<&str>,
    resource: &str,
) -> QidResult<()> {
    let live = state
        .repo
        .get_client_by_client_id(&RealmId::from(realm_id.to_string()), client_id)
        .await?
        .is_some_and(|client| {
            qid_core::oauth::client_registration_matches(client_registration_id, &client)
        });
    if !live {
        return Err(QidError::NotFound {
            resource: resource.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_grant_passes() {
        assert!(ensure_grant_is_live(false, 100, 99, "grant").is_ok());
    }

    #[test]
    fn an_expired_grant_is_answered_like_an_unknown_one() {
        assert!(matches!(
            ensure_grant_is_live(false, 100, 100, "grant"),
            Err(QidError::NotFound { resource }) if resource == "grant"
        ));
    }

    #[test]
    fn a_consumed_grant_is_answered_like_an_unknown_one() {
        assert!(matches!(
            ensure_grant_is_live(true, 100, 50, "grant"),
            Err(QidError::NotFound { resource }) if resource == "grant"
        ));
    }
}
