//! Checks shared by the browser approval of device authorization and CIBA grants.

use super::*;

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
