use qid_core::{
    error::{QidError, QidResult},
    models::{OIDC_CONTINUATION_CONTEXT_MAX_BYTES, OidcAuthorizationContinuation},
};

pub(super) fn invalid() -> QidError {
    QidError::BadRequest {
        message: "invalid OIDC authorization continuation".into(),
    }
}

/// Refuse an instant the store cannot represent.
pub(super) fn ensure_storable_timestamp(now: u64) -> QidResult<()> {
    if !crate::domain::timestamp_fits_signed(now) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn validate(c: &OidcAuthorizationContinuation) -> QidResult<()> {
    let identifier = |s: &str| {
        !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control() || c.is_whitespace())
    };
    if ![&c.id, &c.realm_id, &c.user_id, &c.client_id]
        .into_iter()
        .all(|s| identifier(s))
        || c.created_at >= c.expires_at
        || !crate::domain::timestamp_fits_signed(c.expires_at)
        || c.context_json.len() > OIDC_CONTINUATION_CONTEXT_MAX_BYTES
    {
        return Err(invalid());
    }
    match serde_json::from_str::<serde_json::Value>(&c.context_json) {
        Ok(serde_json::Value::Object(object)) if !object.is_empty() => Ok(()),
        _ => Err(invalid()),
    }
}

pub(super) fn validate_creation(c: &OidcAuthorizationContinuation, now: u64) -> QidResult<()> {
    validate(c)?;
    if c.created_at != now {
        return Err(invalid());
    }
    Ok(())
}

/// Who is consuming a continuation, and when: the exact realm, user,
/// client and browser binding it was issued to.
pub(super) struct Consumption<'a> {
    pub id: &'a str,
    pub realm_id: &'a str,
    pub user_id: &'a str,
    pub client_id: &'a str,
    pub browser_binding_sha256: &'a [u8; 32],
    pub now: u64,
}

/// The one consumption rule: the record named by the attempt is consumed
/// only by its exact realm, user, client and browser binding, exactly
/// once, during its validity window (`created_at <= now < expires_at`).
/// The SQL backend expresses the same rule as the guarded UPDATE's
/// WHERE clause.
pub(super) fn is_consumable(
    c: &OidcAuthorizationContinuation,
    consumed: bool,
    attempt: &Consumption,
) -> bool {
    c.id == attempt.id
        && c.realm_id == attempt.realm_id
        && c.user_id == attempt.user_id
        && c.client_id == attempt.client_id
        && &c.browser_binding_sha256 == attempt.browser_binding_sha256
        && !consumed
        && attempt.now >= c.created_at
        && attempt.now < c.expires_at
}

pub(super) fn validate_cleanup(now: u64, limit: u32) -> QidResult<()> {
    if !(1..=1000).contains(&limit) || !crate::domain::timestamp_fits_signed(now) {
        return Err(QidError::BadRequest {
            message: "invalid expiry cleanup bound".into(),
        });
    }
    Ok(())
}
