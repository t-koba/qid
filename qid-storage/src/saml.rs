use qid_core::{
    error::{QidError, QidResult},
    models::SamlPersistentNameIdBinding,
};

/// Refuse an instant the store cannot represent.
pub(super) fn ensure_storable_timestamp(now: u64) -> QidResult<()> {
    if !crate::domain::timestamp_fits_signed(now) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn validate_write(binding: &SamlPersistentNameIdBinding, now: u64) -> QidResult<()> {
    if binding.created_at != now {
        return Err(invalid());
    }
    validate(binding)
}

fn invalid() -> QidError {
    QidError::BadRequest {
        message: "invalid SAML persistent NameID binding".into(),
    }
}

pub(super) fn validate(binding: &SamlPersistentNameIdBinding) -> QidResult<()> {
    let digest = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    };
    let label = |value: &str| {
        !value.is_empty() && value.len() <= 256 && !value.chars().any(|c| c.is_control())
    };
    if !digest(&binding.lookup_key)
        || !digest(&binding.pairwise_secret_fingerprint)
        || !label(&binding.realm_id)
        || !label(&binding.sp_entity_id)
        || !label(&binding.user_id)
        || !label(&binding.session_id)
        || !label(&binding.name_id)
        || binding.created_at > i64::MAX as u64
        || binding.expires_at <= binding.created_at
        || binding.expires_at > i64::MAX as u64
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn validate_lookup(now: u64, limit: u32) -> QidResult<()> {
    if now > i64::MAX as u64 || !(1..=1000).contains(&limit) {
        return Err(invalid());
    }
    Ok(())
}
