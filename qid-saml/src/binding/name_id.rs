use super::*;

pub fn select_name_id_format(sp: &SamlServiceProviderMetadata, preferred: Option<&str>) -> String {
    if let Some(preferred) = preferred
        && sp.name_id_formats.iter().any(|format| format == preferred)
    {
        return preferred.to_string();
    }
    if sp
        .name_id_formats
        .iter()
        .any(|format| format == EMAIL_NAME_ID_FORMAT)
    {
        EMAIL_NAME_ID_FORMAT.to_string()
    } else if sp
        .name_id_formats
        .iter()
        .any(|format| format == PERSISTENT_NAME_ID_FORMAT)
    {
        PERSISTENT_NAME_ID_FORMAT.to_string()
    } else {
        EMAIL_NAME_ID_FORMAT.to_string()
    }
}

pub fn name_id_value(subject: &SamlSubject, format: &str) -> QidResult<String> {
    match format {
        EMAIL_NAME_ID_FORMAT => subject.email.clone().ok_or_else(|| QidError::BadRequest {
            message: "SAML email NameID requires subject email".to_string(),
        }),
        PERSISTENT_NAME_ID_FORMAT => Err(QidError::BadRequest {
            message: "SAML persistent NameID requires realm issuer, subject, SP entity ID and pairwise secret; use persistent_name_id_value".to_string(),
        }),
        _ => Err(QidError::BadRequest {
            message: format!("unsupported SAML NameID format {format}"),
        }),
    }
}

/// Derive a non-public pairwise NameID per SAML Core §8.3.7 with Errata E86.
///
/// The provider-held realm secret keys the value, which is bound to the
/// realm issuer, user and requesting SP. It has no discernible correspondence
/// with the user id and cannot be reversed without the secret; SLO therefore
/// verifies it against the subject derived from the signed SessionIndexes.
pub fn persistent_name_id_value(
    issuer: &str,
    user_id: &str,
    sp_entity_id: &str,
    pairwise_secret: Option<&qid_core::config::PairwiseSubjectSecret>,
) -> QidResult<String> {
    let secret = pairwise_secret.ok_or_else(|| QidError::Config {
        message: format!(
            "SAML realm {issuer}: persistent NameID requires realms[].pairwise_subject_secret with at least {} bytes",
            qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
        ),
    })?;
    if secret.as_bytes().len() < qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES {
        return Err(QidError::Config {
            message: format!(
                "SAML realm {issuer}: realms[].pairwise_subject_secret must be at least {} bytes",
                qid_core::config::PAIRWISE_SUBJECT_SECRET_MIN_BYTES
            ),
        });
    }
    let name_id = qid_core::compute_pairwise_identifier(
        user_id,
        sp_entity_id,
        issuer,
        secret.as_bytes(),
        b"qid-saml-nameid-v1:",
    );
    // The primitive yields 16 base64url bytes (22 characters); keep the
    // bound explicit so a future change cannot exceed 256 characters.
    if name_id.is_empty() || name_id.len() > 256 {
        return Err(QidError::Config {
            message: format!(
                "SAML realm {issuer}: derived persistent NameID has an invalid length"
            ),
        });
    }
    Ok(name_id)
}

/// Key for the SP-scoped reverse index of an issued persistent NameID.
/// Length prefixes keep distinct `(realm, SP, value)` tuples from aliasing.
pub(crate) fn persistent_lookup_key(realm: &str, sp_entity_id: &str, name_id: &str) -> String {
    let mut material = b"qid-saml-persistent-reverse-v1\0".to_vec();
    for part in [realm, sp_entity_id, name_id] {
        material.extend_from_slice(&(part.len() as u64).to_be_bytes());
        material.extend_from_slice(part.as_bytes());
    }
    qid_core::util::sha256_hex(material)
}

/// One-way fingerprint of the pairwise secret that issued a NameID. A rotated
/// secret makes earlier bindings unusable even if their value is presented.
pub(crate) fn pairwise_secret_fingerprint(
    secret: &qid_core::config::PairwiseSubjectSecret,
) -> String {
    let mut material = b"qid-saml-pairwise-secret-fingerprint-v1\0".to_vec();
    material.extend_from_slice(secret.as_bytes());
    qid_core::util::sha256_hex(material)
}

/// Derive a pairwise-id from the realm's provider-held secret. The SAML
/// domain label keeps this value distinct from the OIDC PPID derived from
/// the same secret; the core primitive binds realm, user and SP.
pub(super) fn compute_pairwise_id(
    issuer: &str,
    user_id: &str,
    sp_entity_id: &str,
    pairwise_secret: &qid_core::config::PairwiseSubjectSecret,
) -> String {
    qid_core::compute_pairwise_identifier(
        user_id,
        sp_entity_id,
        issuer,
        pairwise_secret.as_bytes(),
        b"qid-saml-pairwise-v1:",
    )
}
