use super::*;

pub(super) const INVALID_SAML_ASSERTION: &str = "invalid SAML assertion credential";

/// Normalize caller-controlled SAML failures while preserving internal faults
/// as generic server errors. Log diagnostics without exposing parser, crypto, or
/// backend details, and keep the configured decryption budget distinct.
pub(super) fn normalize_saml_assertion_error(err: QidError) -> QidError {
    match err {
        QidError::TooManyRequests { message } => QidError::TooManyRequests { message },
        QidError::AttemptBudgetSpent { message } => QidError::AttemptBudgetSpent { message },
        QidError::Config { message } | QidError::Internal { message } => {
            tracing::error!(error = %message, "SAML assertion processing failed internally");
            QidError::Internal {
                message: "SAML assertion processing is unavailable".to_string(),
            }
        }
        err => {
            tracing::debug!(error = %err, "SAML assertion credential rejected");
            QidError::Unauthorized {
                message: INVALID_SAML_ASSERTION.to_string(),
            }
        }
    }
}

/// Translate only the grant errors whose message has an unambiguous RFC 6749
/// §5.2 code. Grant validity, expiry, revocation and policy failures keep
/// qid's existing response rather than being guessed from a message.
pub(super) fn oauth_saml_subject_id(
    realm_id: &str,
    assertion: &qid_saml::SamlBearerAssertion,
) -> QidResult<String> {
    const UNSPECIFIED_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
    let name_id = &assertion.name_id;
    let format = name_id.format.as_deref().unwrap_or(UNSPECIFIED_FORMAT);
    let tuple = serde_json::to_vec(&(
        realm_id,
        &assertion.issuer,
        &name_id.value,
        format,
        &name_id.name_qualifier,
        &name_id.sp_name_qualifier,
        &name_id.sp_provided_id,
    ))
    .map_err(|error| QidError::Internal {
        message: format!("failed to serialize SAML OAuth identity tuple: {error}"),
    })?;
    let mut encoded = b"qid:oauth:saml-subject:v2\0".to_vec();
    encoded.extend_from_slice(&tuple);
    Ok(format!(
        "saml2:v2:{}",
        qid_core::util::sha256_base64url(encoded)
    ))
}

pub(super) fn oauth_jwt_subject_id(realm_id: &str, issuer: &str, subject: &str) -> String {
    let tuple = serde_json::json!([realm_id, issuer, subject]).to_string();
    let mut encoded = b"qid:oauth:jwt-subject:v1\0".to_vec();
    encoded.extend_from_slice(tuple.as_bytes());
    format!("jwt:v1:{}", qid_core::util::sha256_base64url(encoded))
}
