use super::*;

/// Wrap signature and decode failures as `signed_entity_statement_invalid`,
/// keeping the inner policy reason in the description. Structural
/// trust-anchor, issuer-link and JWKS-binding errors pass through
/// unwrapped so callers can distinguish them.
pub(crate) fn wrap_signed_error(error: QidError) -> QidError {
    let code = federation_error_code(&error);
    if matches!(
        code,
        "empty_trust_chain"
            | "unknown_trust_anchor"
            | "trust_anchor_not_self_issued"
            | "broken_issuer_link"
            | "trust_anchor_missing_jwks"
            | "entity_statement_missing_jwks"
    ) {
        return error;
    }
    crate::coded_error(
        "signed_entity_statement_invalid",
        format!(
            "Signed entity statement is invalid: {}",
            federation_error_description(&error)
        ),
    )
}

pub(crate) fn error(code: &str, message: &str) -> QidError {
    coded_error(code, message)
}

pub fn federation_error_code(error: &QidError) -> &str {
    coded_error_parts(error).0
}

pub fn federation_error_description(error: &QidError) -> &str {
    coded_error_parts(error).1
}

pub(crate) fn coded_error(code: &str, message: impl Into<String>) -> QidError {
    QidError::BadRequest {
        message: format!("{}: {}", code, message.into()),
    }
}

fn coded_error_parts(error: &QidError) -> (&str, &str) {
    let QidError::BadRequest { message } = error else {
        return ("server_error", "Internal server error");
    };
    message
        .split_once(": ")
        .unwrap_or(("bad_request", message.as_str()))
}
