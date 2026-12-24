//! Shared error translation for resource-specific ownership writes.

use qid_core::error::{QidError, QidResult};

/// Refuse a present binding that differs from the requested one.
pub(super) fn ensure_same_binding<T: PartialEq>(
    incumbent: Option<T>,
    incoming: T,
    message: impl FnOnce() -> String,
) -> QidResult<()> {
    if incumbent.is_some_and(|binding| binding != incoming) {
        return Err(QidError::Conflict { message: message() });
    }
    Ok(())
}

/// Refuse creation against a client registration that is gone: the named
/// internal registration (`Client.id`) must still exist under the same realm
/// and public client id. A recycled public id under a new registration does
/// not satisfy a record bound to the deleted one.
pub(super) fn client_registration_conflict(
    registration_id: Option<&str>,
    client_id: &str,
    realm_id: &str,
) -> QidError {
    QidError::Conflict {
        message: format!(
            "client registration {registration_id:?} for client {client_id} in realm {realm_id} is not registered"
        ),
    }
}

/// Refuse a code whose stated identity is inconsistent: a code backed by a
/// registration must name one, and a CIMD code must not.
pub(super) fn incorrect_code_identity() -> QidError {
    QidError::Conflict {
        message: "incorrect code identity".into(),
    }
}

/// Refuse a CIMD code for a public client id that is already registered.
pub(super) fn cimd_client_registered() -> QidError {
    QidError::Conflict {
        message: "CIMD client already registered".into(),
    }
}

/// Refuse a write the statement itself refused.
///
/// Use after an atomic SQL statement that returns zero rows because a
/// duplicate identity, owner/identity predicate, or one-shot lifecycle
/// predicate refused it. The outcome is the same (`Conflict`); the resource
/// contract states which predicate enforces the refusal.
pub(super) fn ensure_upsert_applied(
    rows_affected: u64,
    message: impl FnOnce() -> String,
) -> QidResult<()> {
    if rows_affected == 0 {
        return Err(QidError::Conflict { message: message() });
    }
    Ok(())
}

/// The refusal a user write earns when the realm already holds the email.
pub(super) fn user_email_conflict(email: &str, realm_id: &str) -> QidError {
    QidError::Conflict {
        message: format!("user email {email} already exists in realm {realm_id}"),
    }
}

/// Refuse a one-shot consumption that found no record or an already
/// consumed one, returning the record to consume when it is consumable.
///
/// Each backend observes presence and consumption its own way: the file
/// backend hands over the stored record with its consumed flag, while SQL
/// hands over `()` gated on its guarded update plus an existence probe and
/// reads consumption from the row count. The outcome is the same in both:
/// `NotFound` when absent, `Conflict` when consumed.
pub(super) fn ensure_consumable<T>(
    record: Option<T>,
    consumed: bool,
    resource: impl FnOnce() -> String,
    conflict_message: impl FnOnce() -> String,
) -> QidResult<T> {
    match record {
        None => Err(QidError::NotFound {
            resource: resource(),
        }),
        Some(_) if consumed => Err(QidError::Conflict {
            message: conflict_message(),
        }),
        Some(record) => Ok(record),
    }
}

/// Refuse a write that changed no row because the record is gone.
pub(super) fn ensure_row_present(
    rows_affected: u64,
    resource: impl FnOnce() -> String,
) -> QidResult<()> {
    if rows_affected == 0 {
        return Err(QidError::NotFound {
            resource: resource(),
        });
    }
    Ok(())
}

pub(super) fn validate_cimd_code(code: &qid_core::models::AuthorizationCode) -> QidResult<()> {
    if code.client_registration_id.is_some()
        || qid_core::oauth::cimd::identifier(&code.client_id).is_none()
    {
        return Err(QidError::Conflict {
            message: "invalid CIMD client identity".into(),
        });
    }
    Ok(())
}
