use qid_core::{QidError, QidResult};

pub(super) fn stored_time(value: i64) -> QidResult<u64> {
    value.try_into().map_err(|_| QidError::Internal {
        message: "negative stored timestamp".into(),
    })
}

fn stored_flag(value: i64) -> QidResult<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(QidError::Internal {
            message: "invalid stored boolean flag".into(),
        }),
    }
}

mod ciam;
mod identity;
mod iga;
mod rebac;
mod saas;
mod security;

/// Fail-closed decoding of a stored JSON string column: malformed stored
/// JSON is corruption, never an empty or null stand-in.
pub(super) struct StoredStrings(pub(super) Vec<String>);

impl TryFrom<String> for StoredStrings {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

pub(super) struct StoredJson(pub(super) serde_json::Value);

impl TryFrom<String> for StoredJson {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

pub(super) struct StoredMap(pub(super) std::collections::BTreeMap<String, String>);

impl TryFrom<String> for StoredMap {
    type Error = serde_json::Error;

    fn try_from(json: String) -> Result<Self, Self::Error> {
        serde_json::from_str(&json).map(Self)
    }
}

/// A target list must be explicitly present; NULL must not become no target.
pub(super) struct StoredRequiredStrings(pub(super) Vec<String>);

impl TryFrom<Option<String>> for StoredRequiredStrings {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        let json = json.ok_or_else(|| {
            serde_json::Error::io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing stored target list",
            ))
        })?;
        serde_json::from_str(&json).map(Self)
    }
}

/// Like `StoredStrings`, but a NULL column decodes as an empty list.
pub(super) struct StoredOptStrings(pub(super) Vec<String>);

impl TryFrom<Option<String>> for StoredOptStrings {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        match json {
            Some(json) => serde_json::from_str(&json).map(Self),
            None => Ok(Self(Vec::new())),
        }
    }
}

/// Like `StoredJson`, but a NULL column decodes as `None`.
pub(super) struct StoredOptJson(pub(super) Option<serde_json::Value>);

impl TryFrom<Option<String>> for StoredOptJson {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        match json {
            Some(json) => serde_json::from_str(&json).map(Some).map(Self),
            None => Ok(Self(None)),
        }
    }
}

pub(super) use ciam::*;
/// Convert sqlx errors into domain errors for SQL repository implementations.
pub(super) fn storage_to_qid_error(err: sqlx::Error) -> qid_core::QidError {
    qid_core::QidError::Storage {
        message: err.to_string(),
    }
}

pub(super) use identity::*;
pub(super) use iga::*;
pub(super) use rebac::*;
pub(super) use saas::*;
pub(super) use security::*;

/// Preserve storage errors unless the caller handles a unique-constraint conflict.
pub(super) fn unique_violation_to_qid_error(
    err: sqlx::Error,
    unique: impl FnOnce() -> qid_core::QidError,
) -> qid_core::QidError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => unique(),
        _ => storage_to_qid_error(err),
    }
}
