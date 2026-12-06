//! SCIM write conditions and protocol errors stay outside storage.
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use qid_core::error::{QidError, QidResult};
use qid_storage::ScimMutation;

pub(super) type WriteResult<T> = Result<T, WriteError>;

#[derive(Debug)]
pub(crate) enum WriteError {
    PreconditionFailed,
    NoTarget,
    InvalidPath(&'static str),
    InvalidValue(QidError),
    Mutability(&'static str),
    Other(QidError),
}

impl From<QidError> for WriteError {
    fn from(error: QidError) -> Self {
        Self::Other(error)
    }
}

impl WriteError {
    pub(super) fn status_code(&self) -> u16 {
        match self {
            Self::PreconditionFailed => 412,
            Self::NoTarget | Self::InvalidPath(_) | Self::InvalidValue(_) | Self::Mutability(_) => {
                400
            }
            Self::Other(error) => error.status_code(),
        }
    }

    pub(super) fn scim_type(&self) -> Option<&'static str> {
        match self {
            Self::NoTarget => Some("noTarget"),
            Self::InvalidPath(_) => Some("invalidPath"),
            Self::InvalidValue(_) => Some("invalidValue"),
            Self::Mutability(_) => Some("mutability"),
            Self::Other(QidError::UniqueViolation { .. }) => Some("uniqueness"),
            _ => None,
        }
    }

    pub(super) fn message(&self) -> String {
        match self {
            Self::PreconditionFailed => "SCIM resource version mismatch".to_string(),
            Self::NoTarget => "SCIM PATCH value path matched no records".to_string(),
            Self::InvalidPath(detail) | Self::Mutability(detail) => detail.to_string(),
            Self::InvalidValue(error) | Self::Other(error) => error.message(),
        }
    }
}

impl IntoResponse for WriteError {
    fn into_response(self) -> Response {
        match self {
            Self::PreconditionFailed => crate::response::precondition_failed(&self.message()),
            Self::NoTarget | Self::InvalidPath(_) | Self::InvalidValue(_) | Self::Mutability(_) => {
                (
                    StatusCode::BAD_REQUEST,
                    Json(crate::response::scim_error_body(
                        "400",
                        &self.message(),
                        self.scim_type(),
                    )),
                )
                    .into_response()
            }
            Self::Other(QidError::NotFound { .. }) => super::scim_not_found_error(),
            Self::Other(error) => super::scim_validation_error(error),
        }
    }
}

/// Compare the final stored value, not individual operations or the wire projection.
pub(super) fn patch_outcome<T: PartialEq>(current: &T, patched: T) -> ScimMutation<T> {
    if *current == patched {
        ScimMutation::Unchanged
    } else {
        ScimMutation::Replace(patched)
    }
}

/// Retain protocol errors when rejecting a mutation under the storage lock.
pub(super) fn mutation_or_reject<T>(
    value: WriteResult<ScimMutation<T>>,
    rejection: &mut Option<WriteError>,
) -> QidResult<ScimMutation<T>> {
    match value {
        Ok(value) => Ok(value),
        Err(WriteError::Other(error)) => Err(error),
        Err(error) => {
            *rejection = Some(error);
            Ok(ScimMutation::Reject)
        }
    }
}

pub(super) fn resolve_mutation<T>(
    value: Option<T>,
    rejection: Option<WriteError>,
    conditional: bool,
    resource: &str,
) -> WriteResult<T> {
    value.ok_or_else(|| {
        rejection.unwrap_or_else(|| {
            if conditional {
                WriteError::PreconditionFailed
            } else {
                QidError::NotFound {
                    resource: resource.to_string(),
                }
                .into()
            }
        })
    })
}

/// Keep the complete client condition, not the bytes of a previously read row.
/// The realm is pinned by the initial visibility check and rechecked under lock.
#[derive(Clone)]
pub(super) struct Condition {
    realm_id: String,
    version: String,
    location: String,
}

impl Condition {
    pub(super) fn new(realm_id: String, version: &str, location: &str) -> Self {
        Self {
            realm_id,
            version: version.to_string(),
            location: location.to_string(),
        }
    }

    pub(super) fn from_headers(
        realm_id: String,
        headers: &axum::http::HeaderMap,
        location: &str,
    ) -> WriteResult<Option<Self>> {
        match qid_http::combined_header_value(headers, &axum::http::header::IF_MATCH, ", ") {
            Ok(Some(version)) => Ok(Some(Self::new(realm_id, &version, location))),
            Ok(None) => Ok(None),
            Err(_) => Err(WriteError::PreconditionFailed),
        }
    }

    pub(super) fn matches_user(
        &self,
        user: &qid_core::models::ScimUser,
        version: impl FnOnce(&str) -> String,
    ) -> bool {
        self.realm_id == user.realm_id
            && crate::response::check_resource_version(&self.version, &version(&self.location))
                .is_ok()
    }

    pub(super) fn matches_group(&self, group: &qid_core::models::ScimGroup) -> bool {
        self.realm_id == group.realm_id
            && crate::response::check_resource_version(
                &self.version,
                &crate::response::scim_group_version(group, &self.location),
            )
            .is_ok()
    }
}

/// Preserve visibility-before-precondition ordering for each conditional route.
pub(super) fn checked_resource<T>(
    result: qid_core::error::QidResult<Option<T>>,
    realm: Option<&str>,
    headers: Option<&axum::http::HeaderMap>,
    realm_of: impl Fn(&T) -> &str,
    version_of: impl FnOnce(&T) -> String,
) -> Result<T, Box<Response>> {
    let value = result.map_err(|error| Box::new(super::scim_resource_error(error)))?;
    let value = value
        .filter(|value| realm.is_none_or(|realm| realm == realm_of(value)))
        .ok_or_else(|| Box::new(super::scim_not_found_error()))?;
    if let Some(headers) = headers {
        crate::response::check_if_match(headers, &version_of(&value))
            .map_err(|detail| Box::new(crate::response::precondition_failed(detail)))?;
    }
    Ok(value)
}
