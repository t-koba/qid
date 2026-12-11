use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type QidResult<T> = Result<T, QidError>;

/// Stable machine-readable error codes for API responses.
///
/// These codes map to the standard error vocabularies used in OAuth 2.0
/// (RFC 6749 §5.2), OIDC, SCIM 2.0 (RFC 7644 §3), and RFC 9457
/// (Problem Details).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    // OAuth / OIDC standard error codes
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    AccessDenied,
    ServerError,
    TemporarilyUnavailable,
    // Resource / general codes
    NotFound,
    Conflict,
    TooManyRequests,
    ConfigError,
    CryptoError,
    StorageError,
    // OAuth extension codes
    InvalidRedirectUri,
    InvalidClientMetadata,
    SlowDown,
    AuthorizationPending,
    ExpiredToken,
    InvalidTarget,
    RequestNotSupported,
    UseDpopNonce,
}

impl ErrorCode {
    /// Return the wire-format string (snake_case) used in JSON responses.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::TooManyRequests => "too_many_requests",
            Self::ConfigError => "config_error",
            Self::CryptoError => "crypto_error",
            Self::StorageError => "storage_error",
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::SlowDown => "slow_down",
            Self::AuthorizationPending => "authorization_pending",
            Self::ExpiredToken => "expired_token",
            Self::InvalidTarget => "invalid_target",
            Self::RequestNotSupported => "request_not_supported",
            Self::UseDpopNonce => "use_dpop_nonce",
        }
    }
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum QidError {
    #[error("config error: {message}")]
    Config { message: String },
    /// Vetted configuration guidance intentionally safe for API clients.
    #[error("config error: {message}")]
    PublicConfig { message: String },
    #[error("crypto error: {message}")]
    Crypto { message: String },
    #[error("storage error: {message}")]
    Storage { message: String },
    /// A vetted, non-sensitive storage condition intentionally safe for clients.
    #[error("storage error: {message}")]
    PublicStorage { message: String },
    #[error("{resource} not found")]
    NotFound { resource: String },
    #[error("unauthorized: {message}")]
    Unauthorized { message: String },
    #[error("bad request: {message}")]
    BadRequest { message: String },
    #[error("internal error: {message}")]
    Internal { message: String },
    /// A vetted, non-sensitive internal detail intentionally safe for clients.
    #[error("internal error: {message}")]
    PublicInternal { message: String },
    #[error("too many requests: {message}")]
    TooManyRequests { message: String },
    /// The budget of failures a realm accepts within its window is spent.
    /// The condition belongs to the realm rather than to an account, so it
    /// says nothing about the account a caller named.
    #[error("attempt budget spent: {message}")]
    AttemptBudgetSpent { message: String },
    #[error("conflict: {message}")]
    Conflict { message: String },
    #[error("unique constraint violation: {message}")]
    UniqueViolation { message: String },
    #[error("bad request: {message}")]
    DpopNonce { message: String },
}

impl QidError {
    /// Return a stable [`ErrorCode`] that is safe to expose in API responses.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            QidError::Config { .. } | QidError::PublicConfig { .. } => ErrorCode::ConfigError,
            QidError::Crypto { .. } => ErrorCode::CryptoError,
            QidError::Storage { .. } | QidError::PublicStorage { .. } => ErrorCode::StorageError,
            QidError::NotFound { .. } => ErrorCode::NotFound,
            QidError::Unauthorized { message } if message == "expired_token" => {
                ErrorCode::ExpiredToken
            }
            QidError::Unauthorized { message } if message == "slow_down" => ErrorCode::SlowDown,
            QidError::Unauthorized { message } if message == "authorization_pending" => {
                ErrorCode::AuthorizationPending
            }
            QidError::Unauthorized { .. } => ErrorCode::AccessDenied,
            QidError::BadRequest { .. } => ErrorCode::InvalidRequest,
            QidError::Internal { .. } | QidError::PublicInternal { .. } => ErrorCode::ServerError,
            QidError::TooManyRequests { .. } => ErrorCode::TooManyRequests,
            QidError::AttemptBudgetSpent { .. } => ErrorCode::TooManyRequests,
            QidError::Conflict { .. } | QidError::UniqueViolation { .. } => ErrorCode::Conflict,
            QidError::DpopNonce { .. } => ErrorCode::UseDpopNonce,
        }
    }

    pub fn message(&self) -> String {
        self.to_string()
    }

    pub fn status_code(&self) -> u16 {
        match self {
            QidError::Config { .. } | QidError::PublicConfig { .. } => 422,
            QidError::Crypto { .. } => 400,
            QidError::Storage { .. } | QidError::PublicStorage { .. } => 503,
            QidError::NotFound { .. } => 404,
            QidError::Unauthorized { .. } => 401,
            QidError::BadRequest { .. } => 400,
            QidError::Internal { .. } | QidError::PublicInternal { .. } => 500,
            QidError::TooManyRequests { .. } => 429,
            QidError::AttemptBudgetSpent { .. } => 429,
            QidError::Conflict { .. } | QidError::UniqueViolation { .. } => 409,
            QidError::DpopNonce { .. } => 400,
        }
    }
}

impl From<anyhow::Error> for QidError {
    fn from(err: anyhow::Error) -> Self {
        QidError::Internal {
            message: err.to_string(),
        }
    }
}

impl axum::response::IntoResponse for QidError {
    fn into_response(self) -> axum::response::Response {
        let status = axum::http::StatusCode::from_u16(self.status_code())
            .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
        // Preserve actionable client errors and explicitly vetted public
        // config/storage/internal messages; redact other diagnostic details.
        let public_error = match &self {
            QidError::Config { .. }
            | QidError::Crypto { .. }
            | QidError::Storage { .. }
            | QidError::Internal { .. }
            | QidError::UniqueViolation { .. } => self.error_code().as_str().to_string(),
            _ => self.message(),
        };
        (
            status,
            axum::Json(serde_json::json!({ "error": public_error })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::QidError;
    use axum::{body::to_bytes, http::StatusCode, response::IntoResponse};

    #[tokio::test]
    async fn server_side_http_errors_use_safe_codes_and_preserve_status() {
        let cases = [
            (
                QidError::Config {
                    message: "private configuration path".to_string(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
                "config_error",
                "private configuration path",
            ),
            (
                QidError::Crypto {
                    message: "private key diagnostic".to_string(),
                },
                StatusCode::BAD_REQUEST,
                "crypto_error",
                "private key diagnostic",
            ),
            (
                QidError::Storage {
                    message: "private database endpoint".to_string(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_error",
                "private database endpoint",
            ),
            (
                QidError::Internal {
                    message: "private backend diagnostic".to_string(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "private backend diagnostic",
            ),
            (
                QidError::UniqueViolation {
                    message: "private database constraint".to_string(),
                },
                StatusCode::CONFLICT,
                "conflict",
                "private database constraint",
            ),
        ];

        for (error, expected_status, code, private_detail) in cases {
            let response = error.into_response();
            assert_eq!(response.status(), expected_status);
            let body = to_bytes(response.into_body(), 4096).await.unwrap();
            let body_text = String::from_utf8_lossy(&body);
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value, serde_json::json!({ "error": code }));
            assert!(!body_text.contains(private_detail), "{body_text}");
        }
    }

    #[tokio::test]
    async fn explicitly_public_storage_errors_keep_safe_detail_and_status() {
        let response = QidError::PublicStorage {
            message: "password screening unavailable".to_string(),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "error": "storage error: password screening unavailable" })
        );
    }

    #[tokio::test]
    async fn explicitly_public_internal_errors_keep_safe_detail() {
        let response = QidError::PublicInternal {
            message: "configured JWT introspection signing algorithm is unavailable".to_string(),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "error": "internal error: configured JWT introspection signing algorithm is unavailable" })
        );
    }

    #[tokio::test]
    async fn configuration_http_errors_keep_actionable_message() {
        let response = QidError::PublicConfig {
            message: "realm test pairwise_subject_secret is required".to_string(),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "error": "config error: realm test pairwise_subject_secret is required" })
        );
    }

    #[tokio::test]
    async fn client_validation_http_errors_keep_actionable_message() {
        let response = QidError::BadRequest {
            message: "invalid workload CSR".to_string(),
        }
        .into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({ "error": "bad request: invalid workload CSR" })
        );
    }
}
