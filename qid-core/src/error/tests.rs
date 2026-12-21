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
