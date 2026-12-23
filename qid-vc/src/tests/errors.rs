use super::*;

#[tokio::test]
async fn protocol_error_responses_redact_diagnostic_details() {
    let cases = [
        (
            QidError::Config {
                message: "private configuration path".to_string(),
            },
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            QidError::Crypto {
                message: "signer private key diagnostic".to_string(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            QidError::Storage {
                message: "database endpoint details".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            QidError::Internal {
                message: "backend stack trace".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            QidError::UniqueViolation {
                message: "database constraint name".to_string(),
            },
            StatusCode::CONFLICT,
        ),
    ];

    for (error, expected_status) in cases {
        let response = error_response(error);
        assert_eq!(response.status(), expected_status);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "server_error");
        assert_eq!(
            value["error_description"],
            "The request could not be completed."
        );
    }
}

#[tokio::test]
async fn protocol_error_responses_preserve_public_and_client_messages() {
    let cases = [
        (
            QidError::PublicConfig {
                message: "realm test pairwise subject secret is required".to_string(),
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "server_error",
            "config error: realm test pairwise subject secret is required",
        ),
        (
            QidError::PublicStorage {
                message: "password screening unavailable".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            "storage error: password screening unavailable",
        ),
        (
            QidError::PublicInternal {
                message: "JWT introspection signing is unavailable".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal error: JWT introspection signing is unavailable",
        ),
        (
            QidError::BadRequest {
                message: "invalid presentation request".to_string(),
            },
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "bad request: invalid presentation request",
        ),
    ];

    for (error, expected_status, expected_code, expected_description) in cases {
        let response = error_response(error);
        assert_eq!(response.status(), expected_status);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], expected_code);
        assert_eq!(value["error_description"], expected_description);
    }
}
