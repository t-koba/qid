use super::*;
use http_body_util::BodyExt;

async fn body_json(response: Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn backend_failures_use_sanitized_scim_errors() {
    let cases = [
        (
            QidError::Storage {
                message: "private database endpoint".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
            "SCIM service temporarily unavailable",
        ),
        (
            QidError::Internal {
                message: "private signing state".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
            "SCIM request could not be completed",
        ),
    ];

    for (error, status, detail) in cases {
        let response = scim_validation_error(error);
        assert_eq!(response.status(), status);
        let body = body_json(response).await;
        assert_eq!(
            body["schemas"],
            serde_json::json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
        assert_eq!(body["status"], status.as_str());
        assert_eq!(body["detail"], detail);
        assert!(body.to_string().find("private").is_none());
    }
}

#[tokio::test]
async fn resource_backend_errors_use_the_sanitized_mapping() {
    let response = scim_resource_error(QidError::Storage {
        message: "private storage detail".to_string(),
    });
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = body_json(response).await;
    assert_eq!(body["detail"], "SCIM service temporarily unavailable");
    assert!(!body.to_string().contains("private storage detail"));
}

#[test]
fn other_errors_keep_the_existing_authentication_challenge() {
    let response = scim_backend_error(QidError::Unauthorized {
        message: "invalid_token".to_string(),
    });
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().contains_key("www-authenticate"));
}
