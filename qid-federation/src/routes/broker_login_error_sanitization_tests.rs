use super::*;
use http_body_util::BodyExt;

async fn response_parts(response: Response) -> (StatusCode, serde_json::Value, String) {
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    (status, json, text)
}

fn sanitized_errors() -> Vec<(QidError, StatusCode)> {
    vec![
        (
            QidError::BadRequest {
                message: "sensitive-bad-request-detail".to_string(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            QidError::Storage {
                message: "sensitive-storage-detail".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            QidError::Internal {
                message: "sensitive-internal-detail".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ]
}

#[tokio::test]
async fn execution_errors_preserve_identifier_and_status_without_details() {
    for (error, expected_status) in sanitized_errors() {
        let raw = error.to_string();
        let (status, json, text) = response_parts(broker_login_error_response(
            error,
            "login_plan_execution_failed",
        ))
        .await;
        assert_eq!(status, expected_status, "{text}");
        assert_eq!(
            json,
            serde_json::json!({"error": "login_plan_execution_failed"})
        );
        assert_eq!(
            json.as_object().unwrap().len(),
            1,
            "response shape must stay exactly {{\"error\"}}: {text}"
        );
        assert!(json.get("message").is_none(), "{text}");
        assert!(!text.contains(&raw), "{text}");
        assert!(!text.contains("sensitive"), "{text}");
    }
}

#[tokio::test]
async fn plan_errors_preserve_identifier_and_status_without_details() {
    for (error, expected_status) in sanitized_errors() {
        let raw = error.to_string();
        let (status, json, text) = response_parts(broker_login_plan_error_response(
            BrokerLoginPlanError::Plan(error),
        ))
        .await;
        assert_eq!(status, expected_status, "{text}");
        assert_eq!(json, serde_json::json!({"error": "login_plan_failed"}));
        assert_eq!(
            json.as_object().unwrap().len(),
            1,
            "response shape must stay exactly {{\"error\"}}: {text}"
        );
        assert!(json.get("message").is_none(), "{text}");
        assert!(!text.contains(&raw), "{text}");
        assert!(!text.contains("sensitive"), "{text}");
    }
}

#[tokio::test]
async fn link_lookup_error_shape_is_stable() {
    let (status, json, text) = response_parts(broker_login_plan_error_response(
        BrokerLoginPlanError::LinkLookup,
    ))
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
    assert_eq!(
        json,
        serde_json::json!({"error": "identity_link_lookup_failed"})
    );
    assert_eq!(json.as_object().unwrap().len(), 1, "{text}");
    assert!(json.get("message").is_none(), "{text}");
}
