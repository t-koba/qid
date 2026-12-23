use super::*;

#[tokio::test]

async fn denial_responses_carry_only_the_code() {
    for error in [
        AauthVerifyError::InvalidRequest,
        AauthVerifyError::InvalidInput,
        AauthVerifyError::InvalidSignature,
        AauthVerifyError::UnsupportedAlgorithm,
        AauthVerifyError::InvalidKey,
        AauthVerifyError::UnknownKey,
    ] {
        let response = error.denial_response();
        assert_eq!(response.status(), axum::http::StatusCode::UNAUTHORIZED);
        let header = response
            .headers()
            .get("aauth-error")
            .expect("aauth-error")
            .to_str()
            .expect("ascii")
            .to_owned();
        assert!(
            header.contains(&format!("error=\"{}\"", error.code())),
            "{header}"
        );
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .expect("body")
            .to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json, serde_json::json!({ "error": error.code() }));
    }
}
