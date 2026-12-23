use super::*;
use http_body_util::BodyExt;
use qid_core::util;
use qid_vc::peek_oid4vp_session;
use tower::ServiceExt;

#[tokio::test]
async fn direct_post_accepts_valid_response_with_only_requested_claims() {
    let (app, state, verifier_user, fixture, db) = setup(65_536).await;
    // Initiate through the configured request endpoint so the session is
    // bound exactly as a wallet flow would bind it.
    let token = issue_request_token(&state, &verifier_user).await;
    let initiation = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/request")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(initiation.status(), StatusCode::OK);
    let body = initiation.into_body().collect().await.unwrap().to_bytes();
    let request_uri = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["request_uri"]
        .as_str()
        .unwrap()
        .to_string();
    let state_token = request_uri.rsplit('/').next().unwrap().to_string();
    let session = peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();

    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &session.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &state_token),
            ("vp_token", &vp_token(&presentation)),
            ("presentation_submission", "{\"descriptor_map\":[]}"),
            ("deployment_extension", "ignored"),
        ],
    )
    .await;
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/json"
    );
    let (status, json, text) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    // The wallet receives only a small success status, never claims.
    assert_eq!(json, serde_json::json!({ "status": "ok" }));
    assert!(!text.contains(&presentation));
    assert!(!text.contains("Holder User"));
    assert!(!text.contains(&fixture.subject));
    assert!(!text.contains("holder@example.com"));
    assert!(!text.contains("disclosure"));
    assert!(!text.contains("sd_hash"));
    assert!(!text.contains("subject"));
    // Single use: the session is gone after the accepted response.
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).is_err());
    db.close().await;
}
