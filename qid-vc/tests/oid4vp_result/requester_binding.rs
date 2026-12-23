//! Requester-bound result reads: the initiating requester sees only the requested
//! claims, wallet acknowledgements leak no claims or raw presentation material,
//! repeated reads are replay-safe, and other clients or users cannot read it.

use super::*;

#[tokio::test]
async fn result_poll_binds_requester_and_returns_claims_without_wallet_leak() {
    let (app, state, requester, other_user, fixture, db) = setup(600).await;
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (status, json) = post_initiation(app.clone(), &token).await;
    assert_eq!(status, StatusCode::OK);
    let request_uri = json["request_uri"].as_str().unwrap().to_string();
    let state_token = json["state"].as_str().unwrap().to_string();
    assert_eq!(request_uri, format!("{REQUEST_URI_BASE}/{state_token}"));

    // Pending for the initiating requester.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(json, serde_json::json!({ "status": "pending" }));

    // Wallet flow completes the session.
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let now = util::now_seconds();
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &session.nonce,
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let wallet_body = common::form_body(&[
        ("state", &state_token),
        (
            "vp_token",
            &serde_json::json!({ QUERY_ID: [presentation.clone()] }).to_string(),
        ),
    ]);
    let wallet_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/response")
                .header("content-type", FORM)
                .body(Body::from(wallet_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let (wallet_status, wallet_json, wallet_text) = response_json(wallet_response).await;
    assert_eq!(wallet_status, StatusCode::OK);
    assert_eq!(wallet_json, serde_json::json!({ "status": "ok" }));
    assert!(!wallet_text.contains("holder@example.com"));
    assert!(!wallet_text.contains(&presentation));

    // Same requester now reads only the requested claims.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, text) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );
    assert!(!text.contains(&presentation));
    assert!(!text.contains("Holder User"));

    // Repeated reads retry safely until expiry.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    // Another client with the same user cannot read.
    let other_client = issue_token(
        &state,
        &requester,
        "other-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_client)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Another user with the same client cannot read.
    let other_token = issue_token(
        &state,
        &other_user,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // Wallet replay cannot process twice, and the stored result is untouched.
    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/verifier/response")
                .header("content-type", FORM)
                .body(Body::from(wallet_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    let (status, json, _) = response_json(response).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        json["verified_claims"],
        serde_json::json!({ "email": "holder@example.com" })
    );

    db.close().await;
}
