//! Result reads require the request audience, a bearer token, and proof for
//! sender-constrained tokens.

use super::*;

#[tokio::test]
async fn result_requires_audience_and_sender_constraint() {
    let (app, state, requester, _other, _fixture, db) = setup(600).await;
    let token = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        None,
    )
    .await;
    let (_, json) = post_initiation(app.clone(), &token).await;
    let state_token = json["state"].as_str().unwrap().to_string();

    // Wrong audience is rejected like initiation.
    let other_aud = issue_token(
        &state,
        &requester,
        "requester-client",
        &[OTHER_AUDIENCE.to_string()],
        None,
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&other_aud)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Missing bearer is rejected.
    let response = get_result(app.clone(), &state_token, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Sender-constrained tokens still require proof.
    let cnf = serde_json::json!({ "jkt": "MncI0uw8fSQQJ5JpJdIfkyIa2Yew4j3lH5T-K0L4" });
    let constrained = issue_token(
        &state,
        &requester,
        "requester-client",
        &[REQUEST_AUDIENCE.to_string()],
        Some(&cnf),
    )
    .await;
    let response = get_result(app.clone(), &state_token, Some(&constrained)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    db.close().await;
}
