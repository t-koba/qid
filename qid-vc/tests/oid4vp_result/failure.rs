//! A failed presentation proof yields a generic failure and never claims.

use super::*;

#[tokio::test]
async fn failed_proof_yields_no_claims() {
    let (app, state, requester, _other, fixture, db) = setup(600).await;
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
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let session = qid_vc::peek_oid4vp_session(state.shared_cache.as_ref(), &state_token).unwrap();
    let now = util::now_seconds();
    let mut presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &session.nonce,
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    // Tamper the presentation so verification fails after the atomic take.
    let last = presentation.pop().unwrap();
    presentation.push(if last == 'A' { 'B' } else { 'A' });
    let response = post_wallet(app.clone(), &state_token, &presentation).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    // The requester sees only a generic failure, never claims or raw material.
    let response = get_result(app.clone(), &state_token, Some(&token)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    db.close().await;
}
