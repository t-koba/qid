use super::*;
use qid_core::util;

#[tokio::test]
async fn direct_post_returns_only_requested_claims_without_leakage() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    // The wallet discloses everything; the result keeps only `email`.
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (_, json, text) = response_json(response).await;
    assert_eq!(json, serde_json::json!({ "status": "ok" }));
    assert!(!text.contains(&presentation));
    assert!(
        !text.contains("Holder User"),
        "unrequested name must not leak"
    );
    assert!(
        !text.contains("holder@example.com"),
        "claim value must not leak"
    );
    assert!(!text.contains(&fixture.subject), "subject must not leak");
    assert!(!text.contains(&fixture.credential_id));
    assert!(!text.contains("disclosure"));
    assert!(!text.contains("sd_hash"));
    assert!(!text.contains("subject"));
    assert!(!text.contains("cnf"));
    db.close().await;
}
