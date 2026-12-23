use super::*;
use qid_core::util;
use qid_vc::peek_oid4vp_session;

#[tokio::test]
async fn direct_post_enforces_configured_body_size() {
    let (app, state, _user, fixture, db) = setup(64).await;
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, _) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(peek_oid4vp_session(state.shared_cache.as_ref(), &tokens.state).is_ok());
    db.close().await;
}
