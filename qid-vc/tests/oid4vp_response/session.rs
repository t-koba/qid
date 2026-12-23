use super::*;
use qid_core::util;
use rand::RngCore;

#[tokio::test]
async fn direct_post_state_is_single_use() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let body = common::form_body(&[
        ("state", &tokens.state),
        ("vp_token", &vp_token(&presentation)),
    ]);
    let response = post_response(app.clone(), body.clone(), FORM).await;
    assert_eq!(response.status(), StatusCode::OK);
    // Replay of the same body reads as missing or already used.
    let response = post_response(app.clone(), body, FORM).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, _) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(
        json["error_description"]
            .as_str()
            .unwrap()
            .contains("missing, expired, or already used")
    );

    // A canonical but never-stored state fails closed without echo.
    let mut random = [0u8; 32];
    rand::rngs::OsRng.try_fill_bytes(&mut random).unwrap();
    let unknown = util::base64_url_encode(&random);
    let response = post_form(
        app.clone(),
        &[("state", &unknown), ("vp_token", &vp_token(&presentation))],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A non-canonical state fails closed as malformed.
    let response = post_form(
        app.clone(),
        &[
            ("state", "not-a-state!!"),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let (_, json, text) = response_json(response).await;
    assert_eq!(json["error"], "invalid_request");
    assert!(!text.contains("not-a-state"));
    db.close().await;
}
