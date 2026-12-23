use super::*;
use qid_core::util;
use qid_crypto::{LocalSigner, jwk::generate_es256};

#[tokio::test]
async fn direct_post_rejects_malformed_and_extra_results_without_burning_session() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let now = util::now_seconds();
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let valid = vp_token(&presentation);
    let extra_entry = serde_json::json!({
        QUERY_ID: [presentation],
        "other_result": [presentation],
    })
    .to_string();
    let wrong_id = serde_json::json!({ "other_result": [presentation] }).to_string();
    let non_string = serde_json::json!({ QUERY_ID: [42] }).to_string();
    let empty_entry = serde_json::json!({ QUERY_ID: [""] }).to_string();
    let zero_results = serde_json::json!({ QUERY_ID: [] }).to_string();
    let multiple_results =
        serde_json::json!({ QUERY_ID: [presentation, presentation] }).to_string();
    let duplicate_query_id = format!(r#"{{"{QUERY_ID}":["one"],"{QUERY_ID}":["two"]}}"#);
    let shape_cases: Vec<Vec<(String, String)>> = vec![
        vec![],
        vec![("state".into(), tokens.state.clone())],
        vec![("vp_token".into(), valid.clone())],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), String::new()),
        ],
        vec![
            ("state".into(), String::new()),
            ("vp_token".into(), valid.clone()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), valid.clone()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "presentation".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "[\"presentation\"]".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), "{}".into()),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), wrong_id),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), extra_entry),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), non_string),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), empty_entry),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), zero_results),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), multiple_results),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), duplicate_query_id),
        ],
        vec![
            ("state".into(), tokens.state.clone()),
            ("vp_token".into(), valid.clone()),
            ("error".into(), "access_denied".into()),
        ],
    ];
    for (index, case) in shape_cases.iter().enumerate() {
        let pairs: Vec<(&str, &str)> = case
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let response = post_form(app.clone(), &pairs).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "case {index}");
        let (_, json, _) = response_json(response).await;
        assert_eq!(json["error"], "invalid_request", "case {index}");
    }
    // Malformed envelopes never burned the session: it still completes.
    let response = post_form(
        app.clone(),
        &[("state", &tokens.state), ("vp_token", &valid)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // Wrong framing fails closed too.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let response = post_response(
        app.clone(),
        common::form_body(&[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ]),
        "application/json",
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response = post_response(app.clone(), String::new(), FORM).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn direct_post_rejects_signature_and_status_failures() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    state
        .repo
        .store_vc_credential_status(&common::live_status(&fixture))
        .await
        .unwrap();
    let now = util::now_seconds();

    // Tampered key-binding signature.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let mut presentation =
        valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let last = presentation.pop().unwrap();
    presentation.push(if last == 'A' { 'B' } else { 'A' });
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Wrong key-binding audience.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        "https://attacker.example.com/cb",
        &tokens.nonce,
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let (status, _, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!text.contains(&presentation));

    // Wrong key-binding nonce (replayed from another flow).
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        "some-other-nonce-value-00000000000001",
        now,
        None,
        fixture.issued_at,
        fixture.expires_at,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Holder key the credential was never bound to.
    let foreign = generate_es256("foreign-holder").unwrap();
    let foreign_signer =
        LocalSigner::from_ec_pem("foreign-holder", foreign.private_pem.as_bytes()).unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &tokens.nonce,
        now,
        Some(&foreign_signer),
        fixture.issued_at,
        fixture.expires_at,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Stale key binding.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(
        &fixture,
        &["sub", "email", "name"],
        &tokens.nonce,
        now - 400,
    );
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Missing requested claim.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["name"], &tokens.nonce, now);
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(text.contains("Required claim is missing: email"));
    assert!(!text.contains("holder@example.com"));

    // Expired credential.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = build_presentation(
        &fixture,
        &["sub", "email", "name"],
        CLIENT_ID,
        &tokens.nonce,
        now,
        None,
        now - 7200,
        now - 3600,
    );
    // The stored record still carries the live window, so the expired JWT
    // mismatches it fail-closed.
    let response = post_form(
        app.clone(),
        &[
            ("state", &tokens.state),
            ("vp_token", &vp_token(&presentation)),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Revoked credential.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    state
        .repo
        .revoke_vc_credential(&fixture.credential_id, "key-compromise", now)
        .await
        .unwrap();
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(
        !text.contains("key-compromise"),
        "revocation details must not leak"
    );

    db.close().await;
}

#[tokio::test]
async fn direct_post_rejects_unknown_or_foreign_status() {
    let (app, state, _user, fixture, db) = setup(65_536).await;
    let now = util::now_seconds();

    // No status record stored for this credential id.
    let tokens = mint_session(app.clone(), &state, &_user).await;
    let presentation = valid_presentation(&fixture, &["sub", "email", "name"], &tokens.nonce, now);
    let (status, json, text) = response_json(
        post_form(
            app.clone(),
            &[
                ("state", &tokens.state),
                ("vp_token", &vp_token(&presentation)),
            ],
        )
        .await,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "invalid_request");
    assert!(!text.contains(&fixture.credential_id));

    // A record from another realm never authorizes this issuer realm.
    let mut foreign = common::live_status(&fixture);
    foreign.realm_id = "verifier".to_string();
    state
        .repo
        .store_vc_credential_status(&foreign)
        .await
        .unwrap();
    let tokens = mint_session(app.clone(), &state, &_user).await;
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
    db.close().await;
}
