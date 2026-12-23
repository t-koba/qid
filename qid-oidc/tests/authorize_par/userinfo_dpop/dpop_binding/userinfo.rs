use super::*;

#[tokio::test]
async fn userinfo_enforces_dpop_scheme_for_bound_tokens() {
    // RFC 9449 section 7.1: an issued DPoP-bound token must work with the
    // DPoP authorization scheme, with proof, key, and ath enforced.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;

    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |scheme: &str, token: &str, proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("{scheme} {token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };
    let valid_proof = || dpop_proof("userinfo-use", "GET", &userinfo_htu, Some(&ath), None);

    // DPoP scheme with a correct proof succeeds.
    let response = get_userinfo("DPoP", &bound_token, Some(valid_proof()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");

    // Missing proof, wrong key, and wrong ath all fail without disclosing.
    let response = get_userinfo("DPoP", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let other_key = generate_es256("userinfo-other-key").unwrap();
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-key",
            "GET",
            &userinfo_htu,
            Some(&ath),
            Some((other_key.private_pem, other_key.public_jwk)),
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response = get_userinfo(
        "DPoP",
        &bound_token,
        Some(dpop_proof(
            "userinfo-wrong-ath",
            "GET",
            &userinfo_htu,
            Some("nope"),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The DPoP scheme requires a sender-constrained token.
    let plain_token = issue_userinfo_token(&state, Default::default()).await;
    let plain_ath = util::sha256_base64url(&plain_token);
    let response = get_userinfo(
        "DPoP",
        &plain_token,
        Some(dpop_proof(
            "userinfo-plain",
            "GET",
            &userinfo_htu,
            Some(&plain_ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // RFC 9449 section 7.1: a bound token cannot be presented with the
    // Bearer scheme, with or without an otherwise valid DPoP proof.
    // A fresh jti is essential: reusing the successful proof's jti would make
    // the replay guard reject this request before the scheme decision.
    let response = get_userinfo(
        "Bearer",
        &bound_token,
        Some(dpop_proof(
            "userinfo-bound-bearer",
            "GET",
            &userinfo_htu,
            Some(&ath),
            None,
        )),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );
    let response = get_userinfo("Bearer", &bound_token, None).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        json_body(response).await["error_description"]
            .as_str()
            .unwrap()
            .contains("requires the DPoP scheme")
    );

    // Ordinary Bearer presentation of the unbound token still works.
    let bearer_response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {plain_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer_response.status(), StatusCode::OK);
    assert_eq!(json_body(bearer_response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_challenge_and_retry() {
    // RFC 9449 section 9: a nonce-required realm challenges a DPoP UserInfo
    // proof without a nonce, and the retry carrying the challenged nonce
    // succeeds with the same key.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: Option<String>| {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&state.paths.userinfo)
            .header("Authorization", format!("DPoP {bound_token}"));
        if let Some(proof) = proof {
            builder = builder.header("DPoP", proof);
        }
        app.clone().oneshot(builder.body(Body::empty()).unwrap())
    };

    // Proof without a nonce is challenged, never answered with claims.
    let proof_no_nonce = dpop_proof_with_nonce(
        "userinfo-nonce-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = get_userinfo(Some(proof_no_nonce)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .expect("DPoP nonce challenge must carry WWW-Authenticate")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(challenge.contains("DPoP"), "challenge: {challenge}");
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let nonce = response
        .headers()
        .get("DPoP-Nonce")
        .expect("DPoP nonce challenge must carry a fresh nonce")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(nonce.starts_with("dpop_nonce_"), "nonce: {nonce}");
    let body = json_body(response).await;
    assert!(
        body.get("sub").is_none(),
        "challenged response must not carry claims"
    );
    assert_eq!(body["error"], "invalid_token");

    // Bearer presentation of the same bound token keeps its existing
    // rejection and never mints a nonce challenge.
    let bearer = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("Bearer {bound_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bearer.status(), StatusCode::UNAUTHORIZED);
    assert!(bearer.headers().get("DPoP-Nonce").is_none());

    // Retry with the challenged nonce and a fresh jti succeeds.
    let retry_proof = dpop_proof_with_nonce(
        "userinfo-nonce-retry",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let response = get_userinfo(Some(retry_proof)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["sub"], "par-user");
}

#[tokio::test]
async fn userinfo_dpop_nonce_replay_and_unknown_are_rejected() {
    // A consumed nonce cannot be reused, and an unknown nonce is challenged
    // again; neither replay returns claims.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    config.realms[0].protocols.oauth.dpop.nonce = true;
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let get_userinfo = |proof: String| {
        app.clone().oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
    };

    let first = dpop_proof_with_nonce(
        "userinfo-nonce-replay-first",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let challenged = get_userinfo(first).await.unwrap();
    assert_eq!(challenged.status(), StatusCode::UNAUTHORIZED);
    let nonce = challenged
        .headers()
        .get("DPoP-Nonce")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-replay-use",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some(&nonce),
        None,
    );
    let ok = get_userinfo(proof.clone()).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Replaying the exact proof (same jti and consumed nonce) fails.
    let replay = get_userinfo(proof).await.unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let challenge = replay
        .headers()
        .get("www-authenticate")
        .expect("replay must carry a fresh nonce challenge")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    let fresh = replay
        .headers()
        .get("DPoP-Nonce")
        .expect("replay must carry a fresh nonce");
    assert_ne!(fresh.to_str().unwrap(), nonce);
    assert!(json_body(replay).await.get("sub").is_none());

    // A proof carrying an unknown nonce is challenged with a fresh nonce.
    let unknown = dpop_proof_with_nonce(
        "userinfo-nonce-unknown",
        "GET",
        &userinfo_htu,
        Some(&ath),
        Some("dpop_nonce_bogus"),
        None,
    );
    let response = get_userinfo(unknown).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get("www-authenticate")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        challenge.contains("use_dpop_nonce"),
        "challenge: {challenge}"
    );
    assert!(response.headers().get("DPoP-Nonce").is_some());
    assert!(json_body(response).await.get("sub").is_none());
}

#[tokio::test]
async fn userinfo_dpop_nonce_not_required_when_disabled() {
    // Without `oauth.dpop.nonce` the UserInfo DPoP behavior is unchanged: a
    // proof without a nonce still succeeds and no nonce challenge is emitted.
    let mut config = test_helpers::test_config();
    config.realms[0].protocols.oauth.dpop.enabled = true;
    assert!(!config.realms[0].protocols.oauth.dpop.nonce);
    let (app, state) = setup_with_config(config).await;
    let (_, jwk) = dpop_test_key();
    let cnf = serde_json::json!({"jkt": qid_crypto::jwk::jwk_thumbprint(&jwk).unwrap()});
    let bound_token = issue_userinfo_token(
        &state,
        qid_oauth::endpoints::TokenIssueClaims {
            cnf: Some(&cnf),
            ..Default::default()
        },
    )
    .await;
    let userinfo_htu = format!("https://id.example.com{}", state.paths.userinfo);
    let ath = util::sha256_base64url(&bound_token);
    let proof = dpop_proof_with_nonce(
        "userinfo-nonce-disabled",
        "GET",
        &userinfo_htu,
        Some(&ath),
        None,
        None,
    );
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(&state.paths.userinfo)
                .header("Authorization", format!("DPoP {bound_token}"))
                .header("DPoP", proof)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("DPoP-Nonce").is_none());
    assert_eq!(json_body(response).await["sub"], "par-user");
}
