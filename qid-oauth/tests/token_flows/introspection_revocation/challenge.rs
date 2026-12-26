use super::super::common::*;

#[tokio::test]
async fn challenge_defaults_to_phr_and_reflects_explicit_acr_values() {
    let (app, _token_path, state) = setup().await;
    let challenge_user = User {
        display_name: Some("Challenge User".to_string()),
        ..verified_user("challenge-user", "challenge@example.com")
    };
    state.repo.create_user(&challenge_user).await.unwrap();
    let [password_token, phr_token] = [
        ("challenge-password", "urn:qid:acr:password", vec!["pwd"]),
        ("challenge-phr", "phr", vec!["webauthn"]),
    ]
    .map(|(jti, acr, amr)| {
        let now = util::now_seconds() - 60;
        AccessToken {
            jti: jti.to_string(),
            family_id: None,
            user_id: "challenge-user".to_string(),
            client_id: "test-client".to_string(),
            client_registration_id: Some("client-test-client".into()),
            realm_id: "test".to_string(),
            scopes: Vec::new(),
            audience: Vec::new(),
            resource: Vec::new(),
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: Some(acr.to_string()),
            amr: amr.into_iter().map(str::to_string).collect(),
            nonce: None,
            sender_constraint: None,
            pairwise_subject: None,
            token_format: TokenFormat::Jwt,
            expires_at: now + 300,
            revoked: false,
            issued_at: now,
        }
    });
    for token in [&password_token, &phr_token] {
        state.repo.create_access_token(token).await.unwrap();
    }
    // Present formatted JWTs: the challenge must decode the stored JTI.
    let [password_token, phr_token] = [password_token, phr_token].map(|token| {
        let signed = qid_oauth::endpoints::sign_access_token(
            &state,
            "https://id.example.com",
            &token,
            Default::default(),
        )
        .unwrap();
        let claims = state.signer.decode_signature_only(&signed).unwrap().claims;
        assert_eq!(claims.iat, Some(token.issued_at as usize));
        assert_eq!(claims.exp, Some(token.expires_at as usize));
        signed
    });

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": password_token }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(
        body["claims"]["id_token"]["acr"]["values"],
        serde_json::json!(["phr"])
    );

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": password_token.clone(),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["acr_values"], serde_json::json!(["phr"]));
    assert_eq!(body["max_age"], 60);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": phr_token.clone() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "phr");

    let (status, body) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": phr_token,
            "acr_values": ["urn:qid:acr:password"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );
}

#[tokio::test]
async fn challenge_max_age_uses_stored_auth_time() {
    let (app, _token_path, state) = setup().await;
    state
        .repo
        .create_user(&User {
            display_name: Some("Challenge Max Age User".to_string()),
            ..verified_user("challenge-max-age-user", "challenge-max-age@example.com")
        })
        .await
        .unwrap();
    let now = util::now_seconds();
    for (jti, auth_time, revoked, expires_at) in [
        ("challenge-fresh", Some(now), false, now + 300),
        (
            "challenge-stale",
            Some(now.saturating_sub(120)),
            false,
            now + 300,
        ),
        ("challenge-missing", None, false, now + 300),
        (
            "challenge-future",
            Some(now.saturating_add(600)),
            false,
            now + 300,
        ),
        ("challenge-expired", Some(now - 301), false, now - 1),
        ("challenge-revoked", Some(now), true, now + 300),
    ] {
        state
            .repo
            .create_access_token(&AccessToken {
                jti: jti.to_string(),
                family_id: None,
                user_id: "challenge-max-age-user".to_string(),
                client_id: "test-client".to_string(),
                client_registration_id: Some("client-test-client".into()),
                realm_id: "test".to_string(),
                scopes: Vec::new(),
                audience: Vec::new(),
                resource: Vec::new(),
                authorization_details: None,
                cnf: None,
                auth_time,
                acr: Some("urn:qid:acr:password".to_string()),
                amr: vec!["pwd".to_string()],
                nonce: None,
                sender_constraint: None,
                pairwise_subject: None,
                token_format: TokenFormat::Opaque,
                expires_at,
                revoked,
                issued_at: expires_at - 300,
            })
            .await
            .unwrap();
    }

    // Freshness-only requests impose no implicit `phr` requirement: a fresh
    // password-ACR token satisfies a `max_age`-only check.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);
    assert_eq!(body["acr"], "urn:qid:acr:password");

    // Stale authentication fails closed with the requested `max_age` echoed
    // and no ACR hint, since none was required.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert!(
        body.get("acr_values")
            .is_none_or(serde_json::Value::is_null)
    );
    assert!(body.get("claims").is_none_or(serde_json::Value::is_null));

    // Missing `auth_time` fails closed.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-missing"), "max_age": 60 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);

    // A future `auth_time` fails closed even with a generous `max_age`.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({ "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-future"), "max_age": 3600 }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");

    // Stored records that are expired or revoked are not active tokens.
    for access_token in [
        qid_oauth::endpoints::encode_opaque_access_token("challenge-expired"),
        qid_oauth::endpoints::encode_opaque_access_token("challenge-revoked"),
    ] {
        let (status, body) = post_json(
            app.clone(),
            "/oauth2/challenge",
            serde_json::json!({ "access_token": access_token }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_token");
    }

    // Combined ACR and `max_age`: both must hold.
    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], true);

    let (status, body) = post_json(
        app.clone(),
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-stale"),
            "acr_values": ["urn:qid:acr:password"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "insufficient_auth_strength");
    assert_eq!(body["max_age"], 60);
    assert_eq!(
        body["acr_values"],
        serde_json::json!(["urn:qid:acr:password"])
    );

    let (status, _) = post_json(
        app,
        "/oauth2/challenge",
        serde_json::json!({
            "access_token": qid_oauth::endpoints::encode_opaque_access_token("challenge-fresh"),
            "acr_values": ["phr"],
            "max_age": 60
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
