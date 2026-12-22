use super::super::*;

#[tokio::test]
async fn dc_sd_jwt_rejects_replay_and_unsupported_input() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-replay-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let config_id = "qid_identity_dc_sd_jwt";

    async fn credential_with(
        app: &Router,
        access_token: &str,
        value: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, body)
    }

    // Successful issuance first; the same proof must then replay-fail.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let good = serde_json::json!({
        "credential_configuration_id": config_id,
        "proofs": { "jwt": [proof.clone()] }
    });
    let (status, _) = credential_with(&app, &token, good).await;
    assert_eq!(status, StatusCode::OK);
    let replay_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &replay_token,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Two proofs are rejected: exactly one is required.
    let (nonce2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token2 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token2,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof2.clone(), proof2] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Unknown configuration and private-only fields are rejected fail-closed.
    let (nonce3, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof3 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce3,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token3 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token3,
        serde_json::json!({
            "credential_configuration_id": "unknown_configuration",
            "proofs": { "jwt": [proof3] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    let (nonce4, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof4 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce4,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token4 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token4,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": [proof4] },
            "holder_jwk": { "kty": "EC" }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Nonstandard claims member is rejected; issuance always covers sub/email/name.
    let (nonce5, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof5 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce5,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token5 = issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let (status, body) = credential_with(
        &app,
        &token5,
        serde_json::json!({
            "credential_configuration_id": config_id,
            "claims": ["email"],
            "proofs": { "jwt": [proof5] }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Direct deserialization also denies claims and unknown members.
    assert!(
        serde_json::from_value::<qid_vc::DcSdJwtCredentialRequest>(serde_json::json!({
            "credential_configuration_id": config_id,
            "claims": ["sub"],
            "proofs": { "jwt": ["x"] }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<qid_vc::DcSdJwtCredentialRequest>(serde_json::json!({
            "credential_configuration_id": config_id,
            "proofs": { "jwt": ["x"] },
            "format": "dc+sd-jwt"
        }))
        .is_err()
    );

    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_rejects_missing_scope_and_wrong_audience() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-scope-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);

    // Missing qid_identity scope fails with the shared invalid_token gate.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let scoped = issue_access_token_with_scopes(&state, &user, &["openid".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {scoped}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_token");

    // Wrong audience is rejected by the same shared gate.
    let audiences = vec!["api://other".to_string()];
    let (other_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&audiences),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: Some(util::now_seconds()),
            acr: None,
            amr: Some(&["pwd".to_string()]),
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();
    let (nonce2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let request2 = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {other_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": [proof2] }
            })
            .to_string(),
        ))
        .unwrap();
    let response2 = app.clone().oneshot(request2).await.unwrap();
    assert_eq!(response2.status(), StatusCode::UNAUTHORIZED);
    db.close().await;
}
