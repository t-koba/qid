use super::super::*;

#[tokio::test]
async fn oid4vci_jwt_vc_json_requires_fresh_single_use_nonce() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("replay-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let standard_id = "qid_identity_jwt_vc_json";

    async fn credential_with_proof(
        app: &Router,
        access_token: &str,
        standard_id: &str,
        proof: &str,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": standard_id,
                    "proofs": { "jwt": [proof] }
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, body)
    }

    // Missing proof nonce fails closed before any credential is stored.
    let missing_nonce_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token = issue_identity_access_token(&state, &user).await;
    let (status, body) =
        credential_with_proof(&app, &token, standard_id, &missing_nonce_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // Unknown (never-issued) nonce fails closed.
    let unknown_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": "never-issued-nonce-value",
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let (status, body) = credential_with_proof(&app, &token, standard_id, &unknown_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // First use of a fresh nonce succeeds and returns a standard credential.
    let (fresh_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let good_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": fresh_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token2 = issue_identity_access_token(&state, &user).await;
    let (status, body) = credential_with_proof(&app, &token2, standard_id, &good_proof).await;
    assert_eq!(status, StatusCode::OK);
    let credential_jwt = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let payload_part = credential_jwt.split('.').nth(1).unwrap();
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(payload_part).expect("credential must decode");
    let status_id = payload["vc"]["credentialStatus"]["id"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Atomic one-time replay: the exact same proof (same nonce) fails, and no
    // second credential is returned. A fresh access token proves the nonce,
    // not the token, is what blocks the replay.
    let replay_token = issue_identity_access_token(&state, &user).await;
    let (status, body) = credential_with_proof(&app, &replay_token, standard_id, &good_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body.get("credentials").is_none(),
        "replay must not issue a second credential"
    );
    let stored = state
        .repo
        .get_vc_credential_status(&status_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.revoked, "original credential record must remain");

    // A fresh nonce still works after a replay: the block is per-nonce.
    let (fresh2, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let good_proof2 = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": fresh2,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token3 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token3, standard_id, &good_proof2).await;
    assert_eq!(status, StatusCode::OK);

    // Failed validation does not burn the nonce: a proof with the wrong
    // audience fails, then the same nonce with the correct audience succeeds.
    let (retry_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let wrong_aud_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://wrong.example.com",
            "iat": util::now_seconds(),
            "nonce": retry_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token4 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token4, standard_id, &wrong_aud_proof).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let retry_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": retry_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token5 = issue_identity_access_token(&state, &user).await;
    let (status, _) = credential_with_proof(&app, &token5, standard_id, &retry_proof).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a validation failure must not consume the nonce"
    );

    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_expiry_and_concurrent_replay_fail_closed() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("expiry-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let standard_id = "qid_identity_jwt_vc_json";

    // Expiry without sleeping: backdate the cached issue time past the TTL.
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let key = qid_vc::oid4vci_nonce_key("test", &nonce);
    let expired_issued_at = util::now_seconds()
        .saturating_sub(qid_vc::OID4VCI_NONCE_TTL_SECONDS + 1)
        .to_string()
        .into_bytes();
    state
        .shared_cache
        .set(&key, expired_issued_at, qid_vc::OID4VCI_NONCE_TTL_SECONDS)
        .unwrap();
    let expired_proof = sign_standard_proof_with_header_jwk(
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
    let token = issue_identity_access_token(&state, &user).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [expired_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Concurrent replay: two simultaneous uses of one nonce yield exactly one success.
    let (shared_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let shared_proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": shared_nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let token_a = issue_identity_access_token(&state, &user).await;
    let token_b = issue_identity_access_token(&state, &user).await;
    let send = |token: String, proof: String| {
        let app = app.clone();
        async move {
            let request = Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/credential")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "credential_configuration_id": standard_id,
                        "proofs": { "jwt": [proof] }
                    })
                    .to_string(),
                ))
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    let (first, second) = tokio::join!(
        send(token_a, shared_proof.clone()),
        send(token_b, shared_proof.clone())
    );
    let mut outcomes = vec![first, second];
    outcomes.sort_by_key(|status| status.as_u16());
    assert_eq!(
        outcomes,
        vec![StatusCode::OK, StatusCode::BAD_REQUEST],
        "atomic take must allow exactly one concurrent use"
    );
    db.close().await;
}
