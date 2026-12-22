use super::super::*;

#[tokio::test]
async fn credential_revoke_requires_credential_owner() {
    let (app, state, user, db) = setup().await;
    let owner_token = issue_identity_access_token(&state, &user).await;
    let holder_key = generate_es256("revoke-owner-holder").unwrap();
    let nonce = "credential-revoke-nonce";
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {owner_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub"],
                "selectively_disclosed_claims": [],
                "lifetime_seconds": 900,
                "holder_jwk": holder_key.public_jwk,
                "proof": { "jwt": proof },
                "nonce": nonce
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let credential_jwt = body["credential"].as_str().unwrap();
    let token_data = state.vc_issuer_signers["test"]
        .decode_signature_only(credential_jwt)
        .unwrap();
    let credential_id = token_data.claims.extra["vc"]["status"]["credential_id"]
        .as_str()
        .unwrap()
        .to_string();

    let other = User {
        id: "other-user".to_string(),
        realm_id: "test".to_string(),
        email: Some("other@example.com".to_string()),
        email_verified: true,
        display_name: Some("Other User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    state.repo.create_user(&other).await.unwrap();
    let other_token = issue_identity_access_token(&state, &other).await;

    let revoke_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vc/v1/status/{credential_id}/revoke"))
                .header("authorization", format!("Bearer {other_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"owner_request"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::UNAUTHORIZED);
    let status = state
        .repo
        .get_vc_credential_status(&credential_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!status.revoked);

    let revoke_response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/vc/v1/status/{credential_id}/revoke"))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"owner_request"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    db.close().await;
}

#[tokio::test]
async fn credential_second_issuance_revokes_independently() {
    async fn issue_credential(
        app: Router,
        access_token: &str,
        holder: &qid_crypto::jwk::GeneratedKeyPair,
        nonce: &str,
        lifetime_seconds: u64,
    ) -> (String, String) {
        let proof = credential_proof(&holder.private_pem, &holder.public_jwk, nonce);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": "qid_identity_sd_jwt",
                    "claims": ["sub", "email", "name"],
                    "selectively_disclosed_claims": ["email"],
                    "lifetime_seconds": lifetime_seconds,
                    "holder_jwk": holder.public_jwk,
                    "proof": { "jwt": proof },
                    "nonce": nonce
                })
                .to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (
            body["credential"].as_str().unwrap().to_string(),
            body["disclosures"][0]["salt"].as_str().unwrap().to_string(),
        )
    }

    fn credential_id_of(state: &Arc<SharedState<SqlRepository>>, credential_jwt: &str) -> String {
        let token_data = state.vc_issuer_signers["test"]
            .decode_signature_only(credential_jwt)
            .unwrap();
        token_data.claims.extra.get("vc").unwrap()["status"]["credential_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let first_holder = generate_es256("holder-first").unwrap();
    let second_holder = generate_es256("holder-second").unwrap();
    let (first_jwt, _) = issue_credential(
        app.clone(),
        &access_token,
        &first_holder,
        "nonce-first",
        900,
    )
    .await;
    let (second_jwt, second_salt) = issue_credential(
        app.clone(),
        &access_token,
        &second_holder,
        "nonce-second",
        3600,
    )
    .await;
    let first_id = credential_id_of(&state, &first_jwt);
    let second_id = credential_id_of(&state, &second_jwt);
    assert_ne!(
        first_id, second_id,
        "separate issuances must not share an identifier"
    );

    // Revoking the first credential leaves the second verifiable.
    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{first_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "key_compromised" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let thumbprint = qid_vc::holder_binding_from_jwk(&second_holder.public_jwk)
        .unwrap()
        .jwk_thumbprint;
    let proof = sign_es256_jwt_with_jwk_header(
        second_holder.private_pem.as_bytes(),
        &second_holder.public_jwk,
        "openid4vp-proof+jwt",
        &serde_json::json!({
            "iss": thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-verify",
            "iat": util::now_seconds(),
            "jti": "proof-second",
            "credential_id": second_id,
            "cnf": { "jkt": thumbprint }
        }),
    )
    .unwrap();
    let verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential": second_jwt,
                "disclosed_claims": { "email": { "value": "vc@example.com", "salt": second_salt } },
                "required_claims": ["sub", "email"],
                "presentation_proof": { "jwt": proof },
                "expected_audience": "https://verifier.example",
                "nonce": "nonce-verify"
            })
            .to_string(),
        ))
        .unwrap();
    let verify_response = app.clone().oneshot(verify_request).await.unwrap();
    assert_eq!(verify_response.status(), StatusCode::OK);
    db.close().await;
}

#[tokio::test]
async fn credential_concurrent_issuances_use_distinct_revocable_identifiers() {
    use std::collections::HashSet;

    const PARALLEL_ISSUANCES: usize = 8;

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;

    // Same subject issued back-to-back (same second) with distinct holders and
    // alternating lifetimes, so a time/claim-derived identifier would collide.
    let mut handles = Vec::with_capacity(PARALLEL_ISSUANCES);
    for index in 0..PARALLEL_ISSUANCES {
        let app = app.clone();
        let access_token = access_token.clone();
        let holder = generate_es256(format!("holder-concurrent-{index}")).unwrap();
        let lifetime_seconds = if index % 2 == 0 { 900 } else { 3600 };
        let nonce = format!("nonce-concurrent-{index}");
        handles.push(tokio::spawn(async move {
            let proof = credential_proof(&holder.private_pem, &holder.public_jwk, &nonce);
            let request = Request::builder()
                .method(Method::POST)
                .uri("/vc/v1/credential")
                .header("authorization", format!("Bearer {access_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "credential_configuration_id": "qid_identity_sd_jwt",
                        "claims": ["sub", "email"],
                        "selectively_disclosed_claims": [],
                        "lifetime_seconds": lifetime_seconds,
                        "holder_jwk": holder.public_jwk,
                        "proof": { "jwt": proof },
                        "nonce": nonce
                    })
                    .to_string(),
                ))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            body["credential"].as_str().unwrap().to_string()
        }));
    }

    let mut credential_jwts = Vec::with_capacity(PARALLEL_ISSUANCES);
    for handle in handles {
        credential_jwts.push(handle.await.unwrap());
    }

    let mut credential_ids = Vec::with_capacity(PARALLEL_ISSUANCES);
    for credential_jwt in &credential_jwts {
        let token_data = state.vc_issuer_signers["test"]
            .decode_signature_only(credential_jwt)
            .unwrap();
        credential_ids.push(
            token_data.claims.extra["vc"]["status"]["credential_id"]
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    assert_eq!(
        credential_ids.iter().collect::<HashSet<_>>().len(),
        PARALLEL_ISSUANCES,
        "concurrent issuances must not share an identifier"
    );
    for credential_id in &credential_ids {
        let stored = state
            .repo
            .get_vc_credential_status(credential_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!stored.revoked);
    }
    db.close().await;
}
