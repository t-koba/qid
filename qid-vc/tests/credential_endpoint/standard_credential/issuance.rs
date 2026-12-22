use super::super::*;

#[tokio::test]
async fn credential_endpoint_issues_sd_jwt_for_authorized_scope() {
    let (app, state, user, db) = setup().await;
    let holder_key = generate_es256("holder").unwrap();
    let holder_thumbprint = qid_vc::holder_binding_from_jwk(&holder_key.public_jwk)
        .unwrap()
        .jwk_thumbprint;
    let nonce = "credential-nonce-1";
    let proof = credential_proof(&holder_key.private_pem, &holder_key.public_jwk, nonce);
    let (access_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["openid".to_string(), "qid_identity".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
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

    let credential_jwt = body["credential"].as_str().unwrap().to_string();
    let token_data = state.vc_issuer_signers["test"]
        .decode_signature_only(&credential_jwt)
        .unwrap();
    let vc = token_data.claims.extra.get("vc").unwrap();

    let credential_id = vc["status"]["credential_id"].as_str().unwrap().to_string();
    assert_eq!(body["format"], "qid_sd_jwt_vc");
    assert_eq!(vc["issuer"], "https://id.example.com");
    assert_eq!(vc["subject"], "vc-user");
    assert_eq!(vc["visible_claims"]["sub"], "vc-user");
    assert_eq!(vc["visible_claims"]["name"], "VC User");
    assert!(vc["visible_claims"]["email"].is_null());
    assert_eq!(vc["disclosures"][0]["claim_name"], "email");
    assert_eq!(vc["holder_binding"]["jwk_thumbprint"], holder_thumbprint);
    assert_eq!(
        vc["status"]["status_list_uri"],
        format!("https://id.example.com/vc/v1/status/{credential_id}")
    );

    let status_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/status/{credential_id}"))
        .body(Body::empty())
        .unwrap();
    let status_response = app.clone().oneshot(status_request).await.unwrap();
    assert_eq!(status_response.status(), StatusCode::OK);
    let status_bytes = status_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let status_body: serde_json::Value = serde_json::from_slice(&status_bytes).unwrap();
    assert_eq!(status_body["credential_id"], credential_id);
    assert_eq!(status_body["revoked"], false);
    assert!(status_body["expires_at"].as_u64().is_some());
    // The public lookup carries no subject identity or revocation details.
    assert!(status_body.get("subject").is_none());
    assert!(status_body.get("revocation_reason").is_none());
    assert!(status_body.get("revoked_at").is_none());

    let issued_at = vc["issued_at"].as_u64().unwrap();
    let proof = sign_es256_jwt_with_jwk_header(
        holder_key.private_pem.as_bytes(),
        &holder_key.public_jwk,
        "openid4vp-proof+jwt",
        &serde_json::json!({
            "iss": holder_thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-1",
            "iat": issued_at,
            "jti": "proof-1",
            "credential_id": credential_id,
            "cnf": { "jkt": holder_thumbprint }
        }),
    )
    .unwrap();
    let email_salt = body["disclosures"][0]["salt"].as_str().unwrap();
    let verify_body = serde_json::json!({
        "credential": body["credential"].clone(),
        "disclosed_claims": {
            "email": { "value": "vc@example.com", "salt": email_salt }
        },
        "required_claims": ["sub", "email"],
        "now_epoch_seconds": issued_at,
        "presentation_proof": { "jwt": proof },
        "expected_audience": "https://verifier.example",
        "nonce": "nonce-1"
    });
    let verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    let verify_response = app.clone().oneshot(verify_request).await.unwrap();
    assert_eq!(verify_response.status(), StatusCode::OK);
    let verify_bytes = verify_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let verify_result: serde_json::Value = serde_json::from_slice(&verify_bytes).unwrap();
    assert_eq!(verify_result["credential_id"], credential_id);
    assert_eq!(verify_result["verified_claims"]["email"], "vc@example.com");

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{credential_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "account_closed" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let revoke_bytes = revoke_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let revoke_body: serde_json::Value = serde_json::from_slice(&revoke_bytes).unwrap();
    assert_eq!(revoke_body["credential_id"], credential_id);
    assert_eq!(revoke_body["revoked"], true);
    assert_eq!(revoke_body["revocation_reason"], "account_closed");

    let revoked_verify_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/presentation/verify")
        .header("content-type", "application/json")
        .body(Body::from(verify_body.to_string()))
        .unwrap();
    let revoked_verify_response = app.clone().oneshot(revoked_verify_request).await.unwrap();
    assert_eq!(revoked_verify_response.status(), StatusCode::BAD_REQUEST);
    let revoked_verify_bytes = revoked_verify_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let revoked_verify_body: serde_json::Value =
        serde_json::from_slice(&revoked_verify_bytes).unwrap();
    assert_eq!(revoked_verify_body["error"], "invalid_request");
    db.close().await;
}

#[tokio::test]
async fn credential_endpoint_rejects_missing_scope() {
    let (app, state, user, db) = setup().await;
    let (access_token, _) = issue_access_token(
        &state,
        "https://id.example.com",
        &user,
        "vc-client",
        "test",
        &["openid".to_string()],
        TokenIssueClaims {
            authorization_code: None,
            access_token: None,
            access_expires_at: None,
            session_id: None,
            verified_claims: None,
            audience: Some(&vc_audiences()),
            resource: None,
            authorization_details: None,
            cnf: None,
            auth_time: None,
            acr: None,
            amr: None,
            nonce: None,
            act: None,
        },
        None,
        None,
    )
    .await
    .unwrap();

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_token");
    db.close().await;
}

#[tokio::test]
async fn credential_issuance_rejects_overflowing_lifetime() {
    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let holder = generate_es256("holder-overflow").unwrap();
    let proof = credential_proof(&holder.private_pem, &holder.public_jwk, "nonce-overflow");
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_sd_jwt",
                "claims": ["sub"],
                "lifetime_seconds": u64::MAX,
                "holder_jwk": holder.public_jwk,
                "proof": { "jwt": proof },
                "nonce": "nonce-overflow"
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}

#[tokio::test]
async fn credential_issuance_enforces_configured_lifetime_ceiling() {
    // The default ceiling (86400) is representable, so only the policy
    // ceiling can reject 86401; the boundary value itself must succeed.
    async fn issue_with_lifetime(
        app: Router,
        access_token: &str,
        holder_private_pem: &str,
        holder_jwk: &qid_crypto::Jwk,
        nonce: &str,
        lifetime_seconds: u64,
    ) -> StatusCode {
        let proof = credential_proof(holder_private_pem, holder_jwk, nonce);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": "qid_identity_sd_jwt",
                    "claims": ["sub"],
                    "lifetime_seconds": lifetime_seconds,
                    "holder_jwk": holder_jwk,
                    "proof": { "jwt": proof },
                    "nonce": nonce
                })
                .to_string(),
            ))
            .unwrap();
        app.oneshot(request).await.unwrap().status()
    }

    let (app, state, user, db) = setup().await;
    let access_token = issue_identity_access_token(&state, &user).await;
    let holder = generate_es256("holder-ceiling").unwrap();
    for (nonce, lifetime, expected) in [
        ("nonce-ceiling-ok", 86400, StatusCode::OK),
        ("nonce-ceiling-over", 86401, StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            issue_with_lifetime(
                app.clone(),
                &access_token,
                &holder.private_pem,
                &holder.public_jwk,
                nonce,
                lifetime,
            )
            .await,
            expected,
            "lifetime {lifetime} must map to {expected:?}"
        );
    }
    db.close().await;
}
