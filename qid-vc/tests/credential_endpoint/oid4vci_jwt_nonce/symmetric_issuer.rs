use super::super::*;

#[tokio::test]
async fn oid4vci_jwt_vc_json_hidden_with_symmetric_issuer() {
    // The default test realm uses a symmetric (`HS256`) VC issuer signer:
    // the standard configuration must stay hidden and issuance must fail
    // closed, while the private configuration keeps working unchanged.
    let (app, state, user, db) = setup().await;
    assert_eq!(
        state.vc_issuer_signers["test"].algorithm(),
        "HS256",
        "this fixture must keep the symmetric issuer signer"
    );

    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert!(
        metadata["credential_configurations_supported"]
            .get("qid_identity_jwt_vc_json")
            .is_none(),
        "symmetric issuer must not advertise jwt_vc_json"
    );
    assert_eq!(
        metadata["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc",
        "private configuration stays advertised"
    );

    // A standard request against the symmetric issuer fails closed even with
    // an otherwise valid holder proof (stripped JWK, Appendix F style).
    let holder = generate_es256("symmetric-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token = issue_identity_access_token(&state, &user).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_jwt_vc_json",
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_request");
    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_hidden_with_symmetric_issuer() {
    let (app, _state, _user, db) = setup().await;
    assert_eq!(
        _state.vc_issuer_signers["test"].algorithm(),
        "HS256",
        "this fixture must keep the symmetric issuer signer"
    );
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata_bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata_bytes).unwrap();
    assert!(
        metadata.get("nonce_endpoint").is_none(),
        "symmetric issuer must not advertise a nonce endpoint"
    );
    let nonce_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let nonce_response = app.clone().oneshot(nonce_request).await.unwrap();
    assert_eq!(nonce_response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}
