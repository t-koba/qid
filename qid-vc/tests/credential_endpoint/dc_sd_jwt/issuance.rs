use super::super::*;

#[tokio::test]
async fn dc_sd_jwt_issues_compact_credential_with_disclosures_and_status() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-sd-jwt-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let expected_x = holder.public_jwk.x.clone().unwrap();
    let config_id = "qid_identity_dc_sd_jwt";
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": config_id,
                "proofs": { "jwt": [proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body.get("format").is_none());
    let compact = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        compact.ends_with('~'),
        "compact must retain the final separator"
    );
    assert!(!compact.contains("..~"), "no empty disclosure segment");
    let parts: Vec<&str> = compact.split('~').collect();
    assert!(parts.last().unwrap().is_empty());
    let disclosures = &parts[1..parts.len() - 1];
    assert!(!disclosures.is_empty());
    let issuer_jwt = parts[0];
    assert_eq!(issuer_jwt.split('.').count(), 3);
    let header: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').next().unwrap()).unwrap();
    assert_eq!(header["typ"], "dc+sd-jwt");
    assert_eq!(header["alg"], "ES256");
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').nth(1).unwrap()).unwrap();
    assert_eq!(payload["iss"], "https://id.example.com");
    assert!(
        payload.get("sub").is_none(),
        "sub must be disclosed, not clear"
    );
    assert_eq!(
        payload["status"]["status_list"]["idx"],
        serde_json::json!(0),
        "first credential for the issuer takes status list index 0"
    );
    assert_eq!(
        payload["status"]["status_list"]["uri"],
        "https://id.example.com/vc/v1/status-list/test"
    );
    assert_eq!(
        payload["vct"],
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(payload["_sd_alg"], "sha-256");
    assert_eq!(payload["cnf"]["jwk"]["x"], expected_x);
    assert_eq!(payload["cnf"]["jwk"]["kty"], "EC");
    let sd_digests = payload["_sd"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(sd_digests.len(), disclosures.len());
    let mut seen_salts = std::collections::HashSet::new();
    let mut opened = std::collections::BTreeMap::new();
    for disclosure in disclosures {
        let digest = qid_core::util::sha256_base64url(disclosure.as_bytes());
        assert!(
            sd_digests.contains(&digest),
            "disclosure must open its digest"
        );
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        let triple = parsed.as_array().unwrap();
        assert_eq!(triple.len(), 3);
        let salt = triple[0].as_str().unwrap().to_string();
        assert!(seen_salts.insert(salt.clone()), "salts must be unique");
        // 128-bit salts are 16 bytes base64url-encoded without padding.
        let salt_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            salt.as_bytes(),
        )
        .unwrap();
        assert_eq!(salt_bytes.len(), 16);
        let name = triple[1].as_str().unwrap().to_string();
        opened.insert(name, triple[2].clone());
    }
    assert_eq!(opened["sub"], serde_json::json!("vc-user"));
    assert_eq!(
        opened.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(opened.get("name"), Some(&serde_json::json!("VC User")));
    assert!(!opened.contains_key("iss"));
    assert!(!opened.contains_key("cnf"));
    assert!(!opened.contains_key("vct"));
    let qid_status = &payload["qid_status"];
    let status_id = qid_status["credential_id"].as_str().unwrap().to_string();
    assert!(!status_id.is_empty());
    // qid custom pointer is status_endpoint, never a Token Status List member.
    assert!(
        qid_status.get("status_list_uri").is_none(),
        "must not imply Token Status List"
    );
    assert_eq!(
        qid_status["status_endpoint"],
        format!("https://id.example.com/vc/v1/status/{status_id}")
    );
    let status_request = Request::builder()
        .method(Method::GET)
        .uri(format!("/vc/v1/status/{status_id}"))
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
    assert_eq!(status_body["credential_id"], status_id);
    assert_eq!(status_body["revoked"], false);
    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_request_includes_all_available_identity_claims() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-claims-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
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
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = body["credentials"][0]["credential"].as_str().unwrap();
    let parts: Vec<&str> = compact.split('~').collect();
    let mut opened = std::collections::BTreeMap::new();
    for disclosure in &parts[1..parts.len() - 1] {
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            disclosure.as_bytes(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
        opened.insert(parsed[1].as_str().unwrap().to_string(), parsed[2].clone());
    }
    // Each available supported claim is present without a request claims member.
    assert_eq!(opened["sub"], serde_json::json!("vc-user"));
    assert_eq!(
        opened.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(opened.get("name"), Some(&serde_json::json!("VC User")));
    db.close().await;
}

#[tokio::test]
async fn dc_sd_jwt_status_persists_before_signing_with_token_status_list_pointer() {
    let (app, state, user, db) = setup_es256_issuer_app().await;
    let holder = generate_es256("dc-persist-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    let proof = sign_standard_proof_with_header_jwk(
        &holder.private_pem,
        stripped_jwk,
        None,
        &serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "nonce": nonce,
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    );
    let access_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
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
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let compact = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let issuer_jwt = compact.split('~').next().unwrap();
    let payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(issuer_jwt.split('.').nth(1).unwrap()).unwrap();
    let status_id = payload["qid_status"]["credential_id"].as_str().unwrap();
    let status_endpoint = payload["qid_status"]["status_endpoint"].as_str().unwrap();
    // Persisted record matches the signed JWT pointer.
    let record = state
        .repo
        .get_vc_credential_status(status_id)
        .await
        .unwrap()
        .expect("dc status persisted after signing");
    assert_eq!(record.subject, user.id);
    // The record is stored before signing so the payload can carry the
    // assigned Token Status List index, which must match the record.
    let idx = payload["status"]["status_list"]["idx"].as_u64().unwrap();
    assert_eq!(record.status_list_index, Some(idx));
    assert!(
        payload["status"]["status_list"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("/vc/v1/status-list/test")
    );
    assert_eq!(
        format!("https://id.example.com/vc/v1/status/{status_id}"),
        status_endpoint
    );
    assert_eq!(record.status_list_uri, status_endpoint);
    assert_eq!(record.issued_at, payload["iat"].as_u64().unwrap());
    assert_eq!(record.expires_at, payload["exp"].as_u64().unwrap());

    // A replayed proof fails before any new status record could be stored.
    let replay_token =
        issue_access_token_with_scopes(&state, &user, &["qid_identity".to_string()]).await;
    let replay_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {replay_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_dc_sd_jwt",
                "proofs": { "jwt": ["invalid"] }
            })
            .to_string(),
        ))
        .unwrap();
    let replay_response = app.clone().oneshot(replay_request).await.unwrap();
    assert_eq!(replay_response.status(), StatusCode::BAD_REQUEST);
    db.close().await;
}
