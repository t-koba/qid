use super::*;

#[test]
fn dc_sd_jwt_format_serializes_with_plus() {
    let format = qid_vc::CredentialFormat::DcSdJwt;
    let value = serde_json::to_value(&format).unwrap();
    assert_eq!(value, serde_json::json!("dc+sd-jwt"));
    let decoded: qid_vc::CredentialFormat = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, qid_vc::CredentialFormat::DcSdJwt);
}

#[tokio::test]
async fn dc_sd_jwt_metadata_and_type_document_share_stable_vct() {
    let (app, _, _, db) = setup_es256_issuer_app().await;
    let metadata_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let metadata_response = app.clone().oneshot(metadata_request).await.unwrap();
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let bytes = metadata_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let metadata: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let config_id = "qid_identity_dc_sd_jwt";
    let config = &metadata["credential_configurations_supported"][config_id];
    assert!(config.is_object(), "dc+sd-jwt config must be advertised");
    assert_eq!(config["format"], "dc+sd-jwt");
    assert_eq!(config["scope"], "qid_identity");
    assert_eq!(
        config["cryptographic_binding_methods_supported"],
        serde_json::json!(["jwk"])
    );
    let signing = config["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let proof_algs = config["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect::<Vec<_>>();
    for expected in ["ES256", "EdDSA", "RS256"] {
        assert!(proof_algs.contains(&expected));
    }
    let vct = config["vct"].as_str().expect("vct must be advertised");
    assert_eq!(vct, "https://id.example.com/vc/v1/types/qid_identity/v1");
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com"));
    assert_eq!(vct, qid_vc::dc_sd_jwt_vct("https://id.example.com/"));
    // OID4VCI: config-top-level vct only; credential_metadata carries claim
    // path/display(name/locale) with no nested vct and no draft sd.
    let credential_metadata = &config["credential_metadata"];
    assert!(
        credential_metadata.get("vct").is_none(),
        "credential_metadata must not nest vct"
    );
    for claim in credential_metadata["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("mandatory").is_some());
        assert!(
            claim.get("sd").is_none(),
            "OID4VCI credential_metadata must not carry draft sd"
        );
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("name").is_some());
            assert!(display.get("label").is_none());
        }
    }
    let paths = credential_metadata["claims"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"][0].as_str().map(str::to_string))
        .collect::<Vec<_>>();
    for expected in ["sub", "email", "name", "qid_status"] {
        assert!(paths.contains(&expected.to_string()), "missing {expected}");
    }
    // Type Metadata document shares the same stable vct.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(type_response.status(), StatusCode::OK);
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_doc: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_doc["vct"], vct);
        assert_eq!(type_doc["name"], "Qid Identity");
        assert!(type_doc.get("description").is_some());
        // Draft-28: claim display uses label/locale, never name.
        for claim in type_doc["claims"].as_array().unwrap() {
            assert!(claim.get("path").is_some());
            assert!(claim.get("sd").is_some());
            assert!(claim.get("mandatory").is_some());
            for display in claim["display"].as_array().unwrap() {
                assert!(display.get("label").is_some());
                assert!(display.get("name").is_none());
            }
        }
        let type_paths = type_doc["claims"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["path"][0].as_str().map(str::to_string))
            .collect::<Vec<_>>();
        assert_eq!(type_paths, paths);
        let by_path = |name: &str| {
            type_doc["claims"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["path"][0] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(by_path("sub")["sd"], "always");
        assert_eq!(by_path("sub")["mandatory"], true);
        assert_eq!(by_path("email")["sd"], "always");
        assert_eq!(by_path("email")["mandatory"], false);
        assert_eq!(by_path("name")["sd"], "always");
        assert_eq!(by_path("name")["mandatory"], false);
        assert_eq!(by_path("qid_status")["sd"], "never");
    }
    // Symmetric issuers must hide the opt-in config while keeping the private one.
    let (sym_app, sym_state, _, sym_db) = setup().await;
    assert_eq!(sym_state.vc_issuer_signers["test"].algorithm(), "HS256");
    let sym_request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-credential-issuer")
        .body(Body::empty())
        .unwrap();
    let sym_response = sym_app.oneshot(sym_request).await.unwrap();
    assert_eq!(sym_response.status(), StatusCode::OK);
    let sym_bytes = sym_response.into_body().collect().await.unwrap().to_bytes();
    let sym_metadata: serde_json::Value = serde_json::from_slice(&sym_bytes).unwrap();
    assert!(
        sym_metadata["credential_configurations_supported"]
            .get(config_id)
            .is_none()
    );
    assert_eq!(
        sym_metadata["credential_configurations_supported"]["qid_identity_sd_jwt"]["format"],
        "qid_sd_jwt_vc"
    );
    db.close().await;
    sym_db.close().await;
}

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

#[test]
fn dc_sd_jwt_configuration_uses_no_example_vct() {
    let canonical = qid_vc::dc_sd_jwt_configuration("https://id.example.com", "ES256");
    let serialized = serde_json::to_string(&canonical).unwrap();
    assert!(!serialized.contains("example.com/vc") || serialized.contains("id.example.com/vc"));
    // The canonical builder derives vct from the deployment base URL.
    assert_eq!(
        canonical.vct.as_deref().unwrap(),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    let default = qid_vc::default_credential_configurations();
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("https://example.com"),
        "default helpers must not embed fake example VCTs"
    );
}

#[tokio::test]
async fn dc_sd_jwt_validates_with_independent_identity_kit_parser() {
    use identity_kit::jose::{DefaultVerifier, Jwk as IdentityJwk};
    use identity_kit::resolver::{KeyReference, KeyResolutionError, KeyResolver, KeyRole};
    use identity_kit::sd_jwt_vc::{
        SdJwt, SdJwtCredentialValidator, SdJwtValidationOptions, SdJwtVc, TYP,
    };
    use identity_kit::vc::validation::StatusPolicy;

    struct StaticIssuerResolver {
        issuer: String,
        kid: String,
        key: IdentityJwk,
    }

    #[async_trait::async_trait]
    impl KeyResolver for StaticIssuerResolver {
        async fn resolve_key(
            &self,
            key: &KeyReference,
            _role: KeyRole,
        ) -> Result<IdentityJwk, KeyResolutionError> {
            match key {
                KeyReference::Jwks { issuer, kid }
                    if issuer.as_str().trim_end_matches('/')
                        == self.issuer.trim_end_matches('/')
                        && kid == &self.kid =>
                {
                    Ok(self.key.clone())
                }
                _ => Err(KeyResolutionError::unsupported(key)),
            }
        }
    }

    let (app, state, user, db) = setup_es256_issuer_app().await;
    let issuer_jwk_value = state.jwks["keys"][0].clone();
    let issuer_kid = issuer_jwk_value["kid"].as_str().unwrap().to_string();
    let issuer_ik: IdentityJwk =
        serde_json::from_value(issuer_jwk_value).expect("issuer JWK must parse with identity-kit");

    let holder = generate_es256("dc-sd-jwt-identity-kit-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    let expected_vct = qid_vc::dc_sd_jwt_vct("https://id.example.com");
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

    // Compact profile: trailing `~`, no empty disclosure, no key binding at issuance.
    assert!(
        compact.ends_with('~'),
        "compact must retain the final separator"
    );
    assert!(!compact.contains("..~"), "no empty disclosure segment");
    let raw_parts: Vec<&str> = compact.split('~').collect();
    assert!(raw_parts.last().unwrap().is_empty());
    assert!(raw_parts.len() > 2, "credential must carry disclosures");

    // Independent SD-JWT parsing (RFC 9901 §7.1 steps 3-5) and VC typing.
    let sd_jwt = SdJwt::parse(&compact).expect("compact must parse as SD-JWT");
    assert!(
        sd_jwt.key_binding_jwt().is_none(),
        "issuance carries no key binding JWT"
    );
    assert!(!sd_jwt.disclosures().is_empty());
    let credential = SdJwtVc::from_sd_jwt(sd_jwt.clone()).expect("must parse as SD-JWT VC");
    assert_eq!(credential.header().typ.as_deref(), Some(TYP));
    assert_eq!(credential.header().typ.as_deref(), Some("dc+sd-jwt"));

    // Type/profile and issuer.
    assert_eq!(credential.claims().vct, expected_vct);
    assert_eq!(
        credential.claims().iss.as_deref(),
        Some("https://id.example.com")
    );

    // Selectively disclosed identity claims reconstructed from digests.
    assert_eq!(
        credential.claims().sub.as_deref(),
        Some("vc-user"),
        "sub must be disclosed, not clear"
    );
    assert_eq!(
        credential.claims().claims.get("email"),
        Some(&serde_json::json!("vc@example.com"))
    );
    assert_eq!(
        credential.claims().claims.get("name"),
        Some(&serde_json::json!("VC User"))
    );
    let raw_issuer_jwt = compact.split('~').next().unwrap();
    let raw_issuer_payload =
        qid_core::jwt::decode_jwt_json_part(raw_issuer_jwt.split('.').nth(1).unwrap())
            .expect("issuer payload must decode");
    assert!(
        raw_issuer_payload.get("sub").is_none(),
        "issuer JWT must not carry sub in the clear"
    );

    // Holder binding: `cnf.jwk` is the holder's public key.
    let holder_ik: IdentityJwk = serde_json::from_value(
        serde_json::to_value(&holder.public_jwk).expect("holder JWK must serialize"),
    )
    .expect("holder JWK must parse with identity-kit");
    let cnf_key = credential
        .holder_key()
        .expect("cnf.jwk holder key must be present");
    assert_eq!(
        cnf_key.thumbprint_sha256().expect("cnf thumbprint"),
        holder_ik.thumbprint_sha256().expect("holder thumbprint"),
        "cnf.jwk must be the holder key"
    );

    // qid status pointer stays addressable and is never a Token Status List member.
    let qid_status = credential.payload()["qid_status"].clone();
    let status_id = qid_status["credential_id"].as_str().unwrap().to_string();
    assert!(!status_id.is_empty());
    assert_eq!(
        qid_status["status_endpoint"],
        serde_json::json!(format!("https://id.example.com/vc/v1/status/{status_id}"))
    );

    // Strongest practical validation: independent parser plus signature, time,
    // and issuer-binding checks over an explicit trusted issuer key.
    let resolver = StaticIssuerResolver {
        issuer: "https://id.example.com".to_string(),
        kid: issuer_kid,
        key: issuer_ik.clone(),
    };
    let validator = SdJwtCredentialValidator::new(resolver, DefaultVerifier);
    let options = SdJwtValidationOptions::new().with_status(StatusPolicy::SkipAll);
    let validated = validator
        .validate(&sd_jwt, &options)
        .await
        .expect("identity-kit validator must accept the issued credential");
    assert_eq!(validated.credential.claims().vct, expected_vct);

    // Direct JWS verification with the explicit issuer public key also holds.
    let decoded = sd_jwt.jwt().decode().expect("issuer JWT must decode");
    decoded
        .verify(&DefaultVerifier, &issuer_ik)
        .expect("issuer signature must verify against the explicit key");

    // Tampering is rejected: flipping one signature character breaks validation.
    let signature_start = raw_issuer_jwt.rfind('.').unwrap() + 1;
    let first_signature_char = &compact[signature_start..signature_start + 1];
    let replacement = if first_signature_char == "A" {
        "B"
    } else {
        "A"
    };
    let mut tampered = compact.clone();
    tampered.replace_range(signature_start..signature_start + 1, replacement);
    let tampered_sd = SdJwt::parse(&tampered).expect("tampered form must still parse");
    let tampered_resolver = StaticIssuerResolver {
        issuer: "https://id.example.com".to_string(),
        kid: state.jwks["keys"][0]["kid"].as_str().unwrap().to_string(),
        key: issuer_ik,
    };
    let tampered_validator = SdJwtCredentialValidator::new(tampered_resolver, DefaultVerifier);
    assert!(
        tampered_validator
            .validate(&tampered_sd, &options)
            .await
            .is_err(),
        "tampered signature must not validate"
    );

    db.close().await;
}

#[tokio::test]
async fn http_base_hides_dc_sd_jwt_routes_but_keeps_other_formats() {
    const HTTP_BASE: &str = "http://id.example.com:8080";
    // Start from the ES256 issuer app, then set only the public base to http.
    let (app, state, user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut.plan.public_base_url = HTTP_BASE.to_string();
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    // OID4VCI issuer metadata still advertises the standard and private
    // formats, but hides the opt-in dc+sd-jwt configuration on an http base.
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
    let supported = &metadata["credential_configurations_supported"];
    assert!(
        supported.get("qid_identity_dc_sd_jwt").is_none(),
        "http base must not advertise dc+sd-jwt"
    );
    let jwt_vc_json = &supported["qid_identity_jwt_vc_json"];
    assert!(jwt_vc_json.is_object(), "http base retains jwt_vc_json");
    assert_eq!(jwt_vc_json["format"], "jwt_vc_json");
    let signing = jwt_vc_json["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing, vec!["ES256"]);
    let private = &supported["qid_identity_sd_jwt"];
    assert!(private.is_object(), "http base retains private format");
    assert_eq!(private["format"], "qid_sd_jwt_vc");
    // No advertised configuration carries the http Type Metadata URL as a vct;
    // the http base itself remains in operational endpoints (credential,
    // jwks, nonce) and is not treated as a leak.
    assert!(
        !serde_json::to_string(supported)
            .unwrap()
            .contains(&format!("{HTTP_BASE}/vc/v1/types/qid_identity/v1")),
        "http base must not advertise an http vct"
    );

    // Type Metadata is hidden with a sanitized 404, not a 400
    // malformed-client-request, and never reveals the configured base URL.
    for uri in [
        "/vc/v1/types/qid_identity/v1",
        "/vc/v1/types/qid_identity/v1/",
    ] {
        let type_request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let type_response = app.clone().oneshot(type_request).await.unwrap();
        assert_eq!(
            type_response.status(),
            StatusCode::NOT_FOUND,
            "http base must hide Type Metadata with 404 for {uri}"
        );
        let type_bytes = type_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let type_body: serde_json::Value = serde_json::from_slice(&type_bytes).unwrap();
        assert_eq!(type_body["error"], "invalid_request");
        let raw = serde_json::to_string(&type_body).unwrap();
        assert!(
            !raw.contains(HTTP_BASE),
            "Type Metadata 404 must stay sanitized for {uri}"
        );
        assert!(
            !raw.contains("id.example.com:8080"),
            "Type Metadata 404 must not leak host and port for {uri}"
        );
    }

    // A syntactically valid dc+sd-jwt credential request is rejected before
    // credentials are minted, with a sanitized error that hides the base URL.
    let holder = generate_es256("http-base-dc-sd-jwt-holder").unwrap();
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
    let dc_request = Request::builder()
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
    let dc_response = app.clone().oneshot(dc_request).await.unwrap();
    assert_eq!(
        dc_response.status(),
        StatusCode::BAD_REQUEST,
        "http base must reject dc+sd-jwt issuance"
    );
    let dc_bytes = dc_response.into_body().collect().await.unwrap().to_bytes();
    let dc_body: serde_json::Value = serde_json::from_slice(&dc_bytes).unwrap();
    assert_eq!(dc_body["error"], "invalid_request");
    let dc_raw = serde_json::to_string(&dc_body).unwrap();
    assert!(
        !dc_raw.contains(HTTP_BASE),
        "dc+sd-jwt rejection must stay sanitized"
    );
    assert!(
        !dc_raw.contains("id.example.com:8080"),
        "dc+sd-jwt rejection must not leak host and port"
    );

    // The gate must not disable other formats: jwt_vc_json still issues on
    // the same http base with a fresh nonce.
    let jwt_holder = generate_es256("http-base-jwt-vc-json-holder").unwrap();
    let jwt_stripped = stripped_public_jwk(&jwt_holder.public_jwk);
    let jwt_proof = sign_proof_with_fresh_nonce(
        &app,
        &jwt_holder.private_pem,
        jwt_stripped,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let jwt_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": "qid_identity_jwt_vc_json",
                "proofs": { "jwt": [jwt_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let jwt_response = app.clone().oneshot(jwt_request).await.unwrap();
    assert_eq!(
        jwt_response.status(),
        StatusCode::OK,
        "http base must keep jwt_vc_json issuance working"
    );
    let jwt_bytes = jwt_response.into_body().collect().await.unwrap().to_bytes();
    let jwt_body: serde_json::Value = serde_json::from_slice(&jwt_bytes).unwrap();
    assert!(
        jwt_body["credentials"][0]["credential"].as_str().is_some(),
        "jwt_vc_json credential must be minted on http base"
    );

    db.close().await;
}
