use super::super::*;

#[tokio::test]
async fn oid4vci_jwt_vc_json_wallet_issues_verifies_and_revokes() {
    let (app, state, user, db) = setup().await;
    drop(app);
    // The standard credential is publicly verifiable, so the realm issuer
    // must be asymmetric. Use a true ES256 issuer key and publish its public
    // JWK through the in-process JWKS backing the advertised `jwks_uri`.
    let issuer_key = generate_es256("vc-test").unwrap();
    let issuer_signer =
        Arc::new(LocalSigner::from_ec_pem("vc-test", issuer_key.private_pem.as_bytes()).unwrap());
    let mut state_mut = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state_mut
        .vc_issuer_signers
        .insert("test".into(), issuer_signer);
    state_mut.plan.realms[0].vc_max_credential_lifetime_seconds = 1800;
    state_mut.jwks = serde_json::json!({ "keys": [issuer_key.public_jwk] });
    let state = Arc::new(state_mut);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    // Wallet reads issuer metadata and selects the standard configuration.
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
    assert_eq!(metadata["credential_issuer"], "https://id.example.com");
    let standard_id = "qid_identity_jwt_vc_json";
    let standard = &metadata["credential_configurations_supported"][standard_id];
    assert_eq!(standard["format"], "jwt_vc_json");
    let standard_scope = standard["scope"].as_str().expect("advertised scope");
    assert_eq!(standard_scope, "qid_identity");
    let types = standard["credential_definition"]["type"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(types.contains(&"VerifiableCredential"));
    assert!(types.contains(&"QidIdentityCredential"));
    let proof_algs = standard["proof_types_supported"]["jwt"]["proof_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(proof_algs.contains(&"ES256"));
    // The advertised credential alg follows the realm's actual asymmetric
    // issuer signer: exactly the current alg, never a broader static list.
    let signing_algs = standard["credential_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert_eq!(signing_algs, vec!["ES256"]);
    assert_eq!(
        metadata["jwks_uri"],
        serde_json::json!(format!("https://id.example.com{}", state.paths.jwks))
    );
    assert_eq!(
        metadata["nonce_endpoint"],
        serde_json::json!("https://id.example.com/vc/v1/nonce"),
        "jwt_vc_json issuers must advertise a stable per-issuer nonce endpoint"
    );
    // The standard configuration uses format-appropriate names only.
    assert!(standard.get("claim_names").is_none());
    // The private configuration is still advertised unchanged.
    let private = &metadata["credential_configurations_supported"]["qid_identity_sd_jwt"];
    assert_eq!(private["format"], "qid_sd_jwt_vc");
    assert_eq!(private["scope"], "openid qid_identity");

    // Wallet builds a standard proof from the advertised issuer. The public
    // JWK omits the optional `kid` and `alg` members as in OID4VCI Appendix F.
    let holder = generate_es256("jwt-vc-json-holder").unwrap();
    let stripped_jwk = stripped_public_jwk(&holder.public_jwk);
    assert!(stripped_jwk.get("kid").is_none());
    assert!(stripped_jwk.get("alg").is_none());
    let expected_thumbprint = qid_crypto::jwk::jwk_thumbprint(&holder.public_jwk).unwrap();
    let proof_payload = serde_json::json!({
        "iss": "vc-client",
        "aud": "https://id.example.com",
        "iat": util::now_seconds(),
        "jti": format!("proof-{}", ulid::Ulid::new()),
    });
    let proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        proof_payload,
    )
    .await;
    let access_token =
        issue_access_token_with_scopes(&state, &user, &[standard_scope.to_string()]).await;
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
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("cache-control").unwrap(),
        "no-store",
        "credential responses must not be cached"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Standard envelope only; the private envelope is untouched for qid_sd_jwt_vc.
    assert!(body.get("format").is_none());
    assert!(body.get("credential").is_none());
    assert!(body.get("disclosures").is_none());
    let credential_jwt = body["credentials"][0]["credential"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(credential_jwt.split('.').count(), 3);
    assert_eq!(body["credentials"].as_array().unwrap().len(), 1);

    // Verifier fetches the advertised `jwks_uri` through the in-process
    // server, selects by credential header `kid`, and verifies with a public
    // key, never the issuer private signer.
    let jwks_path = url::Url::parse(metadata["jwks_uri"].as_str().unwrap())
        .unwrap()
        .path()
        .to_string();
    let jwks_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(jwks_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(jwks_response.status(), StatusCode::OK);
    let jwks_bytes = jwks_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let jwks: serde_json::Value = serde_json::from_slice(&jwks_bytes).unwrap();
    let jwks_keys = jwks
        .get("keys")
        .and_then(|keys| keys.as_array())
        .expect("issuer JWKS must expose keys");
    let credential_header_part = credential_jwt
        .split('.')
        .next()
        .expect("credential JWT must have a header");
    let credential_header: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(credential_header_part)
            .expect("credential header must decode");
    assert_eq!(credential_header["alg"].as_str(), Some("ES256"));
    let credential_kid = credential_header["kid"]
        .as_str()
        .expect("issuer JWT must carry kid");
    let issuer_jwk_value = jwks_keys
        .iter()
        .find(|key| key.get("kid").and_then(|kid| kid.as_str()) == Some(credential_kid))
        .expect("issuer kid must resolve in the advertised JWKS");
    let issuer_jwk: qid_crypto::Jwk =
        serde_json::from_value(issuer_jwk_value.clone()).expect("issuer JWK must decode");
    qid_crypto::jwt::verify_jwt_signature_with_jwk(&credential_jwt, &issuer_jwk, "ES256")
        .expect("issuer signature must verify against the JWKS");
    // Parse claims independently of the issuer private signer and assert the
    // W3C structure without qid's private model.
    let credential_payload_part = credential_jwt
        .split('.')
        .nth(1)
        .expect("credential JWT must have claims");
    let credential_payload: serde_json::Value =
        qid_core::jwt::decode_jwt_json_part(credential_payload_part)
            .expect("credential claims must decode");
    assert_eq!(credential_payload["iss"], "https://id.example.com");
    assert_eq!(
        credential_payload["sub"],
        credential_payload["vc"]["credentialSubject"]["id"]
    );
    let credential_uri = credential_payload["jti"].as_str().unwrap().to_string();
    assert!(credential_uri.starts_with("urn:qid:vc:"));
    let issued_at = credential_payload["nbf"].as_u64().unwrap();
    let expires_at = credential_payload["exp"].as_u64().unwrap();
    assert!(expires_at > issued_at);
    assert_eq!(
        expires_at - issued_at,
        1800,
        "a positive sub-hour realm maximum must still permit issuance"
    );
    let vc = &credential_payload["vc"];
    assert!(
        vc.get("visible_claims").is_none(),
        "jwt_vc_json must not carry the private SdJwtCredential schema"
    );
    assert_eq!(
        vc["@context"][0].as_str().unwrap(),
        "https://www.w3.org/2018/credentials/v1"
    );
    assert_eq!(
        vc["@context"][1]["QidIdentityCredential"],
        "https://id.example.com/credentials#QidIdentityCredential"
    );
    assert_eq!(vc["@context"][1]["email"], "https://schema.org/email");
    let vc_types = vc["type"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect::<Vec<_>>();
    assert!(vc_types.contains(&"VerifiableCredential"));
    assert!(vc_types.contains(&"QidIdentityCredential"));
    assert_eq!(vc["issuer"], "https://id.example.com");
    assert_eq!(vc["id"], credential_uri);
    assert!(vc["issuanceDate"].as_str().unwrap().ends_with('Z'));
    // W3C mapping: the subject identifier is an issuer-scoped absolute URI in
    // `credentialSubject.id`, matches JWT `sub`, and never emits private `sub`.
    assert_eq!(
        vc["credentialSubject"]["id"],
        format!(
            "https://id.example.com/subjects/{}",
            qid_core::util::base64_url_encode(user.id.as_bytes())
        )
    );
    assert!(vc["credentialSubject"].get("sub").is_none());
    assert_eq!(vc["credentialSubject"]["name"], "VC User");
    assert_eq!(
        credential_payload["cnf"]["jkt"].as_str().unwrap(),
        expected_thumbprint
    );
    // qid-specific status pointer stays resolvable; no interop is claimed for it.
    assert_eq!(vc["credentialStatus"]["type"], "QidCredentialStatusV1");
    let status_id = vc["credentialStatus"]["id"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    assert!(!status_id.is_empty());
    assert_ne!(status_id, credential_uri);
    assert_eq!(
        vc["credentialStatus"]["id"],
        format!("https://id.example.com/vc/v1/status/{status_id}")
    );

    // Compatible wallets that still send `kid` and `alg` keep working when the
    // JWK `alg` matches the proof `alg`.
    let compat_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        public_jwk_json(&holder.public_jwk),
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let compat_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [compat_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let compat_response = app.clone().oneshot(compat_request).await.unwrap();
    assert_eq!(compat_response.status(), StatusCode::OK);

    // A present null `iss` is malformed, not equivalent to an absent optional claim.
    let null_issuer_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        serde_json::json!({
            "iss": null,
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let null_issuer_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [null_issuer_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let null_issuer_response = app.clone().oneshot(null_issuer_request).await.unwrap();
    assert_eq!(null_issuer_response.status(), StatusCode::BAD_REQUEST);

    // Optional JWT time bounds remain enforced even though proof verification
    // uses the shared signature-only primitive.
    let proof_now = util::now_seconds();
    for time_claims in [
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": proof_now,
            "exp": proof_now.saturating_sub(120),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": proof_now,
            "nbf": proof_now.saturating_add(120),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    ] {
        let mut timed_claims = time_claims.clone();
        let (timed_nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
        timed_claims["nonce"] = serde_json::Value::String(timed_nonce);
        let invalid_time_proof = sign_standard_proof_with_header_jwk(
            &holder.private_pem,
            stripped_jwk.clone(),
            None,
            &timed_claims,
        );
        let invalid_time_request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "credential_configuration_id": standard_id,
                    "proofs": { "jwt": [invalid_time_proof] }
                })
                .to_string(),
            ))
            .unwrap();
        let invalid_time_response = app.clone().oneshot(invalid_time_request).await.unwrap();
        assert_eq!(invalid_time_response.status(), StatusCode::BAD_REQUEST);
    }

    // Unimplemented standard request fields fail closed; notably, an
    // encryption request must never be silently served as a plaintext VC.
    let extension_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    for (name, value) in [
        ("format", serde_json::json!("jwt_vc_json")),
        ("nonce", serde_json::json!("")),
        ("lifetime_seconds", serde_json::json!(300)),
        (
            "status_list_uri",
            serde_json::json!("https://attacker.example/status"),
        ),
        (
            "credential_response_encryption",
            serde_json::json!({ "alg": "ECDH-ES", "enc": "A256GCM" }),
        ),
    ] {
        let mut body = serde_json::json!({
            "credential_configuration_id": standard_id,
            "proofs": { "jwt": [extension_proof] }
        });
        body.as_object_mut()
            .unwrap()
            .insert(name.to_string(), value);
        let request = Request::builder()
            .method(Method::POST)
            .uri("/vc/v1/credential")
            .header("authorization", format!("Bearer {access_token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{name}");
    }

    // Private JWK material in the proof header is rejected fail-closed.
    let mut private_jwk = stripped_jwk.clone();
    private_jwk["d"] = serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let private_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        private_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let private_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [private_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let private_response = app.clone().oneshot(private_request).await.unwrap();
    assert_eq!(private_response.status(), StatusCode::BAD_REQUEST);
    let private_bytes = private_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let private_body: serde_json::Value = serde_json::from_slice(&private_bytes).unwrap();
    assert_eq!(private_body["error"], "invalid_request");

    // A public JWK extension outside the implemented profile is rejected.
    let mut extended_jwk = stripped_jwk.clone();
    extended_jwk["key_ops"] = serde_json::json!(["verify"]);
    let extended_jwk_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        extended_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let extended_jwk_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [extended_jwk_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let extended_jwk_response = app.clone().oneshot(extended_jwk_request).await.unwrap();
    assert_eq!(extended_jwk_response.status(), StatusCode::BAD_REQUEST);

    // Unsupported JOSE critical/encoding parameters are not silently ignored.
    let unsupported_header_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        Some(serde_json::json!({ "b64": false, "crit": ["b64"] })),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let unsupported_header_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [unsupported_header_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let unsupported_header_response = app
        .clone()
        .oneshot(unsupported_header_request)
        .await
        .unwrap();
    assert_eq!(
        unsupported_header_response.status(),
        StatusCode::BAD_REQUEST
    );

    // An empty `kid` alongside `jwk` still counts as a second key reference.
    let empty_kid_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        stripped_jwk.clone(),
        Some(serde_json::json!({ "kid": "" })),
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let empty_kid_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [empty_kid_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let empty_kid_response = app.clone().oneshot(empty_kid_request).await.unwrap();
    assert_eq!(empty_kid_response.status(), StatusCode::BAD_REQUEST);

    // A JWK `alg` that disagrees with the proof `alg` is rejected.
    let mut mismatched_jwk = stripped_jwk.clone();
    mismatched_jwk["alg"] = serde_json::json!("EdDSA");
    let mismatched_proof = sign_proof_with_fresh_nonce(
        &app,
        &holder.private_pem,
        mismatched_jwk,
        None,
        serde_json::json!({
            "iss": "vc-client",
            "aud": "https://id.example.com",
            "iat": util::now_seconds(),
            "jti": format!("proof-{}", ulid::Ulid::new()),
        }),
    )
    .await;
    let mismatched_request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/credential")
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "credential_configuration_id": standard_id,
                "proofs": { "jwt": [mismatched_proof] }
            })
            .to_string(),
        ))
        .unwrap();
    let mismatched_response = app.clone().oneshot(mismatched_request).await.unwrap();
    assert_eq!(mismatched_response.status(), StatusCode::BAD_REQUEST);

    // The same qid status record backs revocation checks.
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

    let revoke_request = Request::builder()
        .method(Method::POST)
        .uri(format!("/vc/v1/status/{status_id}/revoke"))
        .header("authorization", format!("Bearer {access_token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "reason": "key_compromised" }).to_string(),
        ))
        .unwrap();
    let revoke_response = app.clone().oneshot(revoke_request).await.unwrap();
    assert_eq!(revoke_response.status(), StatusCode::OK);
    let stored = state
        .repo
        .get_vc_credential_status(&status_id)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.revoked);
    db.close().await;
}
