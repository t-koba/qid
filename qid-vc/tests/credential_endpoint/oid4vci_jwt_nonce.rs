use super::*;

struct CountingCache {
    inner: MemoryCache,
    allocations: AtomicUsize,
}

impl CountingCache {
    fn new() -> Self {
        Self {
            inner: MemoryCache::new(),
            allocations: AtomicUsize::new(0),
        }
    }

    fn allocations(&self) -> usize {
        self.allocations.load(Ordering::SeqCst)
    }
}

impl SharedCache for CountingCache {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.get(key)
    }

    fn set(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<()> {
        self.inner.set(key, value, ttl_seconds)
    }

    fn set_if_absent(&self, key: &str, value: Vec<u8>, ttl_seconds: u64) -> QidResult<bool> {
        self.allocations.fetch_add(1, Ordering::SeqCst);
        self.inner.set_if_absent(key, value, ttl_seconds)
    }

    fn delete(&self, key: &str) {
        self.inner.delete(key);
    }

    fn take(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.take(key)
    }
}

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
async fn oid4vci_nonce_budget_denial_precedes_cache_allocation() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().expect("exclusive test state");
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_max_attempts = Some(1);
    state.config.realms[0]
        .protocols
        .vc
        .nonce_rate_limit_window_seconds = Some(300);
    let cache = Arc::new(CountingCache::new());
    state = state.with_shared_cache(cache.clone());
    let state = Arc::new(state);
    let app = Router::new()
        .route(&state.paths.jwks, get(test_jwks))
        .merge(qid_vc::vc_routes::<SqlRepository>())
        .with_state(state.clone());

    let (nonce, _) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(cache.allocations(), 1);
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("test", &nonce))
            .is_some()
    );

    let request = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let denied = app.clone().oneshot(request).await.unwrap();
    assert_eq!(denied.status(), StatusCode::TOO_MANY_REQUESTS);
    let bytes = denied.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "too_many_requests");
    let description = body["error_description"].as_str().unwrap();
    assert!(description.contains("temporarily unavailable"));
    for internal in ["5000", "300", "budget", "RateLimiter", "realm"] {
        assert!(!description.contains(internal));
    }
    assert!(body.get("c_nonce").is_none());
    assert_eq!(cache.allocations(), 1);

    db.close().await;
}

#[tokio::test]
async fn oid4vci_nonce_endpoint_issues_unpredictable_single_use_nonce() {
    let (app, state, _user, db) = setup_es256_issuer_app().await;

    // Metadata advertises a stable per-issuer nonce endpoint only for jwt_vc_json issuers.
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
    assert_eq!(
        metadata["nonce_endpoint"],
        serde_json::json!("https://id.example.com/vc/v1/nonce")
    );

    // The endpoint is unauthenticated and returns JSON with Cache-Control: no-store.
    let (first, expires_in) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(expires_in, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert!(expires_in > 0 && expires_in <= 600);
    let (second, second_expires) = fetch_c_nonce(&app, "/vc/v1/nonce").await;
    assert_eq!(second_expires, qid_vc::OID4VCI_NONCE_TTL_SECONDS);
    assert_ne!(first, second, "c_nonce values must be unpredictable");
    assert!(first.len() >= 16 && second.len() >= 16);

    // Unknown nonce paths fail closed without issuing a nonce.
    let unknown = Request::builder()
        .method(Method::POST)
        .uri("/vc/v1/nonce/unknown-realm-path")
        .body(Body::empty())
        .unwrap();
    let unknown_response = app.clone().oneshot(unknown).await.unwrap();
    assert_eq!(unknown_response.status(), StatusCode::BAD_REQUEST);

    // GET is not the nonce endpoint method.
    let get = Request::builder()
        .method(Method::GET)
        .uri("/vc/v1/nonce")
        .body(Body::empty())
        .unwrap();
    let get_response = app.clone().oneshot(get).await.unwrap();
    assert_ne!(get_response.status(), StatusCode::OK);

    // Keys are scoped to the issuing realm: the same nonce string under a
    // different realm id is a different cache entry.
    assert_ne!(
        qid_vc::oid4vci_nonce_key("test", &first),
        qid_vc::oid4vci_nonce_key("other", &first)
    );
    assert!(
        state
            .shared_cache
            .get(&qid_vc::oid4vci_nonce_key("other", &first))
            .is_none()
    );
    db.close().await;
}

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
