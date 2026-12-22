use super::super::*;

#[tokio::test]
async fn realm_issuers_isolate_credentials_keys_status_and_metadata() {
    let (app, state, first_user, db) = setup().await;
    drop(app);
    let mut state = Arc::try_unwrap(state).ok().unwrap();
    state.config.realms[0].issuer = "https://id.example.com/realms/test".into();
    let mut second_realm = state.config.realms[0].clone();
    second_realm.id = "second".into();
    second_realm.issuer = "https://id.example.com/realms/second/".into();
    second_realm.protocols.vc.issuer_key_ref = Some("second-vc".into());
    state
        .repo
        .create_realm(
            &"tenant-1".into(),
            &"second".into(),
            &second_realm.issuer,
            None,
        )
        .await
        .unwrap();
    state.config.realms.push(second_realm);
    state
        .config
        .crypto
        .keyrings
        .push(vc_keyring("second", "second-vc"));
    state.vc_issuer_signers.insert(
        "second".into(),
        Arc::new(LocalSigner::from_secret("second-vc", b"another-vc-secret")),
    );
    state.plan = qid_core::plan::RuntimePlan::from_config(&state.config).unwrap();
    let mut second_user = first_user.clone();
    second_user.id = "second-user".into();
    second_user.realm_id = "second".into();
    state.repo.create_user(&second_user).await.unwrap();
    let state = Arc::new(state);
    let holder = generate_es256("holder").unwrap();
    let binding = qid_vc::holder_binding_from_jwk(&holder.public_jwk).unwrap();

    for user in [&first_user, &second_user] {
        let realm = state.plan.realm(&user.realm_id).unwrap();
        let id_token = qid_oauth::endpoints::issue_id_token(
            &state,
            &realm.issuer,
            user,
            "vc-client",
            &realm.id,
            &["openid".into()],
            TokenIssueClaims::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            state
                .signer
                .decode_signature_only(&id_token)
                .unwrap()
                .claims
                .iss
                .as_deref(),
            Some(realm.issuer.as_str())
        );
        for signer in state.vc_issuer_signers.values() {
            assert!(signer.decode_signature_only(&id_token).is_err());
        }
        let (access_token, _) = issue_access_token(
            &state,
            &realm.issuer,
            user,
            "vc-client",
            &realm.id,
            &["openid".into(), "qid_identity".into()],
            TokenIssueClaims {
                audience: Some(&vc_audiences()),
                ..Default::default()
            },
            None,
            None,
        )
        .await
        .unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "authorization",
            format!("Bearer {access_token}").parse().unwrap(),
        );
        let nonce = "realm-nonce";
        let make_request = |audience: &str| {
            serde_json::from_value(serde_json::json!({
            "claims": ["sub"], "holder_jwk": holder.public_jwk,
            "proof": { "jwt": credential_proof_for_issuer(&holder.private_pem, &holder.public_jwk, nonce, audience) },
            "nonce": nonce,
        })).unwrap()
        };
        // The shared deployment endpoint is not the issuing realm's proof audience.
        assert!(
            qid_vc::issue_credential_from_bearer(
                &state,
                &headers,
                make_request(&state.plan.public_base_url)
            )
            .await
            .is_err()
        );
        let issued =
            qid_vc::issue_credential_from_bearer(&state, &headers, make_request(&realm.issuer))
                .await
                .unwrap();
        let signer = &state.vc_issuer_signers[&realm.id];
        let token = signer.decode_signature_only(&issued.credential).unwrap();
        assert_eq!(token.claims.iss.as_deref(), Some(realm.issuer.as_str()));
        assert_eq!(token.claims.extra["vc"]["issuer"], realm.issuer);
        assert!(
            state
                .signer
                .decode_signature_only(&issued.credential)
                .is_err()
        );
        for (id, other_signer) in &state.vc_issuer_signers {
            if id != &realm.id {
                assert!(
                    other_signer
                        .decode_signature_only(&issued.credential)
                        .is_err()
                );
            }
        }
        let presentation_proof = sign_es256_jwt_with_jwk_header(
            holder.private_pem.as_bytes(),
            &holder.public_jwk,
            "openid4vp-proof+jwt",
            &serde_json::json!({
                "iss": binding.jwk_thumbprint, "aud": "https://verifier.example",
                "nonce": nonce, "iat": util::now_seconds(), "jti": "presentation",
                "credential_id": token.claims.extra["vc"]["status"]["credential_id"],
                "cnf": { "jkt": binding.jwk_thumbprint }
            }),
        )
        .unwrap();
        let request: qid_vc::PresentationVerificationRequest = serde_json::from_value(serde_json::json!({
            "credential": issued.credential, "presentation_proof": { "jwt": presentation_proof },
            "expected_audience": "https://verifier.example", "nonce": nonce
        })).unwrap();
        let verified = qid_vc::verify_presentation_with_status(&state, request.clone())
            .await
            .unwrap();
        assert_eq!(verified.issuer, realm.issuer);
        // Neither the primary signer nor another realm can assert this issuer.
        for (id, other_signer) in &state.vc_issuer_signers {
            if id == &realm.id {
                continue;
            }
            let mut forged = request.clone();
            forged.credential = other_signer.sign(&token.claims).unwrap();
            assert!(
                qid_vc::verify_presentation_with_status(&state, forged)
                    .await
                    .unwrap_err()
                    .message()
                    .contains("signature")
            );
        }
        let mut forged = request.clone();
        forged.credential = state.signer.sign(&token.claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .is_err()
        );
        let mut foreign_claims = token.claims.clone();
        foreign_claims.iss = Some("https://untrusted.example".into());
        let mut forged = request.clone();
        forged.credential = signer.sign(&foreign_claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .unwrap_err()
                .message()
                .contains("untrusted")
        );
        // A signature is not enough if the status record belongs to another realm.
        let mut wrong_status_credential: qid_vc::SdJwtCredential =
            serde_json::from_value(token.claims.extra["vc"].clone()).unwrap();
        wrong_status_credential.status.credential_id = ulid::Ulid::new().to_string();
        let status =
            qid_vc::issuer::credential_status_record("wrong-realm", &wrong_status_credential);
        state
            .repo
            .store_vc_credential_status(&status)
            .await
            .unwrap();
        let mut claims = token.claims.clone();
        claims.extra.insert(
            "vc".into(),
            serde_json::to_value(wrong_status_credential).unwrap(),
        );
        let mut forged = request.clone();
        forged.credential = signer.sign(&claims).unwrap();
        assert!(
            qid_vc::verify_presentation_with_status(&state, forged)
                .await
                .unwrap_err()
                .message()
                .contains("another realm")
        );
    }
    let app = qid_vc::vc_routes::<SqlRepository>().with_state(state.clone());
    for (path, expected) in [
        ("/.well-known/openid-credential-issuer", None),
        ("/.well-known/openid-credential-issuer/", None),
        (
            "/.well-known/openid-credential-issuer/realms/test",
            Some("https://id.example.com/realms/test"),
        ),
        ("/.well-known/openid-credential-issuer/realms/second", None),
        (
            "/.well-known/openid-credential-issuer/realms/second/",
            Some("https://id.example.com/realms/second/"),
        ),
        ("/.well-known/openid-credential-issuer/realms/missing", None),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            if expected.is_some() {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
        if let Some(issuer) = expected {
            let body: serde_json::Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(body["credential_issuer"], issuer);
            assert_eq!(
                body["jwks_uri"],
                format!("https://id.example.com{}", state.paths.jwks)
            );
        }
    }
    db.close().await;
}
