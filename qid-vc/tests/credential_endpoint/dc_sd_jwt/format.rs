use super::super::*;

#[test]
fn dc_sd_jwt_format_serializes_with_plus() {
    let format = qid_vc::CredentialFormat::DcSdJwt;
    let value = serde_json::to_value(&format).unwrap();
    assert_eq!(value, serde_json::json!("dc+sd-jwt"));
    let decoded: qid_vc::CredentialFormat = serde_json::from_value(value).unwrap();
    assert_eq!(decoded, qid_vc::CredentialFormat::DcSdJwt);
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
