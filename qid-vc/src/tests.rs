use super::*;
use qid_core::models::User;
use qid_crypto::{jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};

#[tokio::test]
async fn protocol_error_responses_redact_diagnostic_details() {
    let cases = [
        (
            QidError::Config {
                message: "private configuration path".to_string(),
            },
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            QidError::Crypto {
                message: "signer private key diagnostic".to_string(),
            },
            StatusCode::BAD_REQUEST,
        ),
        (
            QidError::Storage {
                message: "database endpoint details".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            QidError::Internal {
                message: "backend stack trace".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            QidError::UniqueViolation {
                message: "database constraint name".to_string(),
            },
            StatusCode::CONFLICT,
        ),
    ];

    for (error, expected_status) in cases {
        let response = error_response(error);
        assert_eq!(response.status(), expected_status);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], "server_error");
        assert_eq!(
            value["error_description"],
            "The request could not be completed."
        );
    }
}

#[tokio::test]
async fn protocol_error_responses_preserve_public_and_client_messages() {
    let cases = [
        (
            QidError::PublicConfig {
                message: "realm test pairwise subject secret is required".to_string(),
            },
            StatusCode::UNPROCESSABLE_ENTITY,
            "server_error",
            "config error: realm test pairwise subject secret is required",
        ),
        (
            QidError::PublicStorage {
                message: "password screening unavailable".to_string(),
            },
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            "storage error: password screening unavailable",
        ),
        (
            QidError::PublicInternal {
                message: "JWT introspection signing is unavailable".to_string(),
            },
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal error: JWT introspection signing is unavailable",
        ),
        (
            QidError::BadRequest {
                message: "invalid presentation request".to_string(),
            },
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "bad request: invalid presentation request",
        ),
    ];

    for (error, expected_status, expected_code, expected_description) in cases {
        let response = error_response(error);
        assert_eq!(response.status(), expected_status);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"], expected_code);
        assert_eq!(value["error_description"], expected_description);
    }
}

#[test]
fn issuer_algorithm_controls_standard_configuration_advertisement() {
    let default = default_credential_configurations();
    let private_default = default
        .iter()
        .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
        .unwrap();
    // Default helpers never embed fake example VCTs.
    assert_eq!(default.len(), 2, "only private and jwt_vc_json by default");
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("example.com"),
        "default configs must not contain example VCTs"
    );

    for alg in SUPPORTED_VC_ISSUER_SIGNING_ALGS {
        let base = "https://id.example.com";
        let configurations = credential_configurations_for_issuer(base, alg);
        let standard = configurations
            .iter()
            .find(|configuration| configuration.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
            .expect("supported asymmetric signer advertises jwt_vc_json");
        assert_eq!(
            standard.credential_signing_alg_values_supported,
            vec![alg.to_string()]
        );
        assert_eq!(
            configurations
                .iter()
                .find(|configuration| configuration.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID)
                .unwrap(),
            private_default,
            "private metadata remains unchanged"
        );
        let dc = configurations
            .iter()
            .find(|configuration| configuration.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
            .expect("supported asymmetric signer advertises dc+sd-jwt");
        assert_eq!(
            dc.credential_signing_alg_values_supported,
            vec![alg.to_string()]
        );
        let expected_vct = dc_sd_jwt_vct(base);
        assert_eq!(dc.vct.as_deref(), Some(expected_vct.as_str()));
        let metadata = dc.credential_metadata.as_ref().unwrap();
        assert!(
            !serde_json::to_value(metadata)
                .unwrap()
                .to_string()
                .contains("example.com"),
            "canonical dc config must derive vct from base URL"
        );
    }

    for alg in ["HS256", "none", "unknown"] {
        let configurations = credential_configurations_for_issuer("https://id.example.com", alg);
        assert!(
            configurations
                .iter()
                .all(|configuration| configuration.id != QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID)
        );
        assert!(
            configurations
                .iter()
                .all(|configuration| configuration.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
        );
        assert_eq!(configurations.len(), 1, "private config remains advertised");
    }
}

#[test]
fn canonical_dc_configuration_derives_vct_from_base_url() {
    for base in ["https://id.example.com", "https://id.example.com/"] {
        let config = dc_sd_jwt_configuration(base, "ES256");
        assert_eq!(config.format, CredentialFormat::DcSdJwt);
        assert_eq!(
            config.vct.as_deref(),
            Some(dc_sd_jwt_vct("https://id.example.com").as_str())
        );
        assert_eq!(
            config.vct.as_deref(),
            Some("https://id.example.com/vc/v1/types/qid_identity/v1")
        );
        let metadata = config.credential_metadata.as_ref().unwrap();
        // OID4VCI: top-level vct only, never nested.
        let value = serde_json::to_value(&config).unwrap();
        assert!(value["credential_metadata"].get("vct").is_none());
        assert_eq!(
            value["vct"],
            "https://id.example.com/vc/v1/types/qid_identity/v1"
        );
        let _ = metadata;
    }
    // http base URLs are preserved as-is; gating decides issuance.
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com"),
        "http://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080/"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
}

#[test]
fn http_base_preserves_vct_but_gates_dc_sd_jwt() {
    // VCT helper preserves scheme and port, trimming only trailing `/`.
    assert_eq!(
        dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        qid_core::config::oid4vci_dc_sd_jwt_vct("http://id.example.com:8080"),
        "http://id.example.com:8080/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(
        dc_sd_jwt_vct("https://id.example.com"),
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );

    // HTTPS validity gate: host required, no credentials/query/fragment.
    assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com"
    ));
    assert!(qid_core::config::oid4vci_dc_sd_jwt_base_is_https(
        "https://id.example.com:8443"
    ));
    for bad in [
        "http://id.example.com:8080",
        "http://id.example.com",
        "https://user@id.example.com",
        "https://id.example.com/?query",
        "https://id.example.com/#fragment",
        "https://",
        "not-a-url",
    ] {
        assert!(
            !qid_core::config::oid4vci_dc_sd_jwt_base_is_https(bad),
            "{bad} must not qualify for dc+sd-jwt"
        );
        assert!(
            ensure_dc_sd_jwt_available(bad).is_err(),
            "{bad} issuance must fail"
        );
        let error = ensure_dc_sd_jwt_available(bad).unwrap_err();
        assert!(
            !error.to_string().contains(bad),
            "issuance error must stay sanitized, got: {error}"
        );
    }
    ensure_dc_sd_jwt_available("https://id.example.com").unwrap();

    // Advertisement: HTTP base omits dc+sd-jwt but retains jwt_vc_json
    // and the private format.
    let http_configs = credential_configurations_for_issuer("http://id.example.com:8080", "ES256");
    assert!(
        http_configs
            .iter()
            .all(|c| c.id != QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID),
        "http base must not advertise dc+sd-jwt"
    );
    assert!(
        http_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_JWT_VC_JSON_CONFIGURATION_ID),
        "http base retains jwt_vc_json"
    );
    assert!(
        http_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_SD_JWT_CONFIGURATION_ID),
        "http base retains private format"
    );
    assert_eq!(http_configs.len(), 2);

    // HTTPS base retains all three issuance profiles.
    let https_configs = credential_configurations_for_issuer("https://id.example.com", "ES256");
    assert_eq!(https_configs.len(), 3);
    assert!(
        https_configs
            .iter()
            .any(|c| c.id == QID_IDENTITY_DC_SD_JWT_CONFIGURATION_ID)
    );

    // Type Metadata error path stays sanitized.
    let error = ensure_dc_sd_jwt_available("http://id.example.com:8080").unwrap_err();
    let response = error_response(error);
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        oauth_error_code(&bad_request("dc+sd-jwt issuance is not available")),
        "invalid_request"
    );
}

#[test]
fn oid4vci_and_type_metadata_use_distinct_claim_shapes() {
    // OID4VCI credential_metadata: claim path + display name/locale,
    // mandatory retained, but no nested vct and no draft-specific sd.
    let oid4vci = oid4vci_credential_metadata();
    let oid4vci_value = serde_json::to_value(&oid4vci).unwrap();
    assert!(oid4vci_value.get("vct").is_none(), "no nested vct");
    for claim in oid4vci_value["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("mandatory").is_some());
        assert!(claim.get("sd").is_none(), "sd is draft-specific");
        assert!(claim.get("vct").is_none());
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("name").is_some());
            assert!(
                display.get("label").is_none(),
                "label is type-metadata only"
            );
            assert!(display.get("locale").is_some());
        }
    }
    // Draft-28 Type Metadata: top-level vct/name/description, claim
    // path/sd/mandatory, display label/locale (never name).
    let type_meta = dc_sd_jwt_type_metadata("https://id.example.com");
    let type_value = serde_json::to_value(&type_meta).unwrap();
    assert_eq!(
        type_value["vct"],
        "https://id.example.com/vc/v1/types/qid_identity/v1"
    );
    assert_eq!(type_value["name"], "Qid Identity");
    assert!(type_value.get("description").is_some());
    for claim in type_value["claims"].as_array().unwrap() {
        assert!(claim.get("path").is_some());
        assert!(claim.get("sd").is_some());
        assert!(claim.get("mandatory").is_some());
        for display in claim["display"].as_array().unwrap() {
            assert!(display.get("label").is_some());
            assert!(display.get("name").is_none(), "name is OID4VCI only");
        }
    }
    // Spot-check sd values: identity always disclosed, status never.
    let by_path = |name: &str| {
        type_meta
            .claims
            .iter()
            .find(|c| c.path == vec![name.to_string()])
            .unwrap()
    };
    assert_eq!(by_path("sub").sd, "always");
    assert_eq!(by_path("qid_status").sd, "never");
}

#[test]
fn base64url_json_decode_rejects_duplicate_members() {
    use base64::Engine;
    let encode =
        |json: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    let duplicate = encode(r#"{"sub":"a","proof":{"nonce":"1","nonce":"2"}}"#);
    let result: QidResult<serde_json::Value> =
        decode_base64url_json(&duplicate, "credential proof");
    assert!(
        result.is_err(),
        "a duplicate member must not be silently kept"
    );
    let valid = encode(r#"{"sub":"a","proof":{"nonce":"1"}}"#);
    let claims: serde_json::Value = decode_base64url_json(&valid, "credential proof")
        .expect("a part without duplicates must decode");
    assert_eq!(claims["proof"]["nonce"], "1");
}

#[test]
fn credential_offer_requires_configuration_and_grant() {
    assert!(
        build_credential_offer("https://issuer.example", Vec::new(), None, None, false).is_err()
    );
    assert!(
        build_credential_offer(
            "https://issuer.example",
            vec!["qid_identity_sd_jwt".to_string()],
            None,
            None,
            false,
        )
        .is_err()
    );

    let offer = build_credential_offer(
        "https://issuer.example/",
        vec!["qid_identity_sd_jwt".to_string()],
        Some("issuer-state".to_string()),
        None,
        false,
    )
    .unwrap();

    assert_eq!(offer.credential_issuer, "https://issuer.example");
    assert!(offer.grants.authorization_code.is_some());
}

#[test]
fn credential_claims_for_user_releases_supported_claims_only() {
    let user = User {
        id: "user-1".to_string(),
        realm_id: "test".to_string(),
        email: Some("user@example.com".to_string()),
        email_verified: true,
        display_name: Some("Test User".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };

    let claims = credential_claims_for_user(
        &user,
        &["sub".to_string(), "email".to_string(), "name".to_string()],
    )
    .unwrap();

    assert_eq!(claims["sub"], json!("user-1"));
    assert_eq!(claims["email"], json!("user@example.com"));
    assert_eq!(claims["email_verified"], json!(true));
    assert_eq!(claims["name"], json!("Test User"));

    for unsupported in ["phone_number", "groups", "roles"] {
        let err = credential_claims_for_user(&user, &[unsupported.to_string()]).unwrap_err();
        assert!(err.to_string().contains("unsupported credential claim"));
    }
}

#[test]
fn sd_jwt_credential_hides_selective_claims_and_verifies_disclosure() {
    let claims = BTreeMap::from([
        ("sub".to_string(), json!("user-1")),
        ("email".to_string(), json!("user@example.com")),
        ("groups".to_string(), json!(["engineering"])),
    ]);
    let (credential, holder_disclosures) = issue_sd_jwt_credential(
        "https://issuer.example",
        "user-1",
        claims,
        &["email".to_string()],
        3600,
        86400,
        "https://issuer.example/status/1",
    )
    .unwrap();

    assert!(credential.visible_claims.contains_key("sub"));
    assert!(!credential.visible_claims.contains_key("email"));
    assert_eq!(credential.disclosures.len(), 1);

    // Guessing the value alone (or with the wrong salt) never verifies.
    let guessed = BTreeMap::from([("email".to_string(), json!("user@example.com"))]);
    assert!(
        verify_presentation(
            &credential,
            &guessed,
            &["sub".to_string(), "email".to_string()],
            credential.issued_at,
        )
        .is_err()
    );
    let wrong_salt = BTreeMap::from([(
        "email".to_string(),
        json!({"value": "user@example.com", "salt": "AAAAAAAAAAAAAAAAAAAAAA"}),
    )]);
    assert!(
        verify_presentation(
            &credential,
            &wrong_salt,
            &["sub".to_string(), "email".to_string()],
            credential.issued_at,
        )
        .is_err()
    );

    let disclosed = BTreeMap::from([(
        "email".to_string(),
        json!({
            "value": holder_disclosures[0].claim_value,
            "salt": holder_disclosures[0].salt,
        }),
    )]);
    let verification = verify_presentation(
        &credential,
        &disclosed,
        &["sub".to_string(), "email".to_string()],
        credential.issued_at,
    )
    .unwrap();

    assert_eq!(verification.subject, "user-1");
    assert_eq!(verification.issuer, "https://issuer.example");
    assert_eq!(verification.visible_claim_names, vec!["sub".to_string()]);
    assert_eq!(
        verification.disclosed_claim_names,
        vec!["email".to_string()]
    );
    assert_eq!(verification.verified_claims["sub"], json!("user-1"));
    assert_eq!(
        verification.verified_claims["email"],
        json!("user@example.com")
    );

    verify_presentation_claims(
        &credential,
        &disclosed,
        &["sub".to_string(), "email".to_string()],
        credential.issued_at,
    )
    .unwrap();
}

#[test]
fn revoked_credential_rejects_presentation() {
    let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
    let (mut credential, _) = issue_sd_jwt_credential(
        "https://issuer.example",
        "user-1",
        claims,
        &[],
        3600,
        86400,
        "https://issuer.example/status/1",
    )
    .unwrap();
    let credential_id = credential.status.credential_id.clone();
    let registry = HashMap::from([(credential_id.clone(), credential.status.clone())]);
    let registry = revoke_credential(registry, &credential_id, "account_closed").unwrap();
    credential.status = registry.get(&credential_id).cloned().unwrap();

    let err = verify_presentation_claims(
        &credential,
        &BTreeMap::new(),
        &["sub".to_string()],
        credential.issued_at,
    )
    .unwrap_err();

    assert!(err.to_string().contains("revoked"));
}

#[test]
fn holder_bound_presentation_requires_matching_proof() {
    let key = generate_es256("holder").unwrap();
    let binding = holder_binding_from_jwk(&key.public_jwk).unwrap();
    let claims = BTreeMap::from([("sub".to_string(), json!("user-1"))]);
    let (mut credential, _) = issue_sd_jwt_credential(
        "https://issuer.example",
        "user-1",
        claims,
        &[],
        3600,
        86400,
        "https://issuer.example/status/1",
    )
    .unwrap();
    credential.holder_binding = Some(binding.clone());

    let now = credential.issued_at;
    let proof = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "openid4vp-proof+jwt",
        &json!({
            "iss": binding.jwk_thumbprint,
            "aud": "https://verifier.example",
            "nonce": "nonce-1",
            "iat": now,
            "jti": "proof-1",
            "credential_id": credential.status.credential_id,
            "cnf": { "jkt": binding.jwk_thumbprint }
        }),
    )
    .unwrap();

    verify_presentation_proof(
        &credential,
        credential.holder_binding.as_ref().unwrap(),
        &PresentationProof { jwt: proof.clone() },
        "https://verifier.example",
        "nonce-1",
        now,
    )
    .unwrap();

    let err = verify_presentation_proof(
        &credential,
        credential.holder_binding.as_ref().unwrap(),
        &PresentationProof { jwt: proof },
        "https://other-verifier.example",
        "nonce-1",
        now,
    )
    .unwrap_err();
    assert!(err.to_string().contains("audience"));
}
