use super::*;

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
