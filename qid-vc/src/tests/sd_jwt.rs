use super::*;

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
