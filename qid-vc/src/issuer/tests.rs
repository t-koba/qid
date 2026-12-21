use super::issue_sd_jwt_credential;
use std::collections::BTreeMap;

fn test_claims() -> BTreeMap<String, serde_json::Value> {
    BTreeMap::from([
        ("sub".to_string(), serde_json::json!("user-1")),
        ("email".to_string(), serde_json::json!("user-1@example.com")),
    ])
}

#[test]
fn standard_proof_jwk_requires_a_public_signature_key_shape() {
    let generated = qid_crypto::jwk::generate_es256("holder").unwrap();
    let mut jwk = serde_json::to_value(generated.public_jwk).unwrap();
    assert!(super::parse_standard_proof_jwk(&jwk, "ES256").is_ok());

    // OID4VCI Appendix F permits omitting the optional identifier and
    // algorithm; null is not omission and private members are not allowed.
    jwk.as_object_mut().unwrap().remove("kid");
    jwk.as_object_mut().unwrap().remove("alg");
    assert!(super::parse_standard_proof_jwk(&jwk, "ES256").is_ok());
    for (name, value) in [
        ("kid", serde_json::Value::Null),
        ("d", serde_json::Value::Null),
        ("use", serde_json::json!("enc")),
        ("n", serde_json::Value::Null),
    ] {
        let mut malformed = jwk.clone();
        malformed[name] = value;
        assert!(
            super::parse_standard_proof_jwk(&malformed, "ES256").is_err(),
            "malformed JWK member {name} must fail closed"
        );
    }
    let mut signing_key = jwk;
    signing_key["use"] = serde_json::json!("sig");
    assert!(super::parse_standard_proof_jwk(&signing_key, "ES256").is_ok());
}

#[test]
fn issuance_identifiers_are_unique_per_issuance() {
    // Same subject, same second, different holders and lifetimes: the old
    // derived formula collided; independent randomness must not.
    let (first, _) = issue_sd_jwt_credential(
        "https://id.example.com",
        "user-1",
        test_claims(),
        &[],
        900,
        86400,
        "https://id.example.com",
    )
    .unwrap();
    let (second, _) = issue_sd_jwt_credential(
        "https://id.example.com",
        "user-1",
        test_claims(),
        &["email".to_string()],
        3600,
        86400,
        "https://id.example.com",
    )
    .unwrap();
    assert_ne!(
        first.status.credential_id, second.status.credential_id,
        "separate issuances must not share an identifier"
    );
    assert_eq!(second.expires_at - second.issued_at, 3600);
}

#[test]
fn issuance_enforces_lifetime_ceiling_and_representability() {
    // Zero is rejected; a normal lifetime passes under the default
    // ceiling; above-ceiling requests fail closed; u64::MAX overflows
    // checked addition even with an unbounded ceiling; lifetimes pushing
    // expiry past i64::MAX are not storable.
    const CEILING: u64 = 86400;
    let issue = |lifetime: u64, max: u64| {
        issue_sd_jwt_credential(
            "https://id.example.com",
            "user-1",
            test_claims(),
            &[],
            lifetime,
            max,
            "https://id.example.com",
        )
    };
    assert!(issue(0, CEILING).is_err());
    let (normal, _) = issue(3600, CEILING).unwrap();
    assert_eq!(normal.expires_at - normal.issued_at, 3600);
    assert!(issue(CEILING + 1, CEILING).is_err());
    assert!(issue(u64::MAX, CEILING).is_err());
    assert!(issue(u64::MAX, u64::MAX).is_err());
    assert!(issue(i64::MAX as u64, u64::MAX).is_err());
    let (largest, _) = issue(
        i64::MAX as u64 - qid_core::util::now_seconds() - 3600,
        u64::MAX,
    )
    .unwrap();
    assert!(largest.expires_at <= i64::MAX as u64);
}

#[test]
fn disclosure_commitments_are_salted_per_issuance() {
    // Identical hidden values must produce independent commitments, and
    // the holder disclosure must open its own commitment deterministically.
    let (first, first_holder) = issue_sd_jwt_credential(
        "https://id.example.com",
        "user-1",
        test_claims(),
        &["email".to_string()],
        900,
        86400,
        "https://id.example.com",
    )
    .unwrap();
    let (second, second_holder) = issue_sd_jwt_credential(
        "https://id.example.com",
        "user-1",
        test_claims(),
        &["email".to_string()],
        900,
        86400,
        "https://id.example.com",
    )
    .unwrap();
    assert_ne!(first_holder[0].salt, second_holder[0].salt);
    assert_ne!(
        first.disclosures[0].claim_value_hash, second.disclosures[0].claim_value_hash,
        "identical hidden values must commit independently"
    );
    let reopened = super::sd_jwt_disclosure_hash(
        &second_holder[0].salt,
        &second_holder[0].claim_name,
        &second_holder[0].claim_value,
    )
    .unwrap();
    assert_eq!(
        reopened, second.disclosures[0].claim_value_hash,
        "holder disclosure must open its own commitment"
    );
}

#[test]
fn rfc9901_object_disclosure_matches_published_family_name_vector() {
    // RFC 9901 §4.2.1/§4.2.3 published vector: compact JSON UTF-8,
    // base64url without padding, then SHA-256 over the disclosure ASCII
    // bytes encoded as base64url without padding.
    let (disclosure, digest) = super::rfc9901_object_disclosure(
        "_26bc4LT-ac6q2KI6cBW5es",
        "family_name",
        &serde_json::json!("Möbius"),
    )
    .unwrap();
    assert_eq!(
        disclosure,
        "WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0"
    );
    assert_eq!(digest, "X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0");
}
