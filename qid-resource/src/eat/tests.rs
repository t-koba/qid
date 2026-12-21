use super::*;
use qid_crypto::{jwk::generate_es256, jwt::sign_es256_jwt_with_jwk_header};

#[test]
fn coswid_fingerprint_is_deterministic() {
    let entry = CoswidEntry {
        tag_id: "qid-server-1.0.0".to_string(),
        entity_name: Some("qid".to_string()),
        version: Some("1.0.0".to_string()),
        entities: Vec::new(),
        evidence: vec![CoswidEvidence {
            resource: "/usr/local/bin/qidd".to_string(),
            version: Some("1.0.0".to_string()),
        }],
    };
    let first = coswid_fingerprint(&entry);
    let second = coswid_fingerprint(&entry);
    assert_eq!(first, second);
}

#[test]
fn jwt_payload_rejects_duplicate_members() {
    use base64::Engine;
    let encode = |json: &str| {
        format!(
            "header.{}.signature",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes())
        )
    };
    assert!(
        jwt_payload(&encode(r#"{"sub":"a","nested":{"x":1,"x":2}}"#)).is_err(),
        "a duplicate member anywhere in the EAT payload must fail"
    );
    let claims = jwt_payload(&encode(r#"{"sub":"a","nested":{"x":1}}"#))
        .expect("a payload without duplicates must decode");
    assert_eq!(claims["sub"], "a");
}

#[test]
fn verifies_signed_eat_with_nonce_and_profile() {
    let key = generate_es256("eat-verifier").unwrap();
    let now = qid_core::util::now_seconds();
    let token = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "eat+jwt",
        &serde_json::json!({
            "iss": "https://attester.example.com",
            "sub": "spiffe://example.test/workload",
            "aud": "qid-rats-verifier",
            "iat": now,
            "exp": now + 300,
            "nonce": "nonce-1",
            "eat_profile": "rats",
            "submods": {
                "evidence": { "measurement": "abc" }
            }
        }),
    )
    .unwrap();
    let claims = verify_eat_jwt(
        &token,
        &key.public_jwk,
        &EatVerificationPolicy {
            expected_issuer: "https://attester.example.com",
            expected_audience: "qid-rats-verifier",
            expected_nonce: "nonce-1",
            expected_profile: EatProfile::Rats,
            alg: "ES256",
        },
    )
    .unwrap();
    assert_eq!(claims.sub, "spiffe://example.test/workload");
    assert!(claims.submods.contains_key("evidence"));
}
