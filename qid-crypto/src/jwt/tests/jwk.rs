use super::*;
use crate::jwk::generate_es256;

#[test]
fn jwk_header_signature_helpers_verify_and_reject_tampering() {
    let key = generate_es256("dpop").expect("key generation failed");
    let payload = serde_json::json!({
        "jti": "proof-1",
        "htm": "POST",
        "htu": "https://id.example.com/oauth2/token",
        "iat": 1_700_000_000_u64
    });
    let token = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "dpop+jwt",
        &payload,
    )
    .expect("JWK header JWT signing failed");
    let repeated = sign_es256_jwt_with_jwk_header(
        key.private_pem.as_bytes(),
        &key.public_jwk,
        "dpop+jwt",
        &payload,
    )
    .expect("repeated JWK header JWT signing failed");
    assert_eq!(token, repeated);
    verify_jwt_signature_with_jwk(&token, &key.public_jwk, "ES256")
        .expect("JWK header JWT verification failed");

    let (signed_input, signature) = token.rsplit_once('.').expect("JWT signature is present");
    let (header, _payload) = signed_input
        .split_once('.')
        .expect("JWT payload is present");
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&serde_json::json!({
            "jti": "proof-1",
            "htm": "GET",
            "htu": "https://id.example.com/oauth2/token",
            "iat": 1_700_000_000_u64
        }))
        .unwrap()
        .as_bytes(),
    );
    let tampered = format!("{header}.{tampered_payload}.{signature}");
    assert!(verify_jwt_signature_with_jwk(&tampered, &key.public_jwk, "ES256").is_err());
}

#[test]
fn jwk_verifier_rejects_symmetric_and_none_algorithm_labels() {
    let key = generate_es256("dpop").expect("key generation failed");
    let public_material = URL_SAFE_NO_PAD
        .decode(key.public_jwk.x.as_deref().expect("public x coordinate"))
        .expect("public x coordinate is base64url");
    let claims = serde_json::json!({ "sub": "user-1" });

    for (label, algorithm) in [("HS256", Algorithm::HS256), ("HS512", Algorithm::HS512)] {
        let header = Header::new(algorithm);
        let token = encode(
            &header,
            &claims,
            &EncodingKey::from_secret(&public_material),
        )
        .expect("symmetric token signing failed");
        assert!(
            verify_jwt_signature_with_jwk(&token, &key.public_jwk, label).is_err(),
            "{label} must not verify against an asymmetric public JWK"
        );
    }

    let header = URL_SAFE_NO_PAD.encode(
        serde_json::to_string(&serde_json::json!({ "alg": "none", "typ": "JWT" }))
            .expect("header serialization failed"),
    );
    let payload = URL_SAFE_NO_PAD
        .encode(serde_json::to_string(&claims).expect("claims serialization failed"));
    let unsecured = format!("{header}.{payload}.");
    assert!(
        verify_jwt_signature_with_jwk(&unsecured, &key.public_jwk, "none").is_err(),
        "none must not verify against an asymmetric public JWK"
    );
}
