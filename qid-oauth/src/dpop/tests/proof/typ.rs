use super::*;

#[test]
fn dpop_missing_typ_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "proof-4",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let header = serde_json::json!({
        "alg": "ES256",
        "jwk": {"kty": "EC"},
    });
    let proof = build_jwt(&header, &payload);
    let result = validate_dpop_proof(
        &DpopState::new(),
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "missing typ should fail");
}

#[test]
fn dpop_wrong_typ_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "proof-5",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let header = serde_json::json!({
        "typ": "JWT",
        "alg": "ES256",
        "jwk": {"kty": "EC"},
    });
    let proof = build_jwt(&header, &payload);
    let result = validate_dpop_proof(
        &DpopState::new(),
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "wrong typ should fail");
}
