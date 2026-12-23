use super::*;

#[test]
fn dpop_wrong_htm_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "proof-2",
        "htm": "GET",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);
    let result = validate_dpop_proof(
        &DpopState::new(),
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "wrong htm should fail");
}

#[test]
fn dpop_wrong_htu_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "proof-3",
        "htm": "POST",
        "htu": "https://evil.com/token",
        "iat": now,
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);
    let result = validate_dpop_proof(
        &DpopState::new(),
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "wrong htu should fail");
}

#[test]
fn dpop_missing_jwk_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "proof-6",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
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
    assert!(result.is_err(), "missing jwk should fail");
}
