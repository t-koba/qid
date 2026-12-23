use super::*;

#[test]
fn dpop_missing_jti_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "htm": "POST",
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
    assert!(result.is_err(), "missing jti should fail");
}
