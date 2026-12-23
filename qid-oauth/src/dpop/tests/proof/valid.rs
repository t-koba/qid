use super::*;

#[test]
fn valid_dpop_proof_succeeds() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "unique-proof-id",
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
    assert!(
        result.is_ok(),
        "valid DPoP proof should succeed: {:?}",
        result
    );
    assert_eq!(result.unwrap(), "unique-proof-id");
}
