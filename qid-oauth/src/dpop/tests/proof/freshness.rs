use super::*;

#[test]
fn dpop_replay_expiry_covers_fresh_and_future_dated_proofs() {
    let signer = test_signer();
    let header = dpop_header();
    let htu = "https://id.example.com/token";
    for skew in [0, 60] {
        let cache = Arc::new(RecordingReplayExpiry::default());
        let state = DpopState::with_cache(cache.clone());
        let iat = now_seconds() + skew;
        let proof = build_jwt(
            &header,
            &serde_json::json!({"jti": "replay-window", "htm": "POST", "htu": htu, "iat": iat}),
        );

        validate_dpop_proof(&state, &proof, "POST", htu, None, &signer).unwrap();
        cache.assert_covers(iat);
    }
}

#[test]
fn dpop_iat_too_old_fails() {
    let signer = test_signer();
    let old_iat = qid_core::util::now_seconds() - 300; // 5 minutes ago
    let payload = serde_json::json!({
        "jti": "proof-old",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": old_iat,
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
    assert!(result.is_err(), "stale iat should fail");
}

#[test]
fn dpop_iat_in_future_fails() {
    let signer = test_signer();
    let future_iat = qid_core::util::now_seconds() + 120; // 2 minutes in the future
    let payload = serde_json::json!({
        "jti": "proof-future",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": future_iat,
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
    assert!(result.is_err(), "future iat should fail");
}
