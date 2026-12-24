use super::super::{validate_dpop_proof, validate_dpop_proof_with_cache};
use super::*;

#[test]
fn dpop_replay_detected() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "replay-proof",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);

    // First use should succeed
    let state = DpopState::new();
    let r1 = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(r1.is_ok(), "first use should succeed");

    // Second use with same jti should fail
    let r2 = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(r2.is_err(), "replay should be rejected");
}

#[test]
fn dpop_required_nonce_is_consumed_once() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let state = DpopState::new();
    let nonce = state.issue_nonce(now).unwrap();
    let payload = serde_json::json!({
        "jti": "nonce-proof",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
        "nonce": nonce,
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);

    let first = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        Some(&nonce),
        &signer,
    );
    assert!(first.is_ok(), "fresh nonce should succeed");

    let second = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        Some(&nonce),
        &signer,
    );
    assert!(second.is_err(), "nonce replay should be rejected");
}

#[test]
fn dpop_required_nonce_mismatch_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let state = DpopState::new();
    let nonce = state.issue_nonce(now).unwrap();
    let payload = serde_json::json!({
        "jti": "nonce-mismatch-proof",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
        "nonce": "other-nonce",
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);

    let result = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        Some(&nonce),
        &signer,
    );
    assert!(result.is_err(), "nonce mismatch should fail");
}

#[test]
fn dpop_replay_detected_with_external_cache() {
    let signer = test_signer();
    let header = dpop_header();
    let iat = now_seconds() + 60;
    let payload = serde_json::json!({
        "jti": "redis-replay-proof",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": iat,
    });
    let proof = build_jwt(&header, &payload);
    let replay_expiry = Arc::new(RecordingReplayExpiry::default());
    let mut cache = dpop_cache(replay_expiry.clone());

    let first = validate_dpop_proof_with_cache(
        &mut cache,
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(first.is_ok(), "first use should succeed");
    replay_expiry.assert_covers(iat);

    let second = validate_dpop_proof_with_cache(
        &mut cache,
        &proof,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(second.is_err(), "external cache replay should be rejected");
}

#[test]
fn external_cache_replay_rejects_reuse_across_query_variants() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "query-variant-replay-proof",
        "htm": "GET",
        "htu": "https://id.example.com/resource",
        "iat": now,
    });
    let proof = build_jwt(&dpop_header(), &payload);
    let replay_expiry = Arc::new(RecordingReplayExpiry::default());
    let mut cache = dpop_cache(replay_expiry);

    let first = validate_dpop_proof_with_cache(
        &mut cache,
        &proof,
        "GET",
        "https://id.example.com/resource?client=one",
        None,
        &signer,
    );
    assert!(first.is_ok(), "first use should succeed");

    let second = validate_dpop_proof_with_cache(
        &mut cache,
        &proof,
        "GET",
        "https://id.example.com/resource?client=two",
        None,
        &signer,
    );
    assert!(
        second.is_err(),
        "query is excluded from htu matching, but a proof must not be reused for another request"
    );
}

#[test]
fn dpop_nonce_concurrent_consumption_detected() {
    let now = qid_core::util::now_seconds();
    let state = DpopState::new();
    let nonce = state.issue_nonce(now).unwrap();
    let payload = serde_json::json!({
        "jti": "nonce-concurrent",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
        "nonce": nonce,
    });
    let header = dpop_header();
    let proof = build_jwt(&header, &payload);

    let r1 = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        Some(&nonce),
        &test_signer(),
    );
    let r2 = validate_dpop_proof(
        &state,
        &proof,
        "POST",
        "https://id.example.com/token",
        Some(&nonce),
        &test_signer(),
    );

    assert!(r1.is_ok(), "first nonce consumption should succeed");
    assert!(r2.is_err(), "concurrent nonce replay must be rejected");
}
