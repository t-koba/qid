use super::*;

#[test]
fn dpop_tampered_payload_signature_fails() {
    let signer = test_signer();
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "jti": "tampered-proof",
        "htm": "POST",
        "htu": "https://id.example.com/token",
        "iat": now,
    });
    let proof = build_jwt(&dpop_header(), &payload);
    let (header_and_payload, _signature) = proof
        .rsplit_once('.')
        .expect("proof should contain signature");
    let (header, _payload) = header_and_payload
        .split_once('.')
        .expect("proof should contain payload");
    let tampered_payload = serde_json::json!({
        "jti": "tampered-proof",
        "htm": "POST",
        "htu": "https://evil.example.com/token",
        "iat": now,
    });
    let tampered = format!(
        "{}.{}.{}",
        header,
        b64_encode_json(&tampered_payload),
        proof.rsplit_once('.').unwrap().1
    );
    let result = validate_dpop_proof(
        &DpopState::new(),
        &tampered,
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "tampered DPoP proof should fail");
}
