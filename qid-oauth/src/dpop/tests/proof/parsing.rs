use super::*;

#[test]
fn dpop_invalid_jwt_format_fails() {
    let signer = test_signer();
    let result = validate_dpop_proof(
        &DpopState::new(),
        "not-a-jwt",
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "invalid JWT should fail");
}

#[test]
fn dpop_invalid_base64_fails() {
    let signer = test_signer();
    let result = validate_dpop_proof(
        &DpopState::new(),
        "!!!.payload.sig",
        "POST",
        "https://id.example.com/token",
        None,
        &signer,
    );
    assert!(result.is_err(), "invalid base64 should fail");
}

// ── extract_dpop_jkt tests ─────────────────────────────────────────

#[test]
fn dpop_parse_rejects_duplicate_header_and_payload_members() {
    use base64::Engine;
    fn raw_token(header_json: &str, payload_json: &str) -> String {
        let header =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let payload =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
        format!("{header}.{payload}.sig")
    }
    let payload =
        r#"{"jti":"x","htm":"POST","htu":"https://id.example.com/token","iat":1700000000}"#;
    let duplicate_header = r#"{"typ":"dpop+jwt","typ":"JWT","alg":"ES256"}"#;
    let err = super::super::super::parse_jwt_unverified(&raw_token(duplicate_header, payload))
        .unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT header"),
        "duplicate header member must be rejected with header wording: {err:?}"
    );
    let nested_duplicate_header =
        r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","kty":"RSA"}}"#;
    let err =
        super::super::super::parse_jwt_unverified(&raw_token(nested_duplicate_header, payload))
            .unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT header"),
        "nested duplicate header member must be rejected: {err:?}"
    );
    let header = r#"{"typ":"dpop+jwt","alg":"ES256"}"#;
    let duplicate_payload = r#"{"jti":"a","jti":"b","htm":"POST","htu":"https://id.example.com/token","iat":1700000000}"#;
    let err = super::super::super::parse_jwt_unverified(&raw_token(header, duplicate_payload))
        .unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT payload"),
        "duplicate payload member must be rejected with payload wording: {err:?}"
    );
}
