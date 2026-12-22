use super::super::{
    dpop_jkt_from_proof, extract_dpop_header, extract_dpop_jkt, validate_dpop_proof,
};
use super::*;

// ── DPoP validation tests ──────────────────────────────────────────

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

#[test]
fn dpop_proof_with_private_jwk_members_is_rejected() {
    let signer = test_signer();
    let htu = "https://id.example.com/token";
    let payload = serde_json::json!({
        "jti": "private-jwk-proof",
        "htm": "POST",
        "htu": htu,
        "iat": now_seconds(),
    });
    let public_header = dpop_header();
    let public_header_json =
        serde_json::to_string(&public_header).expect("header serialization failed");

    for member in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        let mut header = public_header.clone();
        header["jwk"][member] = serde_json::json!("private-material");
        let proof = build_jwt_with_raw_header(
            &serde_json::to_string(&header).expect("header serialization failed"),
            &payload,
        );
        assert!(
            matches!(
                validate_dpop_proof(&DpopState::new(), &proof, "POST", htu, None, &signer),
                Err(QidError::BadRequest { .. })
            ),
            "jwk member {member} must be rejected"
        );
        assert!(
            matches!(
                dpop_jkt_from_proof(&proof),
                Err(QidError::BadRequest { .. })
            ),
            "jkt extraction must reject jwk member {member}"
        );
    }

    // An escaped JSON member name still decodes to a forbidden member.
    let escaped_header =
        public_header_json.replace("\"kid\":", "\"\\u0064\":\"private-material\",\"kid\":");
    assert_ne!(
        escaped_header, public_header_json,
        "escaped member was not inserted"
    );
    let escaped_proof = build_jwt_with_raw_header(&escaped_header, &payload);
    assert!(matches!(
        validate_dpop_proof(
            &DpopState::new(),
            &escaped_proof,
            "POST",
            htu,
            None,
            &signer
        ),
        Err(QidError::BadRequest { .. })
    ));
    assert!(matches!(
        dpop_jkt_from_proof(&escaped_proof),
        Err(QidError::BadRequest { .. })
    ));

    // A public-only JWK remains usable on both paths.
    let public_proof = build_jwt(&public_header, &payload);
    assert_eq!(
        validate_dpop_proof(&DpopState::new(), &public_proof, "POST", htu, None, &signer).unwrap(),
        "private-jwk-proof"
    );
    assert!(dpop_jkt_from_proof(&public_proof).is_ok());
}

#[test]
fn dpop_proof_with_jwk_key_type_mismatching_alg_is_rejected() {
    use p256::{
        ecdsa::{Signature, SigningKey, signature::Signer},
        pkcs8::DecodePrivateKey,
    };
    let signer = test_signer();
    let htu = "https://id.example.com/token";
    let payload = serde_json::json!({
        "jti": "mixed-kty-proof",
        "htm": "POST",
        "htu": htu,
        "iat": now_seconds(),
    });

    // The attacker signs with their own P-256 key but presents an RSA-looking
    // JWK carrying the victim's n/e and the attacker's x/y. The token jkt comes
    // from kty members (n/e), while signature verification uses alg members
    // (x/y), so the two can disagree without an explicit kty/alg check.
    let attacker = generate_es256("attacker-dpop-key").expect("DPoP key generation failed");
    let header = serde_json::json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "RSA",
            "n": "victim-rsa-modulus",
            "e": "AQAB",
            "x": attacker.public_jwk.x,
            "y": attacker.public_jwk.y,
            "alg": "ES256",
        },
    });
    let input = format!("{}.{}", b64_encode_json(&header), b64_encode_json(&payload));
    let signature: Signature = SigningKey::from_pkcs8_pem(&attacker.private_pem)
        .unwrap()
        .sign(input.as_bytes());
    let mixed_proof = format!(
        "{input}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.to_bytes())
    );

    // The thumbprint follows the RSA kty members, not the signing key.
    let presented_jkt = dpop_jkt_from_proof(&mixed_proof).unwrap();
    let genuine_jkt = dpop_jkt_from_proof(&build_jwt(&dpop_header(), &payload)).unwrap();
    assert_ne!(
        presented_jkt, genuine_jkt,
        "mixed JWK must present a thumbprint derived from the RSA kty members"
    );

    let result = validate_dpop_proof(&DpopState::new(), &mixed_proof, "POST", htu, None, &signer);
    assert!(
        result.is_err(),
        "JWK with kty mismatch must be rejected even when its signature verifies: {:?}",
        result
    );
}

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
fn extract_valid_dpop_header() {
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJhIn0.AAAA";
    let result = extract_dpop_jkt(token);
    assert!(result.is_ok(), "valid DPoP header should succeed");
    assert_eq!(result.unwrap(), token);
}

#[test]
fn extract_prefixed_dpop_header_rejected() {
    let token = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJhIn0.AAAA";
    let result = extract_dpop_jkt(&format!("DPoP {token}"));
    assert!(result.is_err(), "DPoP prefix is not RFC 9449 wire format");
}

#[test]
fn extract_dpop_header_empty_token() {
    let result = extract_dpop_jkt("DPoP ");
    assert!(result.is_err(), "empty token should fail");
}

#[test]
fn extract_dpop_header_no_space() {
    let result = extract_dpop_jkt("DPoPtoken");
    assert!(result.is_err(), "non-JWT proof should fail");
}

#[test]
fn non_utf8_dpop_header_is_rejected() {
    let mut headers = HeaderMap::new();
    headers.insert("dpop", HeaderValue::from_bytes(&[0xff]).unwrap());
    assert!(matches!(
        extract_dpop_header(&headers),
        Err(QidError::BadRequest { .. })
    ));
}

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
    let err =
        super::super::parse_jwt_unverified(&raw_token(duplicate_header, payload)).unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT header"),
        "duplicate header member must be rejected with header wording: {err:?}"
    );
    let nested_duplicate_header =
        r#"{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","kty":"RSA"}}"#;
    let err = super::super::parse_jwt_unverified(&raw_token(nested_duplicate_header, payload))
        .unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT header"),
        "nested duplicate header member must be rejected: {err:?}"
    );
    let header = r#"{"typ":"dpop+jwt","alg":"ES256"}"#;
    let duplicate_payload = r#"{"jti":"a","jti":"b","htm":"POST","htu":"https://id.example.com/token","iat":1700000000}"#;
    let err =
        super::super::parse_jwt_unverified(&raw_token(header, duplicate_payload)).unwrap_err();
    assert!(
        err.message().contains("invalid JSON in JWT payload"),
        "duplicate payload member must be rejected with payload wording: {err:?}"
    );
}
