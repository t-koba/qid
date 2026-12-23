use super::*;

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
