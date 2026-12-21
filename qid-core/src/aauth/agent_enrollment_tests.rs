use super::AgentEnrollment;
use serde_json::json;

fn enrollment() -> AgentEnrollment {
    AgentEnrollment {
        realm_id: "r".into(),
        person_server_issuer: "https://ps.example.com".into(),
        agent_id: "aauth:local@example.com".into(),
        user_id: "u".into(),
        public_key_jwk: json!({"kty": "OKP", "crv": "Ed25519", "x": "abc"}),
        created_at_epoch_seconds: 10,
        expires_at_epoch_seconds: 20,
        revoked_at_epoch_seconds: None,
    }
}

#[test]
fn valid_enrollment_accepts_public_chain_and_revocation_at_bounds() {
    let mut valid = enrollment();
    valid.public_key_jwk = json!({"kty": "RSA", "n": "x", "e": "AQAB", "x5c": ["cert"]});
    valid.validate().unwrap();
    for revoked in [10, 15, 20] {
        let mut revoked_enrollment = enrollment();
        revoked_enrollment.revoked_at_epoch_seconds = Some(revoked);
        revoked_enrollment.validate().unwrap();
        assert!(!revoked_enrollment.is_usable_at(15));
    }
}

#[test]
fn enrollment_rejects_blank_and_untrimmed_owners() {
    for field in ["realm_id", "person_server_issuer", "agent_id", "user_id"] {
        for value in ["", " ", " r", "r "] {
            let mut invalid = enrollment();
            match field {
                "realm_id" => invalid.realm_id = value.into(),
                "person_server_issuer" => {
                    invalid.person_server_issuer = if value.trim().is_empty() {
                        value.into()
                    } else {
                        // Keep the issuer strict-form check out of this case.
                        "https://ps.example.com ".into()
                    };
                }
                "agent_id" => invalid.agent_id = value.into(),
                _ => invalid.user_id = value.into(),
            }
            assert!(invalid.validate().is_err(), "{field}={value:?}");
        }
    }
}

#[test]
fn enrollment_rejects_non_strict_issuer_forms() {
    for issuer in [
        "http://ps.example.com",
        "https://PS.example.com",
        "https://ps.example.com/",
        "https://ps.example.com:443",
        "https://ps.example.com/path",
        "not-a-url",
    ] {
        let mut invalid = enrollment();
        invalid.person_server_issuer = issuer.into();
        assert!(invalid.validate().is_err(), "{issuer}");
    }
}

#[test]
fn enrollment_rejects_malformed_agent_ids() {
    for agent_id in [
        "local@example.com",
        "aauth:",
        "aauth:local",
        "aauth:@example.com",
        "aauth:local@",
        "aauth:local@a@b",
        "aauth:lo cal@example.com",
        "aauth:local@exam ple.com",
    ] {
        let mut invalid = enrollment();
        invalid.agent_id = agent_id.into();
        assert!(invalid.validate().is_err(), "{agent_id}");
    }
}

#[test]
fn enrollment_rejects_bad_windows_and_revocation_before_creation() {
    for (created, expires, revoked) in [
        (20, 20, None),
        (21, 20, None),
        (10, 20, Some(9)),
        (10, u64::MAX, None),
        (u64::MAX, u64::MAX, None),
    ] {
        let mut invalid = enrollment();
        invalid.created_at_epoch_seconds = created;
        invalid.expires_at_epoch_seconds = expires;
        invalid.revoked_at_epoch_seconds = revoked;
        assert!(
            invalid.validate().is_err(),
            "{created}/{expires}/{revoked:?}"
        );
    }
}

#[test]
fn enrollment_rejects_non_public_or_oversized_jwks() {
    for jwk in [
        json!("not-an-object"),
        json!([]),
        json!({}),
        json!({"kty": ""}),
        json!({"kty": "  "}),
        json!({"kty": 1}),
        json!({"kty": "oct", "k": "secret"}),
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "d": "secret"}),
        json!({"kty": "EC", "x": "x", "y": "y", "p": "p"}),
        json!({"kty": "EC", "x": "x", "y": "y", "q": "q"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "dp": "s"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "dq": "s"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": "x", "qi": "s"}),
        // RSA multi-prime `oth` carries private prime material
        // (RFC 7518 6.3.2.7), including when nested names look benign.
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": [{"r": "prime", "d": "exp", "t": "coef"}]}),
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": []}),
        // Private parameters nested in arrays/objects are still private.
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "x5c": [{"d": "nested"}]}),
        json!({"kty": "RSA", "n": "x", "e": "AQAB", "extra": {"deep": [{"k": "nested"}]}}),
    ] {
        let mut invalid = enrollment();
        invalid.public_key_jwk = jwk.clone();
        assert!(invalid.validate().is_err(), "{jwk}");
    }
    let mut oversized = enrollment();
    oversized.public_key_jwk =
        json!({"kty": "oct", "x": "a".repeat(super::AAUTH_AGENT_JWK_MAX_BYTES)});
    assert!(oversized.validate().is_err());
}

#[test]
fn revocation_transition_ignores_legacy_key_shape() {
    // A key accepted by earlier, looser enrollment rules (e.g. an RSA
    // JWK carrying `oth: []`) must remain revocable even though full
    // validation rejects it now.
    let mut legacy = enrollment();
    legacy.public_key_jwk = serde_json::json!({"kty": "RSA", "n": "x", "e": "AQAB", "oth": []});
    assert!(legacy.validate().is_err());
    assert!(legacy.validate_revocation(15).is_ok());
    assert!(legacy.validate_revocation(10).is_ok());
    assert!(legacy.validate_revocation(9).is_err());
    assert!(legacy.validate_revocation(u64::MAX).is_err());
}

#[test]
fn enrollment_usability_follows_window_and_revocation() {
    let valid = enrollment();
    assert!(!valid.is_usable_at(9));
    assert!(valid.is_usable_at(10));
    assert!(valid.is_usable_at(19));
    assert!(!valid.is_usable_at(20));
    let mut revoked = enrollment();
    revoked.revoked_at_epoch_seconds = Some(15);
    assert!(!revoked.is_usable_at(10));
    assert!(!revoked.is_usable_at(15));
}
