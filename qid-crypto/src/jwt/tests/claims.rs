use super::*;

#[test]
fn refresh_expiration_values_sample_at_response_generation() {
    // Deadline/exp 600s after the issuance-time sample: reporting at a
    // sample taken 10s later (storage/signing delay) must shrink both
    // durations by the elapsed time, not replay the stale 600.
    assert_eq!(refresh_expiration_values(1000, 1600, 1600), (600, 600));
    assert_eq!(refresh_expiration_values(1010, 1600, 1600), (590, 590));
    // Past expiry both saturate at zero.
    assert_eq!(refresh_expiration_values(1700, 1600, 1600), (0, 0));
}

#[test]
fn jwt_claims_serialization() {
    let claims = JwtClaims {
        iss: Some("https://issuer.example.com".to_string()),
        sub: Some("user-123".to_string()),
        aud: Some(Audience::single("client-app".to_string())),
        exp: Some(2_000_000_000),
        nbf: Some(1_000_000_000),
        iat: Some(1_000_000_000),
        jti: Some("unique-jti".to_string()),
        extra: {
            let mut m = HashMap::new();
            m.insert("custom".to_string(), serde_json::json!("value"));
            m
        },
    };
    let json = serde_json::to_value(&claims).unwrap();
    assert_eq!(json["iss"], "https://issuer.example.com");
    assert_eq!(json["sub"], "user-123");
    assert_eq!(json["aud"], "client-app");
    assert_eq!(json["exp"], 2_000_000_000);
    assert_eq!(json["nbf"], 1_000_000_000);
    assert_eq!(json["iat"], 1_000_000_000);
    assert_eq!(json["jti"], "unique-jti");
    assert_eq!(json["custom"], "value");
    assert_eq!(json.as_object().unwrap().len(), 8);
}
