use super::*;

#[test]
fn device_metadata_limit_counts_unicode_scalar_values() {
    assert!(valid_push_device_metadata(&"é".repeat(64)));
    assert!(!valid_push_device_metadata(&"é".repeat(65)));
    assert!(!valid_push_device_metadata(&"x".repeat(65)));
    assert!(!valid_push_device_metadata(" phone"));
    assert!(!valid_push_device_metadata(
        "phone
"
    ));
}

#[test]
fn push_lifecycle_rejects_mixed_or_completed_proof_state() {
    let a = serde_json::json!({
        "id": "device", "realm_id": "realm", "user_id": "owner",
        "destination": "destination", "device_name": "Phone", "device_platform": "android",
        "public_jwk": {"kty": "OKP", "crv": "Ed25519", "x": "x"},
        "created_at": 100, "revoked_at": null
    });
    let pending = serde_json::json!({
        "authenticator": a, "nonce_verifier": "a".repeat(64),
        "expires_at": 200, "max_attempts": 2, "attempt_count": 0
    });
    let mut completed = pending.clone();
    completed["completed_at"] = serde_json::json!(110);
    assert!(serde_json::from_value::<PushRegistrationChallenge>(completed).is_err());
    for (state, record) in [("pending", pending), ("enrolled", a)] {
        let row = serde_json::json!({"state": state, "record": record});
        let decoded: PushAuthenticatorRecord = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), row);
        let mut mixed = row.clone();
        mixed["record"]["completed_at"] = serde_json::json!(110);
        assert!(serde_json::from_value::<PushAuthenticatorRecord>(mixed).is_err());
        let mut extra = row.clone();
        extra["pending"] = serde_json::json!({"nonce_verifier": "a".repeat(64)});
        assert!(serde_json::from_value::<PushAuthenticatorRecord>(extra).is_err());
        let mut unknown = row;
        unknown["state"] = serde_json::json!("unknown");
        assert!(serde_json::from_value::<PushAuthenticatorRecord>(unknown).is_err());
    }
}

#[test]
fn push_jwk_rejects_private_and_unknown_parameters() {
    for value in [
        serde_json::json!({"kty":"EC", "crv":"P-256", "x":"x", "y":"y", "d":"secret"}),
        serde_json::json!({"kty":"RSA", "n":"n", "e":"e", "p":"secret"}),
        serde_json::json!({"kty":"OKP", "crv":"Ed25519", "x":"x", "extra":"secret"}),
        serde_json::json!({"kty":"oct", "k":"secret"}),
    ] {
        assert!(serde_json::from_value::<PushPublicJwk>(value).is_err());
    }
    let key = PushPublicJwk::EC {
        crv: "P-256".into(),
        x: "x".into(),
        y: "y".into(),
    };
    assert_eq!(
        serde_json::from_value::<PushPublicJwk>(serde_json::to_value(&key).unwrap()).unwrap(),
        key
    );
    assert!(serde_json::from_str::<PushPurpose>("\"registration\"").is_err());
}
