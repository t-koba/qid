use super::super::extract_private_key_jwt_at as extract_private_key_jwt;
use super::*;

// ── private_key_jwt tests ──────────────────────────────────────────

#[test]
fn valid_private_key_jwt_succeeds() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
        "iat": now,
        "jti": "client-jti-1",
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(
        result.is_ok(),
        "valid private_key_jwt should succeed: {:?}",
        result
    );
}

#[test]
fn private_key_jwt_wrong_iss_fails() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "wrong-client",
        "sub": "wrong-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(result.is_err(), "wrong iss should fail");
}

#[test]
fn private_key_jwt_wrong_sub_fails() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "other-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(result.is_err(), "wrong sub should fail");
}

#[test]
fn private_key_jwt_wrong_aud_fails() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://evil.com/token",
        "exp": now + 3600,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(result.is_err(), "wrong aud should fail");
}

#[test]
fn private_key_jwt_expired_fails() {
    let now = qid_core::util::now_seconds();
    let old_exp = now - 10;
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": old_exp,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(result.is_err(), "expired assertion should fail");
}

#[test]
fn private_key_jwt_missing_iss_fails() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(result.is_err(), "missing iss should fail");
}

#[test]
fn private_key_jwt_tampered_payload_signature_fails() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let (header_and_payload, signature) = jwt
        .rsplit_once('.')
        .expect("client assertion should contain signature");
    let (header, _payload) = header_and_payload
        .split_once('.')
        .expect("client assertion should contain payload");
    let tampered_payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
        "scope": "admin",
    });
    let tampered = format!(
        "{header}.{}.{signature}",
        b64_encode_json(&tampered_payload)
    );
    let result = extract_private_key_jwt(
        &tampered,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        now,
    );
    assert!(
        result.is_err(),
        "tampered client assertion should fail signature validation"
    );
}

#[test]
fn private_key_jwt_jti_replay_detected() {
    let now = qid_core::util::now_seconds();
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": now + 3600,
        "iat": now,
        "jti": "unique-client-jti",
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);

    let state = DpopState::new();
    let r1 = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &state,
        now,
    );
    assert!(r1.is_ok(), "first use with fresh jti should succeed");

    let r2 = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &state,
        now,
    );
    assert!(
        r2.is_err(),
        "second use with same jti should fail (replay detected)"
    );
}

#[test]
fn private_key_jwt_replay_lives_until_verified_exp() {
    use qid_core::cache::{MemoryCache, SharedCache};
    use std::sync::{Arc, Mutex};

    struct TtlRecordingCache {
        inner: MemoryCache,
        ttls: Mutex<Vec<(String, u64)>>,
    }

    impl TtlRecordingCache {
        fn new() -> Self {
            Self {
                inner: MemoryCache::new(),
                ttls: Mutex::new(Vec::new()),
            }
        }
    }

    impl SharedCache for TtlRecordingCache {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.inner.get(key)
        }

        fn set(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl_seconds: u64,
        ) -> qid_core::error::QidResult<()> {
            self.inner.set(key, value, ttl_seconds)
        }

        fn set_if_absent(
            &self,
            key: &str,
            value: Vec<u8>,
            ttl_seconds: u64,
        ) -> qid_core::error::QidResult<bool> {
            self.ttls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((key.to_string(), ttl_seconds));
            self.inner.set_if_absent(key, value, ttl_seconds)
        }

        fn delete(&self, key: &str) {
            self.inner.delete(key);
        }

        fn take(&self, key: &str) -> Option<Vec<u8>> {
            self.inner.take(key)
        }
    }

    const T: u64 = 1_700_000_000;
    const EXP: u64 = T + 3600;
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": EXP,
        "iat": T,
        "jti": "exp-scoped-jti-1",
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let cache = Arc::new(TtlRecordingCache::new());
    let state = DpopState::assertion_replay(cache.clone());

    let first = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &state,
        T,
    );
    assert!(first.is_ok(), "first use at T should succeed: {first:?}");
    // Replay TTL must cover the verified exp, not the 60s DPoP window.
    let ttls = cache.ttls.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(ttls.len(), 1, "expected one replay entry, got {ttls:?}");
    assert_eq!(
        ttls[0].1, 3600,
        "replay TTL must equal exp-now, got {ttls:?}"
    );
    drop(ttls);

    let replay = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &state,
        T + 61,
    );
    assert!(replay.is_err(), "replay at T+61 must fail");
    assert!(
        replay.unwrap_err().message().contains("already used"),
        "replay error must be protocol-appropriate"
    );

    let other_payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": EXP,
        "iat": T,
        "jti": "exp-scoped-jti-2",
    });
    let other_jwt = build_jwt(&private_key_jwt_header(), &other_payload);
    let other = extract_private_key_jwt(
        &other_jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &state,
        T + 61,
    );
    assert!(
        other.is_ok(),
        "distinct JTI at T+61 should succeed: {other:?}"
    );
}

#[test]
fn private_key_jwt_rejects_exp_at_now_boundary() {
    const T: u64 = 1_700_000_000;
    let payload = serde_json::json!({
        "iss": "my-client",
        "sub": "my-client",
        "aud": "https://id.example.com",
        "exp": T,
        "iat": T,
        "jti": "boundary-jti",
    });
    let jwt = build_jwt(&private_key_jwt_header(), &payload);
    let result = extract_private_key_jwt(
        &jwt,
        "my-client",
        "https://id.example.com",
        &private_key_jwt_jwks(),
        &DpopState::new(),
        T,
    );
    assert!(result.is_err(), "exp == now must be rejected");
}

#[test]
fn private_key_jwt_accepts_only_one_exact_issuer_audience() {
    let now = qid_core::util::now_seconds();
    for (aud, expected) in [
        (serde_json::json!("https://id.example.com"), true),
        (serde_json::json!(["https://id.example.com"]), true),
        (serde_json::json!([]), false),
        (serde_json::json!([1]), false),
        (
            serde_json::json!(["https://id.example.com", "https://other.example.com"]),
            false,
        ),
        (serde_json::json!("https://id.example.com/token"), false),
        (serde_json::Value::Null, false),
    ] {
        let payload = serde_json::json!({"iss":"my-client", "sub":"my-client", "aud":aud, "exp":now+60, "jti":"aud-test"});
        let jwt = build_jwt(&private_key_jwt_header(), &payload);
        let result = extract_private_key_jwt(
            &jwt,
            "my-client",
            "https://id.example.com",
            &private_key_jwt_jwks(),
            &DpopState::new(),
            now,
        );
        assert_eq!(result.is_ok(), expected, "aud={aud}");
    }
}
