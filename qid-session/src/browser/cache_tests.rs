use super::*;
use qid_ops::{CacheBackendConfig, CacheBackendKind};

fn session(now: u64) -> Session {
    Session {
        id: "sid_sensitive_cookie_value".to_string(),
        realm_id: "corp".to_string(),
        user_id: "user-1".to_string(),
        auth_time: now,
        acr: Some("urn:qid:acr:password".to_string()),
        amr: vec!["password".to_string()],
        idle_expires_at: now + 60,
        absolute_expires_at: now + 3600,
        revoked: false,
        created_at: now,
        cnf: None,
    }
}

#[test]
fn session_cache_key_hashes_session_id() {
    let key = session_cache_key("sid_sensitive_cookie_value").unwrap();
    let rendered = key
        .render(&CacheBackendConfig {
            kind: CacheBackendKind::Redis,
            endpoints: vec!["redis://127.0.0.1:6379".to_string()],
            key_prefix: "qid".to_string(),
            ttl_seconds: 300,
        })
        .unwrap();

    assert!(rendered.starts_with("qid:session:"));
    assert!(!rendered.contains("sid_sensitive_cookie_value"));
}

#[test]
fn session_cache_put_uses_shorter_session_expiry_as_ttl() {
    let now = 1000;
    let cache_put = session_cache_put(&session(now), now).unwrap().unwrap();

    assert_eq!(cache_put.ttl_seconds, 60);
    let decoded = decode_cached_session(&cache_put.value, now)
        .unwrap()
        .unwrap();
    assert_eq!(decoded.id, "sid_sensitive_cookie_value");
}

#[test]
fn session_cache_skips_revoked_or_expired_sessions() {
    let now = 1000;
    let mut revoked = session(now);
    revoked.revoked = true;
    assert!(session_cache_put(&revoked, now).unwrap().is_none());

    let mut expired = session(now);
    expired.idle_expires_at = now - 1;
    assert!(session_cache_put(&expired, now).unwrap().is_none());

    let value = serde_json::to_vec(&expired).unwrap();
    assert!(decode_cached_session(&value, now).unwrap().is_none());
}
