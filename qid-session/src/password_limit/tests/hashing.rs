use super::*;

#[test]
fn shared_keys_hold_hashes_never_raw_material() {
    assert_eq!(
        PasswordAttemptLimiter::account_cache_key("corp", "alice@example.com"),
        format!(
            "pwd-admit:v1:acct:{:x}",
            Sha256::digest(
                PasswordAttemptLimiter::user_key("corp", "alice@example.com").as_bytes()
            )
        )
    );
    let realm_key = PasswordAttemptLimiter::realm_cache_key("corp");
    assert!(realm_key.starts_with("pwd-admit:v1:realm:"));
    assert!(!realm_key.contains("corp"));
    let account_key = PasswordAttemptLimiter::account_cache_key("corp", "alice@example.com");
    assert!(!account_key.contains("alice"));
    assert!(!account_key.contains("corp"));
    // Length-prefixing keeps colon realms apart before hashing.
    assert_ne!(
        PasswordAttemptLimiter::account_cache_key("a:b", "c"),
        PasswordAttemptLimiter::account_cache_key("a", "b:c")
    );
}
