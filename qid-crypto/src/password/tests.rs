use super::*;

// Independently computed PBKDF2-HMAC-SHA256 fixture pins stored-hash compatibility.
const PBKDF2_TEST_HASH: &str =
    "$pbkdf2-sha256$i=100000$MDEyMzQ1Njc4OWFiY2RlZg$mUf20X-ZzWHTtUCVbW2FMJL_u8dULwn89X540zJ8fj0";

#[test]
fn password_hash_and_verify() {
    let password = "my-secure-password-123!";
    let hash = hash_password(password).expect("hashing failed");
    assert!(!hash.is_empty());
    assert!(hash.starts_with("$argon2id$"));
    assert!(verify_password(password, &hash).expect("verify failed"));
    assert!(!verify_password("wrong-password", &hash).expect("verify failed"));
}

#[test]
fn pbkdf2_rejects_iteration_counts_below_security_floor() {
    assert!(encode_pbkdf2_sha256_hash("legacy", b"0123456789abcdef", 99_999).is_err());
    let below_floor = PBKDF2_TEST_HASH.replace("i=100000", "i=99999");
    assert!(parse_pbkdf2_sha256_hash(&below_floor).is_err());
}

#[test]
fn password_credential_verifies_pbkdf2_and_requires_rehash() {
    let password = "legacy-password-123!";
    let hash = encode_pbkdf2_sha256_hash(password, b"0123456789abcdef", 100_000).unwrap();
    assert_eq!(hash, PBKDF2_TEST_HASH);
    let credential = PasswordCredential {
        user_id: "user-1".to_string(),
        hash,
        algorithm: PBKDF2_SHA256_ALGORITHM.to_string(),
    };

    let verified = verify_password_credential(password, &credential, None);

    assert!(verified.valid);
    assert!(verified.rehash_required);
    assert_eq!(verified.algorithm, PBKDF2_SHA256_ALGORITHM);
    assert!(!verify_password_credential("wrong", &credential, None).valid);
}

#[test]
fn unverifiable_credential_is_invalid_not_an_error() {
    let credential = PasswordCredential {
        user_id: "user-1".to_string(),
        hash: "$2b$12$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        algorithm: BCRYPT_ALGORITHM.to_string(),
    };
    let verified = verify_password_credential("password", &credential, None);
    assert!(!verified.valid);
    assert!(!verified.rehash_required);
    let unknown = PasswordCredential {
        user_id: "user-1".to_string(),
        hash: "not-a-hash".to_string(),
        algorithm: "unknown-algorithm".to_string(),
    };
    assert!(!verify_password_credential("password", &unknown, None).valid);
    assert!(!verify_password_credential("wrong", &unknown, None).valid);
}

#[test]
fn a_credential_at_another_cost_requires_a_rehash() {
    let password = "my-secure-password-123!";
    let cheap = Argon2idParams::new(8, 1, 1);
    let credential = PasswordCredential {
        user_id: "user-1".to_string(),
        hash: hash_password_with_params(password, &cheap).expect("hashing failed"),
        algorithm: ARGON2ID_ALGORITHM.to_string(),
    };

    let verified =
        verify_password_credential(password, &credential, Some(&Argon2idParams::new(16, 2, 1)));
    assert!(verified.valid);
    assert!(
        verified.rehash_required,
        "a credential hashed at another cost is rehashed"
    );

    let verified = verify_password_credential(password, &credential, Some(&cheap));
    assert!(verified.valid);
    assert!(
        !verified.rehash_required,
        "a credential hashed at the realm's cost is kept"
    );
}

#[test]
fn password_import_plan_accepts_supported_legacy_shapes_and_flags_online_bind() {
    // The import planner validates encoded shape; it does not need a fresh derivation.
    let pbkdf2_hash = PBKDF2_TEST_HASH.to_string();
    let records = vec![
        ImportedPasswordRecord {
            user_id: "argon".to_string(),
            algorithm: ARGON2ID_ALGORITHM.to_string(),
            hash: "$argon2id$present".to_string(),
        },
        ImportedPasswordRecord {
            user_id: "pbkdf2".to_string(),
            algorithm: PBKDF2_SHA256_ALGORITHM.to_string(),
            hash: pbkdf2_hash,
        },
        ImportedPasswordRecord {
            user_id: "bcrypt".to_string(),
            algorithm: BCRYPT_ALGORITHM.to_string(),
            hash: "$2b$12$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        },
        ImportedPasswordRecord {
            user_id: "ldap".to_string(),
            algorithm: LDAP_BIND_ALGORITHM.to_string(),
            hash: String::new(),
        },
    ];

    let plan = plan_password_import_migration(&records);

    assert_eq!(plan.total, 4);
    assert_eq!(plan.accepted, 4);
    assert_eq!(plan.rejected, 0);
    assert_eq!(plan.progressive_rehash_required, 3);
    assert_eq!(plan.online_bind_required, 1);
    assert!(
        plan.reasons
            .iter()
            .any(|reason| reason == "external_verifier_required:bcrypt:bcrypt")
    );
}
