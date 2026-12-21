use super::*;
use crate::{PBKDF2_SHA256_ALGORITHM, encode_pbkdf2_sha256_hash, verify_password};
use qid_core::config::{Argon2idCostConfig, PasswordPepperConfig};

fn config(active: &str, ids: &[&str]) -> PasswordConfig {
    PasswordConfig {
        argon2id: Argon2idCostConfig {
            memory_kib: 8,
            time_cost: 1,
            parallelism: 1,
        },
        pepper: Some(PasswordPepperConfig {
            active: active.into(),
            keys: ids
                .iter()
                .map(|id| {
                    (
                        id.to_string(),
                        PasswordSecretSource::Env {
                            env: id.to_string(),
                        },
                    )
                })
                .collect(),
        }),
        ..Default::default()
    }
}

fn resolve(config: &PasswordConfig, bytes: &[u8]) -> CredentialContext {
    CredentialContext::resolve_with(config, |_| Ok(Zeroizing::new(bytes.to_vec()))).unwrap()
}

fn credential(hash: String) -> PasswordCredential {
    PasswordCredential {
        user_id: "test-user".into(),
        algorithm: ARGON2ID_ALGORITHM.into(),
        hash,
    }
}

#[test]
fn native_tag_selects_exact_secret_without_fallback_or_disclosure() {
    let realm_config = config("key1", &["key1"]);
    let owner = resolve(&realm_config, b"test-only-pepper-bytes");
    let credential = credential(owner.hash("password").unwrap());
    assert!(credential.hash.contains("keyid=a2V5MQ"));
    assert!(!credential.hash.contains("test-only-pepper-bytes"));
    assert_eq!(owner.verify("password", &credential), (true, false));
    assert_eq!(owner.verify("wrong", &credential), (false, false));
    let cross_realm = resolve(&realm_config, b"different-realm-secret");
    assert_eq!(cross_realm.verify("password", &credential), (false, false));
    let absent_key = resolve(&config("key2", &["key2"]), b"test-only-pepper-bytes");
    assert_eq!(absent_key.verify("password", &credential), (false, false));
    let disabled = CredentialContext::unpeppered(Argon2idParams::new(8, 1, 1));
    assert_eq!(disabled.verify("password", &credential), (false, false));
    assert!(!verify_password("password", &credential.hash).unwrap());
    assert!(!verify_password_credential("password", &credential, None).valid);
    for value in ["!", "", "dG9vLWxvbmcta2V5", "a2V5Mg"] {
        let malformed = PasswordCredential {
            hash: credential
                .hash
                .replace("keyid=a2V5MQ", &format!("keyid={value}")),
            ..credential.clone()
        };
        assert_eq!(owner.verify("password", &malformed), (false, false));
        assert!(!verify_password_credential("password", &malformed, None).valid);
    }
}

#[test]
fn retained_keys_and_untagged_imports_migrate_to_active_key_and_cost() {
    let old = resolve(&config("old", &["old"]), b"test-old");
    let rotated_config = config("new", &["old", "new"]);
    let rotated = CredentialContext::resolve_with(&rotated_config, |source| {
        let PasswordSecretSource::Env { env } = source else {
            unreachable!()
        };
        Ok(Zeroizing::new(if env == "old" {
            b"test-old".to_vec()
        } else {
            b"test-new".to_vec()
        }))
    })
    .unwrap();
    let old_credential = credential(old.hash("password").unwrap());
    assert_eq!(rotated.verify("password", &old_credential), (true, true));
    let current = credential(rotated.hash("password").unwrap());
    assert_eq!(rotated.verify("password", &current), (true, false));
    assert_eq!(old.verify("password", &current), (false, false));
    let unpeppered = CredentialContext::unpeppered(Argon2idParams::new(8, 1, 1));
    let legacy = credential(unpeppered.hash("password").unwrap());
    assert_eq!(unpeppered.verify("password", &legacy), (true, false));
    assert_eq!(rotated.verify("password", &legacy), (true, true));
    let imported = PasswordCredential {
        hash: encode_pbkdf2_sha256_hash("password", b"0123456789abcdef", 100_000).unwrap(),
        algorithm: PBKDF2_SHA256_ALGORITHM.into(),
        ..legacy
    };
    assert_eq!(rotated.verify("password", &imported), (true, true));
    let mut higher_cost = rotated_config.clone();
    higher_cost.argon2id.memory_kib = 16;
    let higher = resolve(&higher_cost, b"test-new");
    assert_eq!(higher.verify("password", &current), (true, true));
}

#[test]
fn configured_sources_are_required_validated_and_errors_are_redacted() {
    let valid = config("key1", &["key1"]);
    assert!(CredentialContext::resolve_with(&valid, |_| Ok(Zeroizing::new(Vec::new()))).is_err());
    let error = CredentialContext::resolve_with(&valid, |_| {
        Err(QidError::Config {
            message: "secret-test-canary".into(),
        })
    })
    .err()
    .unwrap();
    assert!(!format!("{error:?}").contains("secret-test-canary"));
    for invalid in [
        config("missing", &["key1"]),
        config("", &[""]),
        config("123456789", &["123456789"]),
    ] {
        assert!(
            CredentialContext::resolve_with(&invalid, |_| panic!(
                "invalid config must not read sources"
            ))
            .is_err()
        );
    }
    let mut invalid = valid.clone();
    invalid.pepper.as_mut().unwrap().keys.insert(
        "key1".into(),
        PasswordSecretSource::Env {
            env: "bad=name".into(),
        },
    );
    assert!(invalid.validate("test").is_err());
    // No global environment mutation: a unique name cannot have been provisioned.
    let mut missing = valid;
    missing.pepper.as_mut().unwrap().keys.insert(
        "key1".into(),
        PasswordSecretSource::Env {
            env: format!("QID_TEST_ABSENT_{}", rand::random::<u64>()),
        },
    );
    assert!(CredentialContext::resolve(&missing).is_err());
}

#[test]
fn file_sources_are_snapshotted_verbatim_and_zero_length_is_rejected() {
    let path = std::env::temp_dir().join(format!("qid-pepper-{}", rand::random::<u64>()));
    let mut config = config("key1", &["key1"]);
    config.pepper.as_mut().unwrap().keys.insert(
        "key1".into(),
        PasswordSecretSource::File {
            file: path.to_str().unwrap().into(),
        },
    );
    assert!(CredentialContext::resolve(&config).is_err());
    std::fs::write(&path, b"test-only-secret\n").unwrap();
    let snapshot = CredentialContext::resolve(&config).unwrap();
    let credential = credential(snapshot.hash("password").unwrap());
    std::fs::write(&path, b"test-only-secret").unwrap();
    assert_eq!(snapshot.verify("password", &credential), (true, false));
    assert_eq!(
        CredentialContext::resolve(&config)
            .unwrap()
            .verify("password", &credential),
        (false, false)
    );
    std::fs::write(&path, b"").unwrap();
    assert!(CredentialContext::resolve(&config).is_err());
    std::fs::remove_file(path).unwrap();
}
