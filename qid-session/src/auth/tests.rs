use super::*;
use qid_core::config::PasswordConfig;
use qid_core::models::{PasswordCredential, User};
use qid_core::util;
use qid_crypto::{ARGON2ID_ALGORITHM, PBKDF2_SHA256_ALGORITHM};
use qid_storage::FileRepository;

async fn repository_with_user(password_hash: String, algorithm: &str) -> Arc<FileRepository> {
    let path = std::env::temp_dir().join(format!(
        "qid-session-auth-{}-{}.json",
        algorithm,
        util::now_seconds()
    ));
    let repo = Arc::new(
        FileRepository::new(path.to_str().expect("test path is not UTF-8"))
            .await
            .expect("file repository creation failed"),
    );
    repo.migrate()
        .await
        .expect("file repository migration failed");
    repo.create_realm(
        &"tenant-1".into(),
        &"corp".into(),
        "https://login.example.com",
        Some("Test realm"),
    )
    .await
    .expect("realm creation failed");
    repo.create_user(&User {
        id: "user-1".to_string(),
        realm_id: "corp".to_string(),
        email: Some("alice@example.com".to_string()),
        email_verified: true,
        display_name: Some("Alice".to_string()),
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    })
    .await
    .expect("user creation failed");
    repo.store_password_credential(&PasswordCredential {
        user_id: "user-1".to_string(),
        hash: password_hash,
        algorithm: algorithm.to_string(),
    })
    .await
    .expect("password credential creation failed");
    repo
}

#[tokio::test]
async fn password_auth_progressively_rehashes_imported_pbkdf2_credential() {
    let password = "legacy-password-123!";
    let legacy_hash = "$pbkdf2-sha256$i=100000$MDEyMzQ1Njc4OWFiY2RlZg$mUf20X-ZzWHTtUCVbW2FMJL_u8dULwn89X540zJ8fj0".to_string();
    let repo = repository_with_user(legacy_hash, PBKDF2_SHA256_ALGORITHM).await;
    let authenticator = Authenticator::new(
        repo.clone(),
        PasswordPolicy::from_config(&PasswordConfig::default()),
        Arc::new(FailureBudget::new()),
    );

    let result = authenticator
        .authenticate_password(&RealmId::from("corp"), "alice@example.com", password)
        .await
        .expect("password authentication failed");

    assert_eq!(result.user.id, "user-1");
    let stored = repo
        .get_password_credential("user-1")
        .await
        .expect("password credential lookup failed")
        .expect("password credential missing");
    assert_eq!(stored.algorithm, ARGON2ID_ALGORITHM);
    assert!(stored.hash.starts_with("$argon2id$"));
}
