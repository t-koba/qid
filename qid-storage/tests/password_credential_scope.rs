#![cfg(test)]

mod support;

use qid_core::models::{PasswordCredential, User};
use qid_storage::prelude::*;

fn credential(hash: &str, algorithm: &str) -> PasswordCredential {
    PasswordCredential {
        user_id: "shared".into(),
        hash: hash.into(),
        algorithm: algorithm.into(),
    }
}

async fn assert_scope(repo: &impl Repository) {
    for realm in ["a", "b"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await
        .unwrap();
    }
    let imported = credential("imported", "pbkdf2-sha256");
    assert!(!repo.rehash_password("a", &imported, "new").await.unwrap());
    let mut user = User {
        id: "shared".into(),
        realm_id: "a".into(),
        email: Some("alice@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
    };
    repo.create_user(&user).await.unwrap();
    assert!(!repo.rehash_password("a", &imported, "new").await.unwrap());
    assert!(
        repo.get_password_credential("shared")
            .await
            .unwrap()
            .is_none()
    );
    repo.store_password_credential(&imported).await.unwrap();
    assert!(!repo.rehash_password("b", &imported, "new").await.unwrap());
    assert!(repo.rehash_password("a", &imported, "new").await.unwrap());
    let verified = repo
        .get_password_credential("shared")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(verified, credential("new", "argon2id"));
    // Another writer replaces the password while the login computes its upgrade.
    for replacement in [credential("reset", "argon2id"), credential("new", "other")] {
        repo.store_password_credential(&replacement).await.unwrap();
        assert!(!repo.rehash_password("a", &verified, "stale").await.unwrap());
        assert_eq!(
            repo.get_password_credential("shared").await.unwrap(),
            Some(replacement)
        );
    }
    // Recreating the same ID in another realm must reject even a matching hash.
    repo.delete_user("shared", Some("a")).await.unwrap();
    user.realm_id = "b".into();
    repo.create_user(&user).await.unwrap();
    repo.store_password_credential(&verified).await.unwrap();
    assert!(!repo.rehash_password("a", &verified, "stale").await.unwrap());
    assert_eq!(
        repo.get_password_credential("shared").await.unwrap(),
        Some(verified)
    );
}

#[tokio::test]
async fn credential_rehash_scope_file() {
    let repo = support::file_repo("password-credential-scope").await;
    assert_scope(&repo).await;
}

#[tokio::test]
async fn credential_rehash_scope_sqlite() {
    let repo = support::sql_repo().await;
    assert_scope(&repo).await;
    repo.close().await;
}
