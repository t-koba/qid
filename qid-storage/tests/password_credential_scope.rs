#![cfg(test)]

mod support;

use qid_core::models::{PasswordCredential, User};
use qid_storage::{PasswordAttempt, PasswordOutcome, prelude::*};

fn credential(hash: &str, algorithm: &str) -> PasswordCredential {
    PasswordCredential {
        user_id: "shared".into(),
        hash: hash.into(),
        algorithm: algorithm.into(),
    }
}

fn account() -> User {
    User {
        id: "shared".into(),
        realm_id: "a".into(),
        email: Some("alice@example.com".into()),
        email_verified: true,
        display_name: None,
        failed_login_attempts: 0,
        locked_until: None,
        org: None,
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
    let mut user = account();
    assert!(repo.store_password_credential(&imported).await.is_err());
    let upgrade = |user: &User, cred: &PasswordCredential| PasswordAttempt {
        selected: user.clone(),
        credential: Some(cred.clone()),
        now: 100,
        outcome: PasswordOutcome::Verified {
            rehash: Some("new".into()),
        },
    };
    assert!(
        repo.finish_password_login(upgrade(&user, &imported))
            .await
            .is_err()
    );
    repo.create_user(&user).await.unwrap();
    assert!(
        repo.finish_password_login(upgrade(&user, &imported))
            .await
            .is_err()
    );
    assert!(
        repo.get_password_credential("shared")
            .await
            .unwrap()
            .is_none()
    );
    repo.store_password_credential(&imported).await.unwrap();
    assert!(
        repo.finish_password_login(upgrade(&user, &imported))
            .await
            .unwrap()
            .is_some()
    );
    let verified = repo
        .get_password_credential("shared")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(verified, credential("new", "argon2id"));
    // Two checks started from the same snapshot, with a profile edit in between.
    let failed = |now| PasswordAttempt {
        selected: user.clone(),
        credential: Some(verified.clone()),
        now,
        outcome: PasswordOutcome::Failed {
            max_attempts: 2,
            lockout_seconds: 10,
        },
    };
    let mut profile = user.clone();
    profile.display_name = Some("changed".into());
    repo.update_user(
        "a",
        &profile.id,
        qid_storage::UserPatch {
            display_name: profile.display_name.clone(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let (a, b) = tokio::join!(
        repo.finish_password_login(failed(90)),
        repo.finish_password_login(failed(90))
    );
    assert!(a.unwrap().is_none() && b.unwrap().is_none());
    let locked = repo.get_user_by_id("shared").await.unwrap().unwrap();
    assert_eq!(locked.display_name, profile.display_name);
    assert_eq!(
        (locked.failed_login_attempts, locked.locked_until),
        (2, Some(100))
    );
    let mut pending = upgrade(&user, &verified);
    pending.now = 99;
    assert!(matches!(
        repo.finish_password_login(pending).await,
        Err(qid_core::QidError::TooManyRequests { .. })
    ));
    assert!(
        repo.finish_password_login(failed(100))
            .await
            .unwrap()
            .is_none()
    );
    let fresh = repo.get_user_by_id("shared").await.unwrap().unwrap();
    assert_eq!((fresh.failed_login_attempts, fresh.locked_until), (1, None));
    let success = repo
        .finish_password_login(upgrade(&user, &verified))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(success.failed_login_attempts, 0);
    assert_eq!(success.display_name, profile.display_name);
    profile.email = Some("changed@example.com".into());
    repo.update_user(
        &profile.realm_id,
        &profile.id,
        qid_storage::UserPatch::mailbox(profile.email.clone(), Some(profile.email_verified)),
    )
    .await
    .unwrap();
    assert!(repo.finish_password_login(failed(101)).await.is_err());
    assert!(
        repo.finish_password_login(upgrade(&user, &verified))
            .await
            .is_err()
    );
    // Another writer replaces the password while the login computes its upgrade.
    for replacement in [credential("reset", "argon2id"), credential("new", "other")] {
        repo.store_password_credential(&replacement).await.unwrap();
        assert!(
            repo.finish_password_login(upgrade(&profile, &verified))
                .await
                .is_err()
        );
        assert_eq!(
            repo.get_password_credential("shared").await.unwrap(),
            Some(replacement)
        );
    }
    // Recreating the same ID in another realm must reject even a matching hash.
    repo.delete_user("shared", Some("a")).await.unwrap();
    let stale = upgrade(&user, &verified);
    user.realm_id = "b".into();
    repo.create_user(&user).await.unwrap();
    repo.store_password_credential(&verified).await.unwrap();
    assert!(repo.finish_password_login(stale).await.is_err());
    assert_eq!(
        repo.get_password_credential("shared").await.unwrap(),
        Some(verified)
    );
}

#[tokio::test]
async fn credential_rehash_scope_file() {
    let (repo, path) = support::file_repo_with_path("password-credential-scope").await;
    support::assert_staging_failure(&path, repo.create_user(&account())).await;
    assert!(
        repo.list_user_ids_after(&"a".into(), None, 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_scope(&repo).await;
    let before = repo.get_password_credential("shared").await.unwrap();
    support::assert_staging_failure(
        &path,
        repo.store_password_credential(&credential("replacement", "argon2id")),
    )
    .await;
    assert_eq!(
        repo.get_password_credential("shared").await.unwrap(),
        before
    );
}

#[tokio::test]
async fn credential_rehash_scope_sqlite() {
    let repo = support::sql_repo().await;
    assert_scope(&repo).await;
    repo.close().await;
}
