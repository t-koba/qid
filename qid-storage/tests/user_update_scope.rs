#![cfg(test)]

mod support;

use qid_core::{error::QidError, models::User};
use qid_storage::{FileRepository, prelude::*};

fn user(id: &str, realm: &str) -> User {
    User {
        id: id.into(),
        realm_id: realm.into(),
        email: Some(format!("{realm}@example.com")),
        email_verified: true,
        display_name: Some(format!("{realm} name")),
        failed_login_attempts: 7,
        locked_until: Some(12345),
        org: Some(format!("{realm} org")),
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
    let original = user("shared", "a");
    use qid_storage::UserPatch;
    let patch = || UserPatch::mailbox(Some("A@example.com".into()), None);
    assert!(matches!(
        repo.update_user("a", "shared", patch()).await,
        Err(QidError::NotFound { .. })
    ));
    repo.create_user(&original).await.unwrap();
    let (address, name) = tokio::join!(
        repo.update_user("a", "shared", patch()),
        repo.update_user(
            "a",
            "shared",
            UserPatch {
                display_name: Some("updated".into()),
                ..Default::default()
            }
        )
    );
    let (before, after) = address.unwrap();
    assert!(before.email_verified && !after.email_verified);
    name.unwrap();
    let stored = repo.get_user_by_id("shared").await.unwrap().unwrap();
    assert_eq!(stored.email.as_deref(), Some("A@example.com"));
    assert!(!stored.email_verified);
    assert_eq!(stored.display_name.as_deref(), Some("updated"));
    assert_eq!(stored.org, original.org);
    assert_eq!(stored.failed_login_attempts, original.failed_login_attempts);
    assert_eq!(stored.locked_until, original.locked_until);
    assert!(matches!(
        repo.update_user(
            "a",
            "shared",
            UserPatch {
                email_verified: Some(true),
                ..Default::default()
            }
        )
        .await,
        Err(QidError::BadRequest { .. })
    ));
    repo.delete_user("shared", Some("a")).await.unwrap();
    let replacement = user("shared", "b");
    repo.create_user(&replacement).await.unwrap();
    assert!(matches!(
        repo.update_user("a", "shared", patch()).await,
        Err(QidError::NotFound { .. })
    ));
    let stored = repo.get_user_by_id("shared").await.unwrap().unwrap();
    assert_eq!(stored.email, replacement.email);
    assert!(stored.email_verified);
}

#[tokio::test]
async fn scoped_update_contract_file_and_sql() {
    let sql = support::sql_repo().await;
    assert_scope(&sql).await;
    let file = support::file_repo("user-update-scope").await;
    assert_scope(&file).await;
}

#[tokio::test]
async fn legacy_file_email_ambiguity_fails_closed_without_changes() {
    let dir = std::env::temp_dir().join(format!("qid-user-email-legacy-{}", ulid::Ulid::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let seed_path = dir.join("seed.json");
    let repo = FileRepository::new(seed_path.to_str().unwrap())
        .await
        .unwrap();
    let first = user("first", "a");
    let mut peer = user("peer", "b");
    peer.email.clone_from(&first.email);
    let mut unique = user("unique", "a");
    unique.email = Some("unique@example.com".into());
    for record in [&first, &peer, &unique] {
        repo.create_user(record).await.unwrap();
    }
    assert_eq!(
        repo.get_user_by_email(&"a".into(), "a@example.com")
            .await
            .unwrap()
            .unwrap()
            .id,
        first.id
    );
    drop(repo);
    // Simulate legacy data that predates realm/email uniqueness on writes.
    let mut fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&seed_path).unwrap()).unwrap();
    let second = user("second", "a");
    fixture["store"]["users"][&second.id] = serde_json::to_value(&second).unwrap();
    let before = serde_json::to_vec_pretty(&fixture).unwrap();
    let path = dir.join("store.json");
    std::fs::write(&path, &before).unwrap();
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    assert!(matches!(
        repo.get_user_by_email(&"a".into(), "a@example.com").await,
        Err(QidError::Conflict { .. })
    ));
    for record in [&unique, &peer] {
        assert_eq!(
            serde_json::to_value(
                repo.get_user_by_email(
                    &record.realm_id.clone().into(),
                    record.email.as_ref().unwrap()
                )
                .await
                .unwrap()
                .unwrap()
            )
            .unwrap(),
            serde_json::to_value(record).unwrap()
        );
    }
    for (realm, email) in [("a", "missing@example.com"), ("missing", "a@example.com")] {
        assert!(
            repo.get_user_by_email(&realm.into(), email)
                .await
                .unwrap()
                .is_none()
        );
    }
    for record in [&first, &second, &peer, &unique] {
        assert_eq!(
            serde_json::to_value(repo.get_user_by_id(&record.id).await.unwrap().unwrap()).unwrap(),
            serde_json::to_value(record).unwrap()
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    drop(repo);
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    repo.delete_user(&first.id, Some("a")).await.unwrap();
    assert_eq!(
        repo.get_user_by_email(&"a".into(), "a@example.com")
            .await
            .unwrap()
            .unwrap()
            .id,
        second.id
    );
    drop(repo);
    std::fs::remove_dir_all(dir).unwrap();
}
