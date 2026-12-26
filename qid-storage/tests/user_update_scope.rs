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
    assert!(
        repo.get_user_by_email(&"a".into(), "a@example.com")
            .await
            .unwrap()
            .is_none()
    );
    let stored = repo
        .get_user_by_email(&"a".into(), "A@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.id, original.id);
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
async fn invalid_file_account_bindings_fail_opening_without_rewriting() {
    use serde_json::json;
    let path = std::env::temp_dir().join(format!("qid-identity-{}.json", ulid::Ulid::new()));
    let name = path.to_str().unwrap();
    let repo = FileRepository::new(name).await.unwrap();
    repo.create_user(&user("first", "a")).await.unwrap();
    drop(repo);
    let seed: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    for case in [
        "duplicate email",
        "wrong user",
        "deadline",
        "credential",
        "duplicate client",
    ] {
        let mut fixture = seed.clone();
        let store = &mut fixture["store"];
        match case {
            "duplicate email" => store["users"]["second"] = json!(user("second", "a")),
            "wrong user" => store["users"]["first"]["id"] = json!("second"),
            "deadline" => store["users"]["first"]["locked_until"] = json!(u64::MAX),
            "credential" => {
                store["credentials_password"]["first"] =
                    json!({"user_id":"second","hash":"fixture","algorithm":"argon2id"})
            }
            _ => {
                for id in ["one", "two"] {
                    store["service_accounts"][id] =
                        json!({"id":id,"realm_id":"a","client_id":"client","created_at":1});
                }
            }
        }
        let before = serde_json::to_vec(&fixture).unwrap();
        std::fs::write(&path, &before).unwrap();
        assert!(FileRepository::new(name).await.is_err(), "{case}");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    std::fs::remove_file(path).unwrap();
}
