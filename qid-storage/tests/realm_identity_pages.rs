mod support;

use qid_core::models::{ServiceAccount, User};
use qid_storage::prelude::*;

async fn check_pages(repo: &impl Repository) -> qid_core::error::QidResult<()> {
    for realm in ["a", "b"] {
        repo.create_realm(
            &"tenant".into(),
            &realm.into(),
            &format!("https://{realm}.example.com"),
            None,
        )
        .await?;
    }
    for (id, realm) in [("z", "a"), ("C", "b"), ("b", "a"), ("A", "a")] {
        repo.create_user(&User {
            id: id.into(),
            realm_id: realm.into(),
            email: Some(format!("{id}@example.com")),
            email_verified: false,
            display_name: None,
            failed_login_attempts: 0,
            locked_until: None,
            org: None,
        })
        .await?;
        repo.create_service_account(&ServiceAccount {
            id: id.into(),
            realm_id: realm.into(),
            client_id: format!("client-{id}"),
            description: None,
            created_at: 0,
        })
        .await?;
    }
    for (after, limit, expected) in [
        (None, 0, vec![]),
        (None, 2, vec!["A", "b"]),
        (Some("b"), 2, vec!["z"]),
        (Some("d"), 1, vec!["z"]),
        (Some("z"), 2, vec![]),
    ] {
        assert_eq!(
            repo.list_user_ids_after(&"a".into(), after, limit).await?,
            expected
        );
        assert_eq!(
            repo.list_service_account_ids_after("a", after, limit)
                .await?,
            expected
        );
    }
    let realm = &"a".into();
    assert_eq!(
        repo.list_user_emails_after(realm, Some("A@example.com"), 1)
            .await?,
        ["b@example.com"]
    );
    assert_eq!(
        repo.list_service_account_client_ids_after("a", Some("client-A"), 1)
            .await?,
        ["client-b"]
    );
    let mut user =
        repo.get_user_by_id("b")
            .await?
            .ok_or_else(|| qid_core::error::QidError::NotFound {
                resource: "user b".into(),
            })?;
    user.email = Some(" \t\u{2003}".into());
    repo.update_user(&user, Some("a")).await?;
    repo.delete_user("z", Some("a")).await?;
    repo.delete_service_account(Some("a"), "b").await?;
    assert_eq!(
        repo.list_user_emails_after(realm, None, 10).await?,
        ["A@example.com"]
    );
    assert_eq!(
        repo.list_service_account_client_ids_after("a", None, 10)
            .await?,
        ["client-A", "client-z"]
    );
    Ok(())
}

#[tokio::test]
async fn realm_identity_pages_are_exclusive_and_byte_sorted() -> qid_core::error::QidResult<()> {
    check_pages(&support::file_repo("identity-pages").await).await?;
    check_pages(&support::sql_repo().await).await
}
