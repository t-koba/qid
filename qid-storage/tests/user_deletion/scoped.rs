use super::*;

async fn scoped_user_delete(repo: &impl Repository) {
    use qid_core::error::QidError;
    seed(repo).await;
    repo.create_realm(
        &"tenant".into(),
        &"other".into(),
        "https://other.example.com",
        None,
    )
    .await
    .unwrap();
    for (id, realm) in [("target", "other"), ("missing", "realm")] {
        assert!(matches!(
            repo.delete_user(id, Some(realm)).await,
            Err(QidError::NotFound { .. })
        ));
    }
    // Check direct and indirectly linked dependents before any authorized deletion.
    assert!(repo.get_user_by_id("target").await.unwrap().is_some());
    assert!(
        repo.get_password_credential("target")
            .await
            .unwrap()
            .is_some()
    );
    assert!(repo.get_session("target").await.unwrap().is_some());
    assert!(
        !repo
            .get_webauthn_credentials("target")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(repo.get_totp_credential("target").await.unwrap().is_some());
    assert!(repo.get_device("target").await.unwrap().is_some());
    assert!(
        repo.get_authorization_code("session-linked")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.get_token_family("session-linked")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.get_access_token("session-family-linked")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.get_device_authorization_grant("target")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.get_backchannel_authentication_grant("target")
            .await
            .unwrap()
            .is_some()
    );
    // A pre-read of the original owner followed by replacement must not authorize deletion.
    let old = repo.get_user_by_id("target").await.unwrap().unwrap();
    repo.delete_user("target", Some("realm")).await.unwrap();
    assert_deleted(repo).await;
    let mut replacement = old;
    replacement.realm_id = "other".into();
    repo.create_user(&replacement).await.unwrap();
    repo.store_password_credential(&PasswordCredential {
        user_id: "target".into(),
        hash: "new-hash".into(),
        algorithm: "argon2id".into(),
    })
    .await
    .unwrap();
    repo.create_session(&Session {
        id: "replacement-session".into(),
        realm_id: "other".into(),
        user_id: "target".into(),
        auth_time: 100,
        acr: None,
        amr: vec!["pwd".into()],
        idle_expires_at: 1000,
        absolute_expires_at: 1000,
        revoked: false,
        created_at: 100,
        cnf: None,
    })
    .await
    .unwrap();
    assert!(matches!(
        repo.delete_user("target", Some("realm")).await,
        Err(QidError::NotFound { .. })
    ));
    assert_eq!(
        repo.get_user_by_id("target")
            .await
            .unwrap()
            .unwrap()
            .realm_id,
        "other"
    );
    assert_eq!(
        repo.get_password_credential("target")
            .await
            .unwrap()
            .unwrap()
            .hash,
        "new-hash"
    );
    assert!(
        repo.get_session("replacement-session")
            .await
            .unwrap()
            .is_some()
    );
    repo.delete_user("target", Some("other")).await.unwrap();
    assert!(repo.get_user_by_id("target").await.unwrap().is_none());
    assert!(
        repo.get_password_credential("target")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        repo.get_session("replacement-session")
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        repo.delete_user("target", Some("other")).await,
        Err(QidError::NotFound { .. })
    ));
    repo.delete_user("target", None).await.unwrap();
}

#[tokio::test]
async fn scoped_user_delete_file() {
    let path = std::env::temp_dir().join(format!("qid-user-owner-{}.json", ulid::Ulid::new()));
    let repo = FileRepository::new(path.to_str().unwrap()).await.unwrap();
    scoped_user_delete(&repo).await;
    drop(repo);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn scoped_user_delete_sqlite() {
    let path = std::env::temp_dir().join(format!("qid-user-owner-{}.db", ulid::Ulid::new()));
    let repo = SqlRepository::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    repo.migrate().await.unwrap();
    scoped_user_delete(&repo).await;
    repo.close().await;
    std::fs::remove_file(path).unwrap();
}
