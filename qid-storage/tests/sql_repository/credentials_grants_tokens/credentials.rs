use super::super::*;

#[tokio::test]

async fn test_password_credential_crud() {
    let repo = sql_repo().await;
    realm_and_user(&repo, "realm-p", "user-pwd", Some("pwd@example.com")).await;
    let cred = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$testhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&cred)
        .await
        .expect("store credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("credential not found");
    assert_eq!(fetched.algorithm, "argon2id");

    let updated = PasswordCredential {
        user_id: "user-pwd".to_string(),
        hash: "$argon2id$v=19$m=19456,t=2,p=1$updatedhash".to_string(),
        algorithm: "argon2id".to_string(),
    };
    repo.store_password_credential(&updated)
        .await
        .expect("update credential failed");
    let fetched = repo
        .get_password_credential("user-pwd")
        .await
        .unwrap()
        .expect("updated credential not found");
    assert_eq!(fetched.hash, updated.hash);
}
