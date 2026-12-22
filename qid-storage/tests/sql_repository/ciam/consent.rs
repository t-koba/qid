use super::super::*;

#[tokio::test]
async fn test_sql_ciam_consent_grant_owner_conflict() {
    let repo = sql_repo().await;
    support::assert_ciam_consent_grant_owner_conflict(&repo).await;
}

#[tokio::test]
async fn test_file_ciam_consent_grant_owner_conflict() {
    let repo = file_repo("test_ciam_consent_owner").await;
    support::assert_ciam_consent_grant_owner_conflict(&repo).await;
}
