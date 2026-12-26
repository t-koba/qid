use super::*;

#[tokio::test]
async fn client_delete_ends_refresh_families_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_delete_ends_refresh_families(&sql).await;
    let file = support::file_repo("ownership-contract-client-delete-refresh").await;
    contracts::assert_client_delete_ends_refresh_families(&file).await;
}

#[tokio::test]
async fn client_delete_ends_access_tokens_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_delete_ends_access_tokens(&sql).await;
    let file = support::file_repo("ownership-contract-client-delete-access").await;
    contracts::assert_client_delete_ends_access_tokens(&file).await;
}

#[tokio::test]
async fn client_delete_fences_access_tokens_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_delete_fences_access_tokens(&sql).await;
    let file = support::file_repo("ownership-contract-client-delete-access-fence").await;
    contracts::assert_client_delete_fences_access_tokens(&file).await;
}

#[tokio::test]
async fn client_delete_ends_pending_grants_holds_in_both_backends() {
    let sql = support::sql_repo().await;
    contracts::assert_client_delete_ends_pending_grants(&sql).await;
    let file = support::file_repo("ownership-contract-client-delete-pending").await;
    contracts::assert_client_delete_ends_pending_grants(&file).await;
}
