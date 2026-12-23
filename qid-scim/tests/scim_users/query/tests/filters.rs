use super::*;

#[tokio::test]
pub(super) async fn scim_user_email_filters() {
    both_backends!(assert_user_email_filters);
}

#[tokio::test]
pub(super) async fn scim_group_member_filters() {
    both_backends!(assert_group_member_filters);
}

#[tokio::test]
pub(super) async fn scim_filtered_pages() {
    let (_, repo, path) = setup_with_store().await;
    assert_filtered_pages(qid_storage::AnyRepository::File((*repo).clone())).await;
    drop(repo);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    assert_filtered_pages(qid_storage::AnyRepository::Sql((*fixture.repo).clone())).await;
    fixture.cleanup().await;
}

#[tokio::test]
pub(super) async fn scim_custom_filters() {
    let (app, repo, path) = setup_with_store().await;
    drop(app);
    assert_custom_filters(repo).await;
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();

    let fixture = SqliteTestDb::setup().await;
    assert_custom_filters(fixture.repo.clone()).await;
    fixture.cleanup().await;
}
