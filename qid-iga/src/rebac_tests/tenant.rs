use super::*;

#[tokio::test]
async fn test_tenant_scoped_evaluator_matches_only_its_tenant() {
    let (repo, _dir) = make_repo().await;
    insert(
        &repo,
        direct(
            "tenant-a::document",
            "doc-1",
            "viewer",
            "tenant-a::user",
            "alice",
        ),
    )
    .await;

    let repo = std::sync::Arc::new(repo);
    let same_tenant = tenant_scoped_rebac_evaluator(repo.clone(), "tenant-a");
    assert!(
        same_tenant
            .check("document", "doc-1", "viewer", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        same_tenant
            .check(
                "tenant-a::document",
                "doc-1",
                "viewer",
                "tenant-a::user",
                "alice"
            )
            .await
            .unwrap()
    );
    let other_tenant = tenant_scoped_rebac_evaluator(repo, "tenant-b");
    assert!(
        !other_tenant
            .check("document", "doc-1", "viewer", "user", "alice")
            .await
            .unwrap()
    );
}
