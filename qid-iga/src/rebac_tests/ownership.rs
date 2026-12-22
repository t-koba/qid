use super::*;

// ---------------------------------------------------------------
// Ownership transitivity
// ---------------------------------------------------------------

#[tokio::test]
async fn test_direct_ownership() {
    let (repo, _dir) = make_repo().await;
    insert(&repo, direct("doc", "doc-1", "owner", "user", "alice")).await;
    assert!(
        check(&repo, "doc", "doc-1", "owner", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "doc-1", "owner", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_ownership_through_team_group() {
    let (repo, _dir) = make_repo().await;
    // team:platform -> owner -> user:alice
    // doc:doc-1 -> owner -> team:platform#owner
    insert(&repo, direct("team", "platform", "owner", "user", "alice")).await;
    insert(
        &repo,
        userset("doc", "doc-1", "owner", "team", "platform", "owner"),
    )
    .await;

    assert!(
        check(&repo, "doc", "doc-1", "owner", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "doc-1", "owner", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_ownership_transitivity_through_multiple_groups() {
    let (repo, _dir) = make_repo().await;
    // org:acme -> owner -> team:platform#owner
    // team:platform -> owner -> user:alice
    // doc:doc-1 -> owner -> org:acme#owner
    insert(
        &repo,
        userset("org", "acme", "owner", "team", "platform", "owner"),
    )
    .await;
    insert(&repo, direct("team", "platform", "owner", "user", "alice")).await;
    insert(
        &repo,
        userset("doc", "doc-1", "owner", "org", "acme", "owner"),
    )
    .await;

    assert!(
        check(&repo, "doc", "doc-1", "owner", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "doc-1", "owner", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_ownership_transitivity_chain() {
    let (repo, _dir) = make_repo().await;
    // doc:project-plan -> owner -> folder:strategic#owner
    // folder:strategic -> owner -> workspace:corp#owner
    // workspace:corp -> owner -> user:alice
    insert(
        &repo,
        userset(
            "doc",
            "project-plan",
            "owner",
            "folder",
            "strategic",
            "owner",
        ),
    )
    .await;
    insert(
        &repo,
        userset("folder", "strategic", "owner", "workspace", "corp", "owner"),
    )
    .await;
    insert(&repo, direct("workspace", "corp", "owner", "user", "alice")).await;

    assert!(
        check(&repo, "doc", "project-plan", "owner", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "project-plan", "owner", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_ownership_transitivity_multiple_relations() {
    let (repo, _dir) = make_repo().await;
    // alice is owner of workspace:corp
    // doc:doc-1 -> viewer -> workspace:corp#owner
    // doc:doc-1 -> editor -> workspace:corp#member
    // bob is member of workspace:corp
    insert(&repo, direct("workspace", "corp", "owner", "user", "alice")).await;
    insert(&repo, direct("workspace", "corp", "member", "user", "bob")).await;
    insert(
        &repo,
        userset("doc", "doc-1", "viewer", "workspace", "corp", "owner"),
    )
    .await;
    insert(
        &repo,
        userset("doc", "doc-1", "editor", "workspace", "corp", "member"),
    )
    .await;

    assert!(
        check(&repo, "doc", "doc-1", "viewer", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "doc-1", "viewer", "user", "bob")
            .await
            .unwrap()
    );
    assert!(
        check(&repo, "doc", "doc-1", "editor", "user", "bob")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "doc", "doc-1", "editor", "user", "alice")
            .await
            .unwrap()
    );
}
