use super::*;

// ---------------------------------------------------------------
// Nested group traversal
// ---------------------------------------------------------------

#[tokio::test]
async fn test_direct_member_check() {
    let (repo, _dir) = make_repo().await;
    insert(&repo, direct("group", "eng", "member", "user", "alice")).await;
    assert!(
        check(&repo, "group", "eng", "member", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "group", "eng", "member", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_single_nesting_group_membership() {
    let (repo, _dir) = make_repo().await;
    // group:eng -> member -> group:backend -> member -> alice
    insert(&repo, direct("group", "backend", "member", "user", "alice")).await;
    insert(
        &repo,
        userset("group", "eng", "member", "group", "backend", "member"),
    )
    .await;

    assert!(
        check(&repo, "group", "eng", "member", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "group", "eng", "member", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_deeply_nested_group_traversal() {
    let (repo, _dir) = make_repo().await;
    // group:root -> member -> group:a -> member -> group:b -> member -> alice
    insert(&repo, direct("group", "b", "member", "user", "alice")).await;
    insert(
        &repo,
        userset("group", "a", "member", "group", "b", "member"),
    )
    .await;
    insert(
        &repo,
        userset("group", "root", "member", "group", "a", "member"),
    )
    .await;

    assert!(
        check(&repo, "group", "root", "member", "user", "alice")
            .await
            .unwrap()
    );
    assert!(
        !check(&repo, "group", "root", "member", "user", "bob")
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_max_depth_exceeded_returns_false() {
    let (repo, _dir) = make_repo().await;
    // Build a chain of depth MAX_DEPTH+1
    let max = MAX_DEPTH;
    let mut prev = "user".to_string();
    let mut prev_id = "alice".to_string();
    for i in 0..=max {
        let ns = "group".to_string();
        let oid = format!("g{i}");
        if i == 0 {
            insert(&repo, direct(&ns, &oid, "member", &prev, &prev_id)).await;
        } else {
            insert(
                &repo,
                userset(&ns, &oid, "member", &prev, &prev_id, "member"),
            )
            .await;
        }
        prev = ns;
        prev_id = oid;
    }
    // group:g{max}#member expands through g0..g{max-1} to user:alice at depth max.
    let last = format!("g{max}");
    assert!(
        check(&repo, "group", &last, "member", "user", "alice")
            .await
            .unwrap()
    );
    // group:too_deep#member -> group:g{max}#member reaches alice only at depth
    // max + 1, so the depth guard must deny it.
    insert(
        &repo,
        userset("group", "too_deep", "member", "group", &last, "member"),
    )
    .await;
    assert!(
        !check(&repo, "group", "too_deep", "member", "user", "alice")
            .await
            .unwrap()
    );
}
