use super::*;

// ---------------------------------------------------------------
// Expand tests
// ---------------------------------------------------------------

#[tokio::test]
async fn test_expand_flat_members() {
    let (repo, _dir) = make_repo().await;
    insert(&repo, direct("group", "eng", "member", "user", "alice")).await;
    insert(&repo, direct("group", "eng", "member", "user", "bob")).await;

    let tree = expand(&repo, "group", "eng", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    let ExpandNode::Branch { children, .. } = &tree else {
        panic!("expected branch");
    };
    assert_eq!(children.len(), 2);
}

#[tokio::test]
async fn test_expand_nested_group() {
    let (repo, _dir) = make_repo().await;
    insert(&repo, direct("group", "backend", "member", "user", "alice")).await;
    insert(
        &repo,
        userset("group", "eng", "member", "group", "backend", "member"),
    )
    .await;

    let tree = expand(&repo, "group", "eng", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    let ExpandNode::Branch { children, .. } = &tree else {
        panic!("expected branch");
    };
    assert_eq!(children.len(), 1);
    match &children[0] {
        ExpandNode::Branch {
            namespace,
            object_id,
            relation,
            children: inner,
        } => {
            assert_eq!(namespace, "group");
            assert_eq!(object_id, "backend");
            assert_eq!(relation, "member");
            assert_eq!(inner.len(), 1);
            match &inner[0] {
                ExpandNode::Leaf { subject_id, .. } => {
                    assert_eq!(subject_id, "alice");
                }
                _ => panic!("expected leaf"),
            }
        }
        _ => panic!("expected nested branch"),
    }
}
#[tokio::test]
async fn test_expand_shared_child_appears_under_every_parent() {
    let (repo, _dir) = make_repo().await;
    insert(
        &repo,
        userset("group", "root", "member", "group", "a", "member"),
    )
    .await;
    insert(
        &repo,
        userset("group", "root", "member", "group", "b", "member"),
    )
    .await;
    insert(
        &repo,
        userset("group", "a", "member", "group", "shared", "member"),
    )
    .await;
    insert(
        &repo,
        userset("group", "b", "member", "group", "shared", "member"),
    )
    .await;
    insert(&repo, direct("group", "shared", "member", "user", "alice")).await;

    let tree = expand(&repo, "group", "root", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    let ExpandNode::Branch { children, .. } = &tree else {
        panic!("expected branch");
    };
    assert_eq!(children.len(), 2);
    for child in children {
        let ExpandNode::Branch {
            children: inner, ..
        } = child
        else {
            panic!("expected every parent to keep its shared branch");
        };
        assert_eq!(inner.len(), 1);
    }
    assert_eq!(count_alice_leaves(&tree), 2);
}
