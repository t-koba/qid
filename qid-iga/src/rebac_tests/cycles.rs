use super::*;

#[tokio::test]
async fn test_expand_empty_groups_keep_userset_leaves_and_root_branch() {
    let repo = ReadCountingRepository::new(
        vec![userset(
            "group", "root", "member", "group", "missing", "member",
        )],
        3,
    );
    let tree = expand(&repo, "group", "root", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    let ExpandNode::Branch { children, .. } = tree else {
        panic!("expected root branch");
    };
    assert_eq!(children.len(), 1);
    assert!(matches!(&children[0], ExpandNode::Leaf {
            namespace, subject_id, subject_relation: Some(relation),
        } if namespace == "group" && subject_id == "missing" && relation == "member"));
    let empty = expand(&repo, "group", "missing", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    assert!(matches!(empty, ExpandNode::Branch {
            namespace, object_id, relation, children,
        } if namespace == "group" && object_id == "missing"
            && relation == "member" && children.is_empty()));
}

#[tokio::test]
async fn test_expand_cyclic_membership_terminates() {
    let (repo, _dir) = make_repo().await;
    insert(&repo, direct("group", "cycle-a", "member", "user", "alice")).await;
    insert(
        &repo,
        userset("group", "cycle-a", "member", "group", "cycle-b", "member"),
    )
    .await;
    insert(
        &repo,
        userset("group", "cycle-b", "member", "group", "cycle-a", "member"),
    )
    .await;

    let tree = expand(&repo, "group", "cycle-a", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    assert!(count_alice_leaves(&tree) >= 1);
}
