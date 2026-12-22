use super::*;

#[tokio::test]
async fn test_check_structural_visited_keys_preserve_distinct_usersets() {
    for found_group_first in [false, true] {
        let missing_group = userset(
            "tenant::root",
            "root",
            "member",
            "tenant::group",
            "a:b",
            "member",
        );
        let found_group = userset(
            "tenant::root",
            "root",
            "member",
            "tenant::group:a",
            "b",
            "member",
        );
        let mut tuples = if found_group_first {
            vec![found_group, missing_group]
        } else {
            vec![missing_group, found_group]
        };
        tuples.push(direct("tenant::group:a", "b", "member", "user", "alice"));

        let repo = ReadCountingRepository::new(tuples, 3);
        assert!(
            check(&repo, "tenant::root", "root", "member", "user", "alice",)
                .await
                .unwrap(),
            "membership must be found with sibling order found_first={found_group_first}"
        );
        assert_eq!(
            repo.reads.load(std::sync::atomic::Ordering::SeqCst),
            if found_group_first { 2 } else { 3 }
        );
    }
}

#[tokio::test]
async fn test_expand_complete_three_group_cycle_reads_each_group_once() {
    let mut tuples = Vec::new();
    for parent in ["a", "b", "c"] {
        for child in ["a", "b", "c"] {
            tuples.push(userset("group", parent, "member", "group", child, "member"));
        }
    }
    let repo = ReadCountingRepository::new(tuples, 3);
    let tree = expand(&repo, "group", "a", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    assert_eq!(repo.reads.load(std::sync::atomic::Ordering::SeqCst), 3);

    fn inspect(node: &ExpandNode, path: &mut HashSet<String>) -> (usize, usize) {
        match node {
            ExpandNode::Leaf {
                namespace,
                subject_id,
                subject_relation,
            } => {
                assert_eq!(namespace, "group");
                assert_eq!(subject_relation.as_deref(), Some("member"));
                assert!(path.contains(subject_id), "only cyclic edges are leaves");
                (1, 0)
            }
            ExpandNode::Branch {
                namespace,
                object_id,
                relation,
                children,
            } => {
                assert_eq!(namespace, "group");
                assert_eq!(relation, "member");
                assert!(path.insert(object_id.clone()), "cycle rendered as branch");
                assert_eq!(children.len(), 3, "every userset edge is preserved");
                let mut nodes = 1;
                let mut depth = 0;
                for child in children {
                    let (child_nodes, child_depth) = inspect(child, path);
                    nodes += child_nodes;
                    depth = depth.max(child_depth + 1);
                }
                path.remove(object_id);
                (nodes, depth)
            }
        }
    }
    // Root, two one-hop branches and two two-hop branches; every repeated
    // key is a leaf, including self-edges. No branch is dropped globally.
    let (nodes, depth) = inspect(&tree, &mut HashSet::new());
    assert_eq!(nodes, 16);
    assert_eq!(depth, 3);
}

#[tokio::test]
async fn test_expand_max_depth_is_path_local_even_for_cached_groups() {
    let mut tuples = vec![
        userset("group", "g0", "member", "group", "shared", "member"),
        direct("group", "shared", "member", "user", "alice"),
    ];
    for i in 0..MAX_DEPTH {
        tuples.push(userset(
            "group",
            &format!("g{i}"),
            "member",
            "group",
            &format!("g{}", i + 1),
            "member",
        ));
    }
    tuples.push(direct(
        "group",
        &format!("g{MAX_DEPTH}"),
        "member",
        "user",
        "bob",
    ));
    tuples.push(userset(
        "group",
        &format!("g{MAX_DEPTH}"),
        "member",
        "group",
        "shared",
        "member",
    ));
    // 'shared' is cached at depth 1 but must not be expanded at depth 11.
    let repo = ReadCountingRepository::new(tuples, MAX_DEPTH + 2);
    let tree = expand(&repo, "group", "g0", "member", 2_097_152, usize::MAX)
        .await
        .unwrap();
    assert_eq!(count_alice_leaves(&tree), 1);
    let mut node = &tree;
    for depth in 0..=MAX_DEPTH {
        let ExpandNode::Branch {
            object_id,
            children,
            ..
        } = node
        else {
            panic!("expected group branch at depth {depth}");
        };
        assert_eq!(object_id, &format!("g{depth}"));
        assert_eq!(
            children.len(),
            if depth == 0 || depth == MAX_DEPTH {
                2
            } else {
                1
            }
        );
        if depth == MAX_DEPTH {
            assert!(matches!(&children[0], ExpandNode::Leaf {
                    subject_id, subject_relation: None, ..
                } if subject_id == "bob"));
            assert!(matches!(&children[1], ExpandNode::Leaf {
                    subject_id, subject_relation: Some(relation), ..
                } if subject_id == "shared" && relation == "member"));
        } else {
            node = children.last().unwrap();
        }
    }
}
