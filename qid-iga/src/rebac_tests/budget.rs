use super::*;

#[tokio::test]
async fn expand_byte_budget_matches_serialized_response_with_escaped_text() {
    use qid_core::models::ExpandResponse;
    let namespace = "group\"\\\n\t\u{0000}雪";
    let root = "root\"\\\r";
    let relation = "member\n";
    let mut tuples = Vec::new();
    // Shared branches, a cycle, an empty userset, direct leaves, and a path
    // beyond MAX_DEPTH exercise every edge-selection case in both passes.
    for i in 0..=MAX_DEPTH {
        let id = if i == 0 { root.into() } else { format!("g{i}") };
        for (subject, subject_relation) in [
            (format!("g{}", i + 1), relation),
            (root.into(), relation),
            ("missing".into(), relation),
            ("alice\"\\\n\u{001f}雪".into(), ""),
        ] {
            tuples.push(userset(
                namespace,
                &id,
                relation,
                namespace,
                &subject,
                subject_relation,
            ));
        }
    }
    tuples.push(userset(
        namespace, root, relation, namespace, "g2", relation,
    ));
    let repo = ReadCountingRepository::new(tuples, 100);
    let tree = expand(&repo, namespace, root, relation, usize::MAX, usize::MAX)
        .await
        .unwrap();
    let expected = ExpandResponse { tree };
    let size = serde_json::to_vec(&expected).unwrap().len();
    for limit in [size, size + 1] {
        let tree = expand(&repo, namespace, root, relation, limit, usize::MAX)
            .await
            .unwrap();
        assert_eq!(ExpandResponse { tree }, expected);
    }
    assert!(matches!(
        expand(&repo, namespace, root, relation, size - 1, usize::MAX).await,
        Err(ExpandError::ResponseTooLarge { limit_bytes }) if limit_bytes == size - 1
    ));
}

#[tokio::test]
async fn expand_rejects_dense_graph_at_default_budget() {
    let mut tuples = Vec::new();
    for i in 0..8 {
        for j in 0..8 {
            tuples.push(userset(
                "group",
                &format!("g{i}"),
                "member",
                "group",
                &format!("g{j}"),
                "member",
            ));
        }
    }
    let repo = ReadCountingRepository::new(tuples, 8);
    let limit = qid_core::config::RebacConfig::default()
        .expand_max_response_bytes
        .get();
    assert!(
        matches!(expand(&repo, "group", "g0", "member", limit, usize::MAX).await,
        Err(ExpandError::ResponseTooLarge { limit_bytes }) if limit_bytes == limit)
    );
    assert_eq!(repo.reads.load(std::sync::atomic::Ordering::SeqCst), 8);
}

async fn assert_tuple_budget<R: RebacRepository>(repo: &R) {
    // Deliberately insert out of timestamp order; below-limit output must be exact.
    for (i, timestamp) in [30, 10, 20].into_iter().enumerate() {
        let mut t = direct("group", "wide", "member", "user", &format!("u{i}"));
        t.created_at_epoch_seconds = timestamp;
        repo.create_relationship_tuple(&t).await.unwrap();
    }
    repo.create_relationship_tuple(&direct("group", "wide", "other", "user", "ignored"))
        .await
        .unwrap();
    let expected = expand(repo, "group", "wide", "member", usize::MAX, usize::MAX)
        .await
        .unwrap();
    for limit in [3, 4] {
        assert_eq!(
            expand(repo, "group", "wide", "member", usize::MAX, limit)
                .await
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        expand(repo, "group", "wide", "member", usize::MAX, 2).await,
        Err(ExpandError::TooManyTuples { limit_tuples: 2 })
    );
    // Exercise the backend bound itself, including zero and an unfiltered read.
    for relation in [Some("member"), None] {
        for limit in [0, 1, 2] {
            let rows = repo
                .list_relationship_tuples_bounded("group", "wide", relation, limit)
                .await
                .unwrap();
            assert_eq!(rows.len(), limit);
            assert!(
                rows.iter()
                    .all(|t| t.object_id == "wide" && relation.is_none_or(|r| r == t.relation))
            );
        }
    }

    // Eight raw tuples across four nonempty groups; shared, cyclic and empty
    // usersets must not charge repeated groups or path-expanded output nodes.
    for t in tuple_budget_graph() {
        repo.create_relationship_tuple(&t).await.unwrap();
    }
    let expected = expand(repo, "group", "root", "member", usize::MAX, usize::MAX)
        .await
        .unwrap();
    for limit in [8, 9] {
        assert_eq!(
            expand(repo, "group", "root", "member", usize::MAX, limit)
                .await
                .unwrap(),
            expected
        );
    }
    assert_eq!(
        expand(repo, "group", "root", "member", usize::MAX, 7).await,
        Err(ExpandError::TooManyTuples { limit_tuples: 7 })
    );
}

fn tuple_budget_graph() -> Vec<RelationshipTuple> {
    [
        ("root", "a", "member"),
        ("root", "b", "member"),
        ("a", "c", "member"),
        ("a", "alice", ""),
        ("b", "c", "member"),
        ("b", "missing", "member"),
        ("c", "root", "member"),
        ("c", "bob", ""),
    ]
    .into_iter()
    .map(|(object, subject, relation)| {
        userset("group", object, "member", "group", subject, relation)
    })
    .collect()
}

#[tokio::test]
async fn expand_file_tuple_budget_boundaries_and_cumulative_overflow() {
    let (repo, _dir) = make_repo().await;
    assert_tuple_budget(&repo).await;
}

#[tokio::test]
async fn expand_sqlite_tuple_budget_boundaries_and_cumulative_overflow() {
    let dir = TempDir::new().unwrap();
    let repo = qid_storage::SqlRepository::connect(&format!(
        "sqlite:{}",
        dir.path().join("rebac.db").display()
    ))
    .await
    .unwrap();
    repo.migrate().await.unwrap();
    assert_tuple_budget(&repo).await;
    repo.close().await;
}

#[tokio::test]
async fn expand_requests_only_remaining_plus_one_and_stops_on_overflow() {
    for (limit, requests) in [(8, vec![9, 7, 5, 3, 1]), (7, vec![8, 6, 4, 2])] {
        let repo = ReadCountingRepository::new(tuple_budget_graph(), requests.len());
        let result = expand(&repo, "group", "root", "member", usize::MAX, limit).await;
        assert_eq!(result.is_ok(), limit == 8);
        assert_eq!(*repo.limits.lock().unwrap(), requests);
    }
}
