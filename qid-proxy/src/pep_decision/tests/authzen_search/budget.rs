use super::*;

#[tokio::test]
async fn authzen_search_scan_budget_returns_partial_pages_and_resumes() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-late",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["u3", "u5"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["u1", "u2", "u3", "u4", "u5"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });

    SEARCH_FETCH_COUNT.set(0);
    SEARCH_EVALUATION_COUNT.set(0);
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 0, "{first}");
    let page = search_page(&first).expect("budget cut must carry a continuation");
    assert_eq!(page["count"], 0, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{first}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 3);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        2,
        "the scan budget bounds the first page"
    );

    // The second page resumes after the second candidate: two more
    // evaluations find the permit at position 3 with candidates remaining.
    let mut next = body.clone();
    next["page"] = serde_json::json!({"token": token});
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &next).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u3"], "{second}");
    let page = search_page(&second).expect("more candidates remain");
    assert_eq!(page["count"], 1, "{second}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();
    assert!(!token.is_empty(), "{second}");
    assert_eq!(SEARCH_FETCH_COUNT.get(), 6);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        4,
        "the prefix is not re-evaluated"
    );

    // The tail page evaluates the last candidate and terminates: five
    // evaluations walked five candidates exactly once.
    let mut last = body.clone();
    last["page"] = serde_json::json!({"token": token});
    let (status, third) = post_search_body_at(app, &state, uri, &last).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["u5"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
    assert_eq!(SEARCH_FETCH_COUNT.get(), 7);
    assert_eq!(
        SEARCH_EVALUATION_COUNT.get(),
        5,
        "pages advance monotonically without rescanning"
    );
}

#[tokio::test]
async fn authzen_search_dense_permits_exit_early_without_rescanning() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_scan_max = 2;
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let ids: Vec<_> = (0..33).map(|i| format!("u{i:02}")).collect();
    for group in ids.chunks_exact(3).rev() {
        state
            .repo
            .create_user(&search_user(&group[0], Some(&group[2])))
            .await
            .expect("create user");
        // Interleaved service-account identifiers must not appear in a
        // `user` search; only user IDs and emails are `user` members.
        state
            .repo
            .create_service_account(&search_service_account(&group[1], &group[2]))
            .await
            .expect("create service account");
    }
    let expected: Vec<&String> = ids
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 1)
        .map(|(_, id)| id)
        .collect();
    let app = boxcar_app(&state);
    let mut body = serde_json::json!({
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}, "page": {"limit": 1}
    });
    for (i, id) in expected.iter().enumerate() {
        SEARCH_FETCH_COUNT.set(0);
        SEARCH_EVALUATION_COUNT.set(0);
        let (status, page) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{page}");
        assert_eq!(
            page["results"],
            serde_json::json!([{"type":"user", "id":id}])
        );
        assert_eq!(SEARCH_FETCH_COUNT.get(), (expected.len() - i).min(3));
        assert_eq!(SEARCH_EVALUATION_COUNT.get(), 1);
        let next = page["page"]["next_token"].as_str().expect("token");
        assert_eq!(next.is_empty(), i + 1 == expected.len());
        body["page"]["token"] = next.into();
    }
}

#[test]
fn authzen_search_tokens_bind_requested_and_effective_limits_and_budget() {
    let auth = AdapterAuthentication {
        realm_id: "test".into(),
        tenant_id: None,
        capabilities: Default::default(),
    };
    let first = SearchPagination::new(None, 2, 3, &auth, "subject").expect("initial page");
    let token = first
        .finish(1, Some("u".into()), false)
        .expect("close page")
        .expect("continued page")
        .next_token;
    for (limit, max, scan) in [(Some(2), 2, 3), (None, 1, 3), (None, 2, 4)] {
        let page = AuthZenSearchPageRequest {
            token: Some(token.clone()),
            limit,
        };
        assert!(SearchPagination::new(Some(&page), max, scan, &auth, "subject").is_err());
    }
}

#[tokio::test]
async fn authzen_search_deleted_cursor_resumes_positionally() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let uri = "/access/v1/search/subject";
    let mut body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 1}
    });

    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["alice"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    state
        .repo
        .delete_user("alice", Some("test"))
        .await
        .expect("user deleted");

    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["bob"], "{second}");
    let token = search_page(&second)
        .expect("more remain")
        .get("next_token")
        .and_then(|value| value.as_str())
        .expect("cursor")
        .to_string();

    body["page"]["token"] = token.into();
    let (status, third) = post_search_body_at(app, &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{third}");
    let ids: Vec<&str> = search_results(&third)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{third}");
    assert_eq!(
        third["page"],
        serde_json::json!({"count":1,"next_token":""})
    );
}
