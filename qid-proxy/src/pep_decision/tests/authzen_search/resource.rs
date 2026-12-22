use super::*;

#[tokio::test]
async fn authzen_search_resource_returns_permitted_resources_sorted() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    for kind in ["document", "invoice", "resource_server"] {
        config.realms[0]
            .protocols
            .oauth
            .authzen_resource_types
            .insert(
                kind.to_string(),
                vec![
                    "api://archive".to_string(),
                    "https://docs.example/files".to_string(),
                ],
            );
    }
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for kind in ["document", "invoice", "resource_server"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(
            ids,
            vec!["api://archive", "https://docs.example/files"],
            "{json}"
        );
        assert!(
            search_page(&json).is_none(),
            "complete set omits page: {json}"
        );
    }
}

#[tokio::test]
async fn authzen_search_resource_enumerates_only_requested_type() {
    let mut config = authzen_route_config();
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "document".to_string(),
            vec!["archive.example".to_string(), "reports.example".to_string()],
        );
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert("invoice".to_string(), vec!["billing.example".to_string()]);
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "document"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "document", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["archive.example", "reports.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "invoice"}
    });
    let (status, json) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "invoice", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["billing.example"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
    for kind in ["contract", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}

#[tokio::test]
async fn authzen_search_resource_server_type_uses_oauth_inventory_by_default() {
    use qid_core::config::OAuthResourceServerConfig;
    let mut config = authzen_route_config();
    config.realms[0].protocols.oauth.resource_servers = vec![OAuthResourceServerConfig {
        audience: "api://archive".to_string(),
        resources: vec!["https://docs.example/files".to_string()],
        scopes: vec![],
        introspection_client_ids: vec![],
        token_exchange_requester_client_ids: vec![],
        require_sender_constraint: false,
        high_risk: false,
    }];
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    for (kind, expected) in [
        (
            "resource_server",
            vec!["api://archive", "https://docs.example/files"],
        ),
        ("document", vec![]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "document.read"},
            "resource": {"type": kind}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        let ids: Vec<&str> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind, "{entry}");
                entry["id"].as_str().expect("string id")
            })
            .collect();
        assert_eq!(ids, expected, "{kind}: {json}");
    }
}

#[tokio::test]
async fn authzen_search_resource_paginates_with_cursor() {
    use qid_core::config::OAuthResourceServerConfig;

    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    config.realms[0].protocols.oauth.resource_servers = vec![
        OAuthResourceServerConfig {
            audience: "api://archive".to_string(),
            resources: vec![],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
        OAuthResourceServerConfig {
            audience: "api://docs".to_string(),
            resources: vec!["https://docs.example/files".to_string()],
            scopes: vec![],
            introspection_client_ids: vec![],
            token_exchange_requester_client_ids: vec![],
            require_sender_constraint: false,
            high_risk: false,
        },
    ];
    config.realms[0]
        .protocols
        .oauth
        .authzen_resource_types
        .insert(
            "resource_server".to_string(),
            vec![
                "api://archive".to_string(),
                "https://docs.example/files".to_string(),
            ],
        );
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {
                    "name": "allow-docs",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "https://docs.example/files"
                },
                {
                    "name": "allow-archive",
                    "type": "allow",
                    "action": "document.read",
                    "resource_host": "api://archive"
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let ids: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["api://archive"], "{first}");
    let page = search_page(&first).expect("more remain so page is required");
    assert_eq!(page["count"], 1, "{first}");
    let token = page["next_token"]
        .as_str()
        .expect("cursor string")
        .to_string();

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "action": {"name": "document.read"},
        "resource": {"type": "resource_server"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/resource", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let ids: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["https://docs.example/files"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}
