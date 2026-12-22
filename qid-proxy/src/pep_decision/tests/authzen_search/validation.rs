use super::*;

#[tokio::test]
async fn authzen_search_validates_page_and_caps_limit() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", None))
        .await
        .expect("user created");
    let app = boxcar_app(&state);

    for page in serde_json::json!([
        {"token":"!!!"}, {"token":""}, {"token":1}, {"token":null},
        {"limit":0}, {"limit":-1}, {"limit":1.0}, {"limit":"1"}, {"limit":null}
    ])
    .as_array()
    .expect("pages")
    {
        let body = serde_json::json!({
            "subject": {"type": "user"}, "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}, "page": page
        });
        let (status, error) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{page}: {error}"
        );
        assert!(error.get("error").is_some(), "{error}");
    }

    // An explicit oversized `page.limit` is capped at the server max, not an
    // error: with max 1 the first page still carries a continuation.
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob"] {
        state
            .repo
            .create_user(&search_user(id, None))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"limit": 100}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert_eq!(search_results(&json).len(), 1, "{json}");
    assert!(
        search_page(&json).is_some(),
        "capped page continues: {json}"
    );
}

#[tokio::test]
async fn authzen_search_empty_universe_or_no_permits_returns_empty_results() {
    let fixture = cache_ttl_state(authzen_route_config(), "deny").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // No users exist, and the bundle names no actions: every dimension is empty.
    for (uri, body) in [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "resource_server"}
            }),
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
        ),
    ] {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{uri}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{uri}: {json}");
        assert!(search_page(&json).is_none(), "{uri}: {json}");
    }
}

#[tokio::test]
async fn authzen_search_validation_errors() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);

    let cases = [
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "subject.id",
            "must not be present",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "  "},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.type",
            "subject.type",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "subject": {"type": "user"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing action",
            "missing action",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/subject",
            serde_json::json!({"subject": {"id": "alice"}}),
            "missing subject.type",
            "expected shape",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "resource.id",
            "must not be present",
        ),
        (
            "/access/v1/search/resource",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "  "}
            }),
            "blank resource.type",
            "resource.type",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "document.read"},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "present action",
            "must not be present",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "missing subject",
            "missing subject",
        ),
        (
            "/access/v1/search/action",
            serde_json::json!({
                "subject": {"type": "user", "id": "  "},
                "resource": {"type": "document", "id": "reports.example"}
            }),
            "blank subject.id",
            "subject.id",
        ),
    ];

    for (uri, body, case, fragment) in cases {
        let (status, json) = post_search_body_at(app.clone(), &state, uri, &body).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{case}: {json}"
        );
        let body_bytes = json.to_string();
        assert!(
            body_bytes.contains(fragment),
            "{case}: expected {fragment:?} in {json}"
        );
    }
}

#[tokio::test]
async fn authzen_search_requires_authentication() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    })
    .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/search/subject")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn authzen_search_custom_paths_are_routed() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_subject = "/custom/search/subjects".to_string();
    let fixture = cache_ttl_state(config, "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let (status, json) = post_search_body_at(
        app,
        &state,
        "/custom/search/subjects",
        &serde_json::json!({
            "subject": {"type": "user"},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        }),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    assert!(json.get("results").is_some(), "{json}");
}
