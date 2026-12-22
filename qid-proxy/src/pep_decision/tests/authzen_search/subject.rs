use super::*;

#[tokio::test]
async fn authzen_search_subject_returns_permitted_subjects_sorted() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-read-reports",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "in",
                    "value": ["alice", "alice@example.com", "carol"]
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for (id, email) in [
        ("alice", Some("alice@example.com")),
        ("bob", Some("bob@example.com")),
        ("carol", None),
    ] {
        state
            .repo
            .create_user(&search_user(id, email))
            .await
            .expect("user created");
    }
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| {
            assert_eq!(entry["type"], "user", "{entry}");
            entry["id"].as_str().expect("string id")
        })
        .collect();
    assert_eq!(ids, vec!["alice", "alice@example.com", "carol"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

#[tokio::test]
async fn authzen_search_subject_paginates_over_complete_universe() {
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
        "subject": {"type": "user"}, "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "reports.example"},
        "context": {}, "page": {"limit": 2, "extension": true}
    });
    let (status, first) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    assert_eq!(search_results(&first).len(), 2);
    assert_eq!(first["results"][0]["id"], "alice");
    assert_eq!(first["results"][1]["id"], "bob");
    assert_eq!(first["page"]["count"], 2);
    assert!(first["page"].get("total").is_none(), "{first}");
    let token = first["page"]["next_token"].as_str().expect("token");
    assert!(!token.is_empty());
    body["page"]["token"] = token.into();
    let (status, second) = post_search_body_at(app.clone(), &state, uri, &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    assert_eq!(search_results(&second).len(), 1);
    assert_eq!(second["results"][0]["id"], "carol");
    assert_eq!(
        second["page"],
        serde_json::json!({"count":1,"next_token":""})
    );

    // Corrupting the fingerprint prefix invalidates the token even though the
    // cursor suffix is untouched.
    let mut tampered = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    tampered[0] ^= 0xff;
    for (path, value) in [
        ("/resource/id", "other".into()),
        ("/subject/type", "other".into()),
        ("/action/name", "other".into()),
        ("/page/limit", 1.into()),
        (
            "/page/token",
            qid_core::util::base64_url_encode(&tampered).into(),
        ),
        ("/context", serde_json::json!({"region":"other"})),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(path).expect("field") = value;
        let (status, error) = post_search_body_at(app.clone(), &state, uri, &changed).await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "{path}: {error}"
        );
        assert!(error.to_string().contains("page.token"), "{error}");
    }

    // A cursor naming a candidate that is not a permit resumes positionally
    // instead of failing: suffixing the cursor (as a directory change could)
    // still returns the following permits.
    let mut shifted = qid_core::util::base64_url_decode(token).expect("encoded cursor");
    shifted.extend_from_slice(b"-removed");
    let mut resumed = body.clone();
    *resumed.pointer_mut("/page/token").expect("field") =
        qid_core::util::base64_url_encode(&shifted).into();
    let (status, resumed_json) = post_search_body_at(app, &state, uri, &resumed).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{resumed_json}");
    let ids: Vec<&str> = search_results(&resumed_json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{resumed_json}");
}

#[tokio::test]
async fn authzen_search_subject_denied_first_still_finds_later_permit() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [{
                "name": "allow-carol",
                "type": "allow",
                "action": "document.read",
                "resource_host": "reports.example",
                "conditions": [{
                    "field": "subject_id",
                    "op": "equals",
                    "value": "carol"
                }]
            }]
        }),
    )
    .await;
    let state = fixture.state();
    for id in ["alice", "bob", "carol"] {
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
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/subject", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let ids: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["id"].as_str().expect("string id"))
        .collect();
    assert_eq!(ids, vec!["carol"], "{json}");
    assert!(search_page(&json).is_none(), "single permit fits: {json}");
}

#[tokio::test]
async fn authzen_search_subject_selects_inventory_by_type() {
    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    state
        .repo
        .create_user(&search_user("alice", Some("alice@example.com")))
        .await
        .expect("user created");
    state
        .repo
        .create_service_account(&search_service_account("sa-1", "client-1"))
        .await
        .expect("service account created");
    let app = boxcar_app(&state);

    for (kind, expected) in [
        ("service_account", vec!["client-1", "sa-1"]),
        ("user", vec!["alice", "alice@example.com"]),
    ] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{json}");
        let ids: Vec<_> = search_results(&json)
            .iter()
            .map(|entry| {
                assert_eq!(entry["type"], kind);
                entry["id"].as_str().expect("id")
            })
            .collect();
        assert_eq!(ids, expected);
        assert!(search_page(&json).is_none());
    }

    // Types with no qid subject inventory return empty: permission to
    // evaluate a synthesized tuple does not establish membership in them.
    for kind in ["person", "robot"] {
        let body = serde_json::json!({
            "subject": {"type": kind},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "reports.example"}
        });
        let (status, json) =
            post_search_body_at(app.clone(), &state, "/access/v1/search/subject", &body).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{kind}: {json}");
        assert_eq!(search_results(&json).len(), 0, "{kind}: {json}");
        assert!(search_page(&json).is_none(), "{kind}: {json}");
    }
}
