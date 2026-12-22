use super::*;

#[tokio::test]
async fn authzen_search_action_returns_permitted_action_names() {
    let fixture = state_with_bundle(
        authzen_route_config(),
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {
                    "name": "allow-delete",
                    "type": "allow",
                    "action": "document.delete",
                    "conditions": [{
                        "field": "subject_id",
                        "op": "equals",
                        "value": "carol"
                    }]
                },
                {
                    "name": "allow-approve",
                    "type": "allow",
                    "action": "*",
                    "expression": {"or": [{"in_group": "editors"}, {"action": "document.approve"}]}
                }
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, json) = post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{json}");
    let names: Vec<&str> = search_results(&json)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve", "document.read"], "{json}");
    assert!(
        search_page(&json).is_none(),
        "complete set omits page: {json}"
    );
}

#[tokio::test]
async fn authzen_search_action_paginates_with_cursor() {
    let mut config = authzen_route_config();
    config.server.paths.authzen_search_max = 1;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({
            "version": "1",
            "default_decision": "deny",
            "rules": [
                {"name": "allow-read", "type": "allow", "action": "document.read"},
                {"name": "allow-approve", "type": "allow", "action": "document.approve"}
            ]
        }),
    )
    .await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"}
    });
    let (status, first) =
        post_search_body_at(app.clone(), &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{first}");
    let names: Vec<&str> = search_results(&first)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.approve"], "{first}");
    let token = search_page(&first)
        .expect("more remain")
        .get("next_token")
        .and_then(|v| v.as_str())
        .expect("cursor")
        .to_string();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice"},
        "resource": {"type": "document", "id": "reports.example"},
        "page": {"token": token}
    });
    let (status, second) =
        post_search_body_at(app, &state, "/access/v1/search/action", &body).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{second}");
    let names: Vec<&str> = search_results(&second)
        .iter()
        .map(|entry| entry["name"].as_str().expect("string name"))
        .collect();
    assert_eq!(names, vec!["document.read"], "{second}");
    assert_eq!(second["page"]["next_token"], "");
}
