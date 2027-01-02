use super::cache::{allow_deny_boxcar_state, state_with_bundle};
use super::*;

pub(super) async fn post_authzen_boxcar(
    app: axum::Router,
    state: &SharedState<qid_storage::FileRepository>,
    body: &serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    post_authzen_body_at(app, state, "/access/v1/evaluations", body).await
}

#[tokio::test]
pub(super) async fn authzen_boxcar_execute_all_applies_defaults_and_overrides() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"future_option": true},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {"subject": {"type": "user", "id": "bob@example.com"},
             "resource": {"type": "document", "id": "doc-2"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(
        json.get("decision").is_none(),
        "boxcar omits the top-level single-evaluation decision: {json}"
    );
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 3, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[2]["decision"], true);
    assert_eq!(evaluations[1]["context"]["reason"], "deny");
    for eval in evaluations {
        assert_evaluation_identity(eval);
        assert!(eval["context"].get("code").is_none(), "{eval}");
        assert!(eval["context"].get("error").is_none(), "{eval}");
    }
}

#[tokio::test]
pub(super) async fn authzen_boxcar_semantics_truncate_on_the_decisive_result() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "deny_on_first_deny"},
        "evaluations": [
            {},
            {"action": {"name": "document.deny"}},
            {}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], true);
    assert_eq!(evaluations[1]["decision"], false);
    assert_eq!(evaluations[1]["context"]["code"], "200");
    assert_eq!(evaluations[1]["context"]["reason"], "deny_on_first_deny");

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "permit_on_first_permit"},
        "evaluations": [
            {"action": {"name": "document.deny"}},
            {},
            {"action": {"name": "document.deny"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let evaluations = json["evaluations"]
        .as_array()
        .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
    assert_eq!(evaluations.len(), 2, "{json}");
    assert_eq!(evaluations[0]["decision"], false);
    assert_eq!(evaluations[0]["context"]["reason"], "deny");
    assert!(evaluations[0]["context"].get("code").is_none());
    assert_eq!(evaluations[1]["decision"], true);
}

#[tokio::test]
pub(super) async fn authzen_boxcar_per_item_errors_keep_siblings_and_return_200() {
    use axum::http::StatusCode;

    fn assert_error_then_permit(json: &serde_json::Value, fragment: &str) {
        let evaluations = json["evaluations"]
            .as_array()
            .unwrap_or_else(|| panic!("expected evaluations array: {json}"));
        assert_eq!(evaluations.len(), 2, "{json}");
        let error = &evaluations[0];
        assert_eq!(error["decision"], false, "{json}");
        assert_eq!(error["context"]["reason"], "error", "{json}");
        assert_eq!(error["context"]["decision_id"], "", "{json}");
        assert_eq!(error["context"]["policy_id"], "", "{json}");
        assert_eq!(error["context"]["error"]["status"], 400, "{json}");
        let message = error["context"]["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("expected error message: {json}"));
        assert!(message.contains(fragment), "{json}");
        assert_eq!(evaluations[1]["decision"], true, "{json}");
        assert_evaluation_identity(&evaluations[1]);
    }

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();

    // No top-level subject: the first item inherits nothing and fails
    // per-item, while the second supplies its own subject and evaluates.
    let body = serde_json::json!({
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {},
            {"subject": {"type": "user", "id": "bob@example.com"}}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_error_then_permit(&json, "subject");

    // First item mistypes the action name so item deserialization fails;
    // the valid sibling (with an ignored unknown member per §10) still
    // evaluates under the default `execute_all` semantic.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {"action": {"name": 42}},
            {"unknown_future_member": true}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_error_then_permit(&json, "expected shape");

    // A malformed known policy attribute must not be projected as an empty
    // list, which could satisfy a negated membership rule.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [
            {"subject": {"type": "user", "id": "alice@example.com",
                          "properties": {"groups": "finance"}}},
            {}
        ]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_error_then_permit(&json, "groups property must be an array of strings");
}

#[tokio::test]
pub(super) async fn authzen_boxcar_rejects_invalid_requests() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": {"action": {"name": "document.read"}}
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("expected shape"),
        "{json}"
    );

    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "options": {"evaluations_semantic": "stop_at_first_deny"},
        "evaluations": [{}]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("evaluations_semantic"),
        "{json}"
    );

    let mut config = authzen_route_config();
    config.server.paths.authzen_evaluations_max = 2;
    let fixture = state_with_bundle(
        config,
        serde_json::json!({"version": "1", "default_decision": "allow", "rules": []}),
    )
    .await;
    let state = fixture.state();
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [{}, {}, {}]
    });
    let (status, json) = post_authzen_boxcar(boxcar_app(&state), &state, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains('2'), "{json}");
    assert!(message.contains("must not exceed"), "{json}");
}
