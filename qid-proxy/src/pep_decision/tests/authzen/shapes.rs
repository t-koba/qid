use super::cache::allow_deny_boxcar_state;
use super::*;

#[tokio::test]
pub(super) async fn authzen_endpoints_reject_each_others_request_shape() {
    use axum::http::StatusCode;

    let fixture = allow_deny_boxcar_state().await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    // A non-empty boxcar belongs to the plural endpoint.
    let body = serde_json::json!({
        "subject": {"type": "user", "id": "alice@example.com"},
        "action": {"name": "document.read"},
        "resource": {"type": "document", "id": "doc-1"},
        "evaluations": [{}]
    });
    let (status, json) =
        post_authzen_body_at(app.clone(), &state, "/access/v1/evaluation", &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    let message = json["error"]
        .as_str()
        .unwrap_or_else(|| panic!("expected error string: {json}"));
    assert!(message.contains("evaluations"), "{json}");
    // §7.1: an absent or empty evaluations array on the plural endpoint is the
    // single request, answered with the single decision shape.
    for evaluations in [None, Some(serde_json::json!([]))] {
        let mut body = serde_json::json!({
            "subject": {"type": "user", "id": "alice@example.com"},
            "action": {"name": "document.read"},
            "resource": {"type": "document", "id": "doc-1"}
        });
        if let Some(evaluations) = evaluations {
            body["evaluations"] = evaluations;
        }
        let (status, json) =
            post_authzen_body_at(app.clone(), &state, "/access/v1/evaluations", &body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["decision"], true, "{json}");
        assert!(json["evaluations"].is_null(), "{json}");
        // The singular endpoint ignores an empty evaluations array.
        let (status, json) =
            post_authzen_body_at(app.clone(), &state, "/access/v1/evaluation", &body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["decision"], true, "{json}");
    }
}
