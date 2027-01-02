use super::cache::cache_ttl_state;
use super::*;

#[tokio::test]
pub(super) async fn authzen_evaluation_error_responses() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = pep_decision_routes(
        &state.config.server.paths,
        &state.config.server.public_base_url,
    )
    .layer(axum::middleware::from_fn(
        qid_http::middleware::request_id_layer,
    ))
    .with_state(state.clone());

    let cases = [
        (
            "non-JSON content type",
            "text/plain",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "Content-Type",
        ),
        ("empty body", "application/json", "", "not valid JSON"),
        ("malformed JSON", "application/json", "{", "not valid JSON"),
        (
            "missing resource",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"}}"#,
            "expected shape",
        ),
        (
            "missing action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "mistyped action name",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":7},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.type",
            "application/json",
            r#"{"subject":{"id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing subject.id",
            "application/json",
            r#"{"subject":{"type":"user"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"id":"doc-1"}}"#,
            "expected shape",
        ),
        (
            "missing resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document"}}"#,
            "expected shape",
        ),
        (
            "blank subject.type",
            "application/json",
            r#"{"subject":{"type":"  ","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.type",
        ),
        (
            "blank subject.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"  "},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "subject.id",
        ),
        (
            "blank resource.type",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"  ","id":"doc-1"}}"#,
            "resource.type",
        ),
        (
            "blank resource.id",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com"},"action":{"name":"read"},"resource":{"type":"document","id":"  "}}"#,
            "resource.id",
        ),
        (
            "malformed groups property",
            "application/json",
            r#"{"subject":{"type":"user","id":"alice@example.com","properties":{"groups":"admin"}},"action":{"name":"read"},"resource":{"type":"document","id":"doc-1"}}"#,
            "groups property must be an array of strings",
        ),
    ];

    for (case, content_type, body, fragment) in cases {
        let req = Request::builder()
            .method("POST")
            .uri("/access/v1/evaluation")
            .header(CONTENT_TYPE, content_type)
            .header("x-request-id", "req.authzen-errors")
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {}", pep_adapter_token(&state)),
            )
            .body(Body::from(body))
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{case}");
        assert_eq!(
            res.headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json"),
            "{case}"
        );
        assert_eq!(
            res.headers()
                .get("x-request-id")
                .and_then(|value| value.to_str().ok()),
            Some("req.authzen-errors"),
            "{case}"
        );
        let body = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
        let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let message = error
            .get("error")
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| panic!("{case}: expected an error string: {error}"));
        assert!(
            message.contains(fragment),
            "{case}: unexpected error: {message}"
        );
    }
}

#[tokio::test]
pub(super) async fn authzen_evaluation_returns_a_permit_with_decision_identity() {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header::AUTHORIZATION, header::CONTENT_TYPE},
    };
    use tower::ServiceExt;

    let fixture = cache_ttl_state(authzen_route_config(), "allow").await;
    let state = fixture.state();
    let app = boxcar_app(&state);
    let body = serde_json::json!({
        "subject": {
            "type": "user",
            "id": "alice@example.com",
            "properties": {"groups": ["finance", "engineering"]}
        },
        "action": {"name": "document.read"},
        "resource": {
            "type": "document",
            "id": "finance.example.com",
            "properties": {"host": "finance.example.com"}
        }
    })
    .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/access/v1/evaluation")
        .header(CONTENT_TYPE, "application/json")
        .header("x-request-id", "req+authzen/success")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", pep_adapter_token(&state)),
        )
        .body(Body::from(body))
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok()),
        Some("req+authzen/success")
    );
    let bytes = axum::body::to_bytes(res.into_body(), 16_384).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["decision"], true, "{json}");
    assert_evaluation_identity(&json);
}
