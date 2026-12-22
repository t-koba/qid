use super::*;

#[test]
fn request_id_accepts_arbitrary_header_safe_value() {
    for value in [
        "req-01HZZZZZZZZZZZZZZZZZZZZZZZ",
        "req+abc/def with spaces",
        "req+abc/def",
    ] {
        let headers = headers(&[("x-request-id", value)]);
        assert_eq!(request_id_from_headers(&headers).as_deref(), Some(value));
    }
}

#[test]
fn request_id_ignores_duplicate_field_lines() {
    let mut headers = headers(&[("x-request-id", "first")]);
    headers.append("x-request-id", HeaderValue::from_static("second"));
    assert!(
        request_id_from_headers(&headers).is_none(),
        "an ambiguous request ID must not be echoed or logged"
    );
}

#[tokio::test]
async fn request_id_layer_echoes_long_header_safe_value() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::get;
    use tower::ServiceExt;

    let value = "x".repeat(1024);
    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(request_id_layer));
    let req = Request::builder()
        .uri("/health")
        .header("x-request-id", value.clone())
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.headers()["x-request-id"], value);
}

#[test]
fn request_id_rejects_control_characters_and_accepts_long_values() {
    assert!(!valid_request_id(""));
    assert!(!valid_request_id("bad\nvalue"));
    assert!(!valid_request_id("bad\u{7f}value"));
    assert!(valid_request_id(&"x".repeat(1024)));
}
