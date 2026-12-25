use super::*;

#[test]
fn csrf_allows_machine_clients_without_browser_signal() {
    let headers = headers(&[("host", "id.example.com")]);
    assert!(!is_cross_site_request(
        &headers,
        &origin_form_uri(),
        "https"
    ));
}

#[tokio::test]
async fn csrf_rejects_configured_session_cookie_without_browser_provenance() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use tower::ServiceExt;

    let path = "/admin/api/v1/test/clients";
    let app = Router::new().route(path, post(|| async { "ok" })).layer(
        axum::middleware::from_fn_with_state(
            CsrfConfig::new(ServerPaths::default(), "https", ["qid-session"]),
            csrf_protection_layer,
        ),
    );
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "id.example.com")
        .header("cookie", "other=value; qid-session=ambient")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn csrf_preserves_headerless_machine_requests_and_same_origin_sessions() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use tower::ServiceExt;

    let path = "/admin/api/v1/test/clients";
    let app = Router::new().route(path, post(|| async { "ok" })).layer(
        axum::middleware::from_fn_with_state(
            CsrfConfig::new(ServerPaths::default(), "https", ["qid-session"]),
            csrf_protection_layer,
        ),
    );

    let machine_request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "id.example.com")
        .header(
            "cookie",
            "unrelated=value; qid-session-shadow=not-a-session",
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(machine_request).await.unwrap().status(),
        StatusCode::OK
    );

    let browser_request = Request::builder()
        .method("POST")
        .uri(path)
        .header("host", "id.example.com")
        .header("origin", "https://id.example.com")
        .header("cookie", "qid-session=ambient")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.oneshot(browser_request).await.unwrap().status(),
        StatusCode::OK
    );
}
