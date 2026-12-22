use super::*;

#[tokio::test]
async fn csp_headers_deny_framing_despite_x_frame_options_skip() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(csp_headers_layer))
        .layer(axum::middleware::from_fn(security_headers_middleware));

    let req = Request::builder()
        .uri("/health")
        .body(Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let csp = res
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        csp.contains("frame-ancestors 'none'"),
        "CSP must deny framing, got: {csp}"
    );
}

#[tokio::test]
async fn csp_headers_preserve_explicit_handler_policy() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderValue, Request, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tower::ServiceExt;

    let app = Router::new()
        .route(
            "/confirm",
            get(|| async {
                let mut response = StatusCode::OK.into_response();
                response.headers_mut().insert(
                    "content-security-policy",
                    HeaderValue::from_static(
                        "default-src 'none'; script-src 'nonce-test'; frame-ancestors 'none'",
                    ),
                );
                response
            }),
        )
        .layer(axum::middleware::from_fn(csp_headers_layer));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/confirm")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()["content-security-policy"],
        "default-src 'none'; script-src 'nonce-test'; frame-ancestors 'none'"
    );
}
