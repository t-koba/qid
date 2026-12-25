use super::*;

#[test]
fn csrf_allows_same_origin_signal() {
    let headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com"),
    ]);
    assert!(!is_cross_site_request(
        &headers,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_allows_same_origin_fetch_metadata_without_origin() {
    let headers = headers(&[
        ("host", "id.example.com"),
        ("sec-fetch-site", "same-origin"),
    ]);
    assert!(!is_cross_site_request(
        &headers,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_accepts_origin_form_http_request_with_http_public_scheme() {
    let headers = headers(&[
        ("host", "localhost:8080"),
        ("origin", "http://localhost:8080"),
    ]);
    assert!(!is_cross_site_request(&headers, &origin_form_uri(), "http"));
}

#[test]
fn csrf_rejects_origin_form_http_request_with_https_public_scheme() {
    let headers = headers(&[
        ("host", "localhost:8080"),
        ("origin", "http://localhost:8080"),
    ]);
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_ignores_forwarded_proto_when_public_scheme_is_configured() {
    // A forwarded plaintext scheme cannot downgrade a configured https.
    let plaintext_origin = headers(&[
        ("host", "localhost:8080"),
        ("origin", "http://localhost:8080"),
        ("x-forwarded-proto", "http"),
    ]);
    assert!(is_cross_site_request(
        &plaintext_origin,
        &origin_form_uri(),
        "https"
    ));

    // A forwarded secure scheme cannot upgrade a configured http.
    let secure_origin = headers(&[
        ("host", "localhost:8080"),
        ("origin", "https://localhost:8080"),
        ("x-forwarded-proto", "https"),
    ]);
    assert!(is_cross_site_request(
        &secure_origin,
        &origin_form_uri(),
        "http"
    ));

    // The configured https scheme still accepts a matching origin even
    // when forwarded metadata conflicts with it.
    let secure_origin = headers(&[
        ("host", "localhost:8080"),
        ("origin", "https://localhost:8080"),
        ("x-forwarded-proto", "http"),
    ]);
    assert!(!is_cross_site_request(
        &secure_origin,
        &origin_form_uri(),
        "https"
    ));
}

#[tokio::test]
async fn csrf_layer_ignores_absolute_request_uri_scheme() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::post;
    use tower::ServiceExt;

    // An absolute-form request URI advertising `http` must not downgrade
    // the configured public scheme behind a TLS-terminating proxy.
    let app = Router::new()
        .route("/admin/api/v1/test/clients", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            CsrfConfig::new(ServerPaths::default(), "https", ["__Host-qid"]),
            csrf_protection_layer,
        ));
    let req = Request::builder()
        .method("POST")
        .uri("http://id.example.com/admin/api/v1/test/clients")
        .header("host", "id.example.com")
        .header("origin", "https://id.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);

    // The reverse conflict is ignored too: an `https` request URI does not
    // upgrade a configured `http` public scheme.
    let app = Router::new()
        .route("/admin/api/v1/test/clients", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(
            CsrfConfig::new(ServerPaths::default(), "http", ["__Host-qid"]),
            csrf_protection_layer,
        ));
    let req = Request::builder()
        .method("POST")
        .uri("https://id.example.com/admin/api/v1/test/clients")
        .header("host", "id.example.com")
        .header("origin", "http://id.example.com")
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
}
