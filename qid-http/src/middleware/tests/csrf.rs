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
fn csrf_rejects_cross_origin_signal() {
    let headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://evil.example.com"),
    ]);
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_rejects_non_same_origin_fetch_metadata_without_origin() {
    for site in ["cross-site", "same-site", "unknown"] {
        let headers = headers(&[("host", "id.example.com"), ("sec-fetch-site", site)]);
        assert!(
            is_cross_site_request(&headers, &origin_form_uri(), "https"),
            "site {site}"
        );
    }
}

#[test]
fn csrf_rejects_unparseable_fetch_metadata_without_origin() {
    let name = HeaderName::from_static("sec-fetch-site");
    for value in [
        HeaderValue::from_bytes(&[0xff]).unwrap(),
        HeaderValue::from_static(""),
    ] {
        let mut headers = headers(&[("host", "id.example.com")]);
        headers.insert(name.clone(), value);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }
}

fn malformed_header_values() -> [HeaderValue; 2] {
    [
        HeaderValue::from_bytes(&[0xff]).unwrap(),
        HeaderValue::from_static(""),
    ]
}

#[test]
fn csrf_rejects_unparseable_origin() {
    for value in malformed_header_values() {
        let mut headers = headers(&[("host", "id.example.com")]);
        headers.insert(ORIGIN, value);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }
}

#[test]
fn csrf_rejects_unparseable_referer_without_origin() {
    for value in malformed_header_values() {
        let mut headers = headers(&[("host", "id.example.com")]);
        headers.insert(REFERER, value);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }
}

#[test]
fn csrf_rejects_unparseable_origin_not_rescued_by_same_origin_referer() {
    for value in malformed_header_values() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("referer", "https://id.example.com/settings"),
        ]);
        headers.insert(ORIGIN, value);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }
    // A valid Origin still takes precedence over an unusable Referer.
    let mut headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com"),
    ]);
    headers.insert(REFERER, malformed_header_values()[0].clone());
    assert!(!is_cross_site_request(
        &headers,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_rejects_unparseable_referer_not_rescued_by_same_origin_fetch_metadata() {
    for value in malformed_header_values() {
        let mut headers = headers(&[
            ("host", "id.example.com"),
            ("sec-fetch-site", "same-origin"),
        ]);
        headers.insert(REFERER, value);
        assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
    }
    // A valid Referer still takes precedence over Sec-Fetch-Site.
    let headers = headers(&[
        ("host", "id.example.com"),
        ("referer", "https://id.example.com/settings"),
        ("sec-fetch-site", "cross-site"),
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
fn csrf_allows_machine_clients_without_browser_signal() {
    let headers = headers(&[("host", "id.example.com")]);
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

#[test]
fn csrf_accepts_native_h2_uri_authority_without_host_header() {
    let headers = headers(&[("origin", "https://id.example.com")]);
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(!is_cross_site_request(&headers, &uri, "https"));
}

#[test]
fn csrf_rejects_cross_origin_for_native_h2_uri_authority() {
    let headers = headers(&[("origin", "https://evil.example.com")]);
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(is_cross_site_request(&headers, &uri, "https"));
}

#[test]
fn csrf_rejects_host_header_conflicting_with_uri_authority() {
    let headers = headers(&[
        ("host", "evil.example.com"),
        ("origin", "https://evil.example.com"),
    ]);
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(is_cross_site_request(&headers, &uri, "https"));
}

#[test]
fn csrf_rejects_unusable_target_authority_without_falling_back_to_uri() {
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    let bad_host = headers(&[("origin", "https://id.example.com")]);
    let mut with_bad_host = bad_host;
    with_bad_host.insert(HOST, HeaderValue::from_static("user@id.example.com"));
    assert!(is_cross_site_request(&with_bad_host, &uri, "https"));

    // An empty Host must fail closed and never fall back to the URI
    // authority, even when that authority alone would match the Origin.
    let mut with_empty_host = headers(&[("origin", "https://id.example.com")]);
    with_empty_host.insert(HOST, HeaderValue::from_static(""));
    assert!(target_authority(&with_empty_host, &uri).is_none());
    assert!(is_cross_site_request(&with_empty_host, &uri, "https"));

    let without_host = headers(&[("origin", "https://id.example.com")]);
    let uri = Uri::from_static("https://user@id.example.com/admin");
    assert!(is_cross_site_request(&without_host, &uri, "https"));
}

#[test]
fn csrf_rejects_duplicate_origin_instead_of_using_the_first_value() {
    let mut headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com"),
        // A same-origin Referer must not rescue an ambiguous Origin.
        ("referer", "https://id.example.com/settings"),
    ]);
    headers.append(ORIGIN, HeaderValue::from_static("https://evil.example.com"));
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_rejects_duplicate_referer_instead_of_using_the_first_value() {
    let mut headers = headers(&[
        ("host", "id.example.com"),
        ("referer", "https://id.example.com/settings"),
        ("sec-fetch-site", "same-origin"),
    ]);
    headers.append(
        REFERER,
        HeaderValue::from_static("https://evil.example.com/settings"),
    );
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_rejects_duplicate_sec_fetch_site_instead_of_using_the_first_value() {
    let mut headers = headers(&[
        ("host", "id.example.com"),
        ("sec-fetch-site", "same-origin"),
    ]);
    headers.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_rejects_duplicate_host_instead_of_using_the_first_value() {
    let mut headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com"),
    ]);
    headers.append(HOST, HeaderValue::from_static("evil.example.com"));
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(target_authority(&headers, &uri).is_none());
    assert!(is_cross_site_request(&headers, &uri, "https"));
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
            CsrfConfig::new(ServerPaths::default(), "https"),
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
            CsrfConfig::new(ServerPaths::default(), "http"),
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

#[test]
fn csrf_rejects_origin_with_path_query_fragment_or_userinfo() {
    for origin in [
        "https://id.example.com/admin",
        "https://id.example.com/?q=1",
        "https://id.example.com#section",
        "https://user@id.example.com",
        "https://user:pass@id.example.com",
        r"https://id.example.com\admin",
    ] {
        let headers = headers(&[("host", "id.example.com"), ("origin", origin)]);
        assert!(
            is_cross_site_request(&headers, &origin_form_uri(), "https"),
            "origin {origin}"
        );
    }
}

#[test]
fn csrf_rejects_origin_port_mismatch() {
    let mismatch = headers(&[
        ("host", "id.example.com:8443"),
        ("origin", "https://id.example.com:9443"),
    ]);
    assert!(is_cross_site_request(
        &mismatch,
        &origin_form_uri(),
        "https"
    ));
    let explicit = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com:8443"),
    ]);
    assert!(is_cross_site_request(
        &explicit,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_rejects_referer_userinfo_and_port_mismatch() {
    let userinfo = headers(&[
        ("host", "id.example.com"),
        ("referer", "https://user@id.example.com/settings"),
    ]);
    assert!(is_cross_site_request(
        &userinfo,
        &origin_form_uri(),
        "https"
    ));
    let mismatch = headers(&[
        ("host", "id.example.com:8443"),
        ("referer", "https://id.example.com:9443/settings"),
    ]);
    assert!(is_cross_site_request(
        &mismatch,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_rejects_non_absolute_origin_values() {
    for origin in [
        "null",
        "id.example.com",
        "//id.example.com",
        "https:///admin",
    ] {
        let headers = headers(&[("host", "id.example.com"), ("origin", origin)]);
        assert!(
            is_cross_site_request(&headers, &origin_form_uri(), "https"),
            "origin {origin}"
        );
    }
}

#[test]
fn csrf_rejects_referer_with_invalid_path_query_or_fragment() {
    for referer in [
        "https://id.example.com/settings?x=%zz",
        "https://id.example.com/settings?x=%2",
        "https://id.example.com/settings?x=%",
        "https://id.example.com/my settings",
        "https://id.example.com/settings?a=1 2",
        "https://id.example.com/settings#<script>",
        "https://id.example.com/settings#a>b",
        "https://id.example.com/settings#a<b",
        "https://id.example.com/settings#a\"b",
    ] {
        let headers = headers(&[("host", "id.example.com"), ("referer", referer)]);
        assert!(
            is_cross_site_request(&headers, &origin_form_uri(), "https"),
            "referer {referer}"
        );
    }
}

#[test]
fn csrf_accepts_referer_with_path_query_and_fragment() {
    for referer in [
        "https://id.example.com/settings?tab=1#section",
        "https://id.example.com/a/b-c_d.e~f!$&'()*+,;=:@?q=a%20b#part%20one?more=1",
        "https://id.example.com/settings?tags[]=a",
        "https://id.example.com/settings?q[]=1&x=2",
        "https://id.example.com/a|b",
        "https://id.example.com/a{b}",
        "https://id.example.com/a}b",
        "https://id.example.com/a\\b",
        "https://id.example.com/a^b",
        "https://id.example.com/a`b",
        "https://id.example.com/settings?a=1|2",
        "https://id.example.com/settings?q=a%20b",
    ] {
        let headers = headers(&[("host", "id.example.com"), ("referer", referer)]);
        assert!(
            !is_cross_site_request(&headers, &origin_form_uri(), "https"),
            "referer {referer}"
        );
    }
}

#[test]
fn csrf_accepts_origin_with_explicit_default_port() {
    let omitted = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com:443"),
    ]);
    assert!(!is_cross_site_request(
        &omitted,
        &origin_form_uri(),
        "https"
    ));
    let explicit = headers(&[
        ("host", "id.example.com:443"),
        ("origin", "https://id.example.com:443"),
    ]);
    assert!(!is_cross_site_request(
        &explicit,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_rejects_malformed_origin_not_rescued_by_referer() {
    let headers = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com/admin"),
        ("referer", "https://id.example.com/settings"),
    ]);
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_rejects_malformed_referer_not_rescued_by_fetch_metadata() {
    let headers = headers(&[
        ("host", "id.example.com"),
        ("referer", "https://user@id.example.com/settings"),
        ("sec-fetch-site", "same-origin"),
    ]);
    assert!(is_cross_site_request(&headers, &origin_form_uri(), "https"));
}

#[test]
fn csrf_treats_trailing_dot_host_as_cross_origin() {
    let dotted_origin = headers(&[
        ("host", "id.example.com"),
        ("origin", "https://id.example.com."),
    ]);
    assert!(is_cross_site_request(
        &dotted_origin,
        &origin_form_uri(),
        "https"
    ));

    let dotted_host = headers(&[
        ("host", "id.example.com."),
        ("origin", "https://id.example.com"),
    ]);
    assert!(is_cross_site_request(
        &dotted_host,
        &origin_form_uri(),
        "https"
    ));

    let matching = headers(&[
        ("host", "id.example.com."),
        ("origin", "https://ID.EXAMPLE.COM."),
    ]);
    assert!(!is_cross_site_request(
        &matching,
        &origin_form_uri(),
        "https"
    ));
}

#[test]
fn csrf_compares_ipv6_authorities_with_effective_port() {
    let same = headers(&[("host", "[::1]:8443"), ("origin", "HTTPS://[::1]:8443")]);
    assert!(!is_cross_site_request(&same, &origin_form_uri(), "https"));
    let mismatch = headers(&[("host", "[::1]:8443"), ("origin", "https://[::1]:9443")]);
    assert!(is_cross_site_request(
        &mismatch,
        &origin_form_uri(),
        "https"
    ));
}
