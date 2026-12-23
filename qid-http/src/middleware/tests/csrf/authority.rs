use super::*;

#[test]
fn csrf_accepts_native_h2_uri_authority_without_host_header() {
    let headers = headers(&[("origin", "https://id.example.com")]);
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(!is_cross_site_request(&headers, &uri, "https"));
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
