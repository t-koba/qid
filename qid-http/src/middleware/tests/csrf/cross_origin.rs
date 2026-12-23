use super::*;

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
fn csrf_rejects_cross_origin_for_native_h2_uri_authority() {
    let headers = headers(&[("origin", "https://evil.example.com")]);
    let uri = Uri::from_static("https://id.example.com/admin/api/v1/test/clients");
    assert!(is_cross_site_request(&headers, &uri, "https"));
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
