use super::*;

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
