use super::*;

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
