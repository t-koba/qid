use super::*;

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
