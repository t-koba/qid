use super::*;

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
