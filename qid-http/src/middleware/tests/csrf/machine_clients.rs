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
