use super::super::split_host_header;

#[test]
fn host_header_matching_is_case_insensitive_with_default_port_equivalence() {
    assert_eq!(
        split_host_header("PS.EXAMPLE.COM"),
        Some(("ps.example.com".to_string(), 443))
    );
    assert_eq!(
        split_host_header("ps.example.com:443"),
        Some(("ps.example.com".to_string(), 443))
    );
    assert_eq!(
        split_host_header("ps.example.com:8443"),
        Some(("ps.example.com".to_string(), 8443))
    );
}
