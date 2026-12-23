use super::*;

#[test]
fn server_paths_authzen_search_custom_paths_are_honored() {
    let mut config = minimal_config();
    config.server.paths.authzen_search_subject = "/custom/search/subjects".to_string();
    config.server.paths.authzen_search_resource = "/custom/search/resources".to_string();
    config.server.paths.authzen_search_action = "/custom/search/actions".to_string();
    config.server.paths.authzen_search_max = 10;
    config.validate().expect("custom search paths validate");
    assert_eq!(
        config.server.paths.authzen_search_subject,
        "/custom/search/subjects"
    );
    assert_eq!(config.server.paths.authzen_search_max, 10);
}

#[test]
fn server_paths_authzen_search_duplicate_path_rejected() {
    for field in [
        "authzen_search_subject",
        "authzen_search_resource",
        "authzen_search_action",
    ] {
        let mut config = minimal_config();
        let health = config.server.paths.health.clone();
        match field {
            "authzen_search_subject" => config.server.paths.authzen_search_subject = health,
            "authzen_search_resource" => config.server.paths.authzen_search_resource = health,
            _ => config.server.paths.authzen_search_action = health,
        }
        let err = config.validate().unwrap_err();
        assert!(err.message().contains("duplicate"), "{field}: {err}");
    }
}

#[test]
fn server_paths_authzen_search_max_must_be_at_least_one() {
    let mut config = minimal_config();
    config.server.paths.authzen_search_max = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("authzen_search_max must be at least 1"),
        "{err}"
    );
}

#[test]
fn server_paths_authzen_search_scan_max_defaults_and_validates() {
    let parsed: ServerPaths = serde_json::from_value(serde_json::json!({})).unwrap();
    assert_eq!(
        parsed.authzen_search_scan_max,
        DEFAULT_AUTHZEN_SEARCH_SCAN_MAX
    );
    let mut config = minimal_config();
    config.server.paths.authzen_search_scan_max = 0;
    let err = config.validate().unwrap_err();
    assert!(
        err.message()
            .contains("authzen_search_scan_max must be at least 1"),
        "{err}"
    );
}
