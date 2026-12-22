use super::*;

#[test]
fn cors_helpers_keep_default_closed_and_parse_configured_origin() {
    let default_config = CorsConfig::default();
    assert!(cors_origins(&default_config).is_empty());

    let config = CorsConfig {
        allowed_origins: vec!["https://app.example.com".to_string()],
        ..CorsConfig::default()
    };
    assert_eq!(
        cors_origins(&config),
        vec![HeaderValue::from_static("https://app.example.com")]
    );
}
