use super::*;

#[test]
fn exact_origin_authorization() {
    let policy = DestinationPolicyConfig {
        allowed_origins: vec![
            "https://x.example:443".into(),
            "http://127.0.0.1:8081".into(),
        ],
    };
    for (raw, allowed) in [
        ("https://x.example/path?query=1", true),
        ("https://x.example:443/", true),
        ("https://x.example:8443/", false),
        ("http://x.example/", false),
        ("https://x.example.evil/", false),
        ("https://evil.x.example/", false),
        ("https://user@x.example/", false),
        ("https://@x.example/", false),
        ("https://x.example/#fragment", false),
        ("/relative", false),
        ("https:x.example", false),
        ("", false),
        (" https://x.example", false),
        ("https://x.example/white space", false),
        ("https://x.example/\n", false),
        ("ftp://x.example/", false),
        ("http://localhost/", false),
        ("http://127.0.0.1/", false),
        ("http://[::1]/", false),
        ("http://127.0.0.1:8081/fixture", true),
        ("http://127.0.0.1:8082/fixture", false),
        ("http://127.0.0.1:0/", false),
    ] {
        assert_eq!(policy.authorize(raw).is_ok(), allowed, "{raw}");
        assert!(DestinationPolicyConfig::default().authorize(raw).is_err());
    }
    assert!(
        DestinationPolicyConfig {
            allowed_origins: vec!["https://x.example".into()]
        }
        .authorize("https://x.example:443/path")
        .is_ok()
    );
}

#[test]
fn configuration_rejects_non_origins_and_defaults_deny() {
    for raw in [
        "",
        "https://",
        "https://*.example",
        "https://.example",
        "example.com",
        "https://user@example.com",
        "https://example.com?query",
        "https://example.com/#fragment",
        "https://example.com/path",
        "https://example.com/foo/..",
        "http://localhost:",
        "http://localhost:0",
        "http://localhost:65536",
    ] {
        let policy = DestinationPolicyConfig {
            allowed_origins: vec![raw.into()],
        };
        assert!(
            matches!(
                policy.validate("test", "backchannel_logout"),
                Err(QidError::Config { .. })
            ),
            "{raw}"
        );
    }
    let omitted: ClientCallbackDestinationsConfig = serde_json::from_str("{}").unwrap();
    assert!(
        omitted
            .backchannel_logout
            .authorize("https://x.example")
            .is_err()
    );
    assert!(
        omitted
            .ciba_notification
            .authorize("https://x.example")
            .is_err()
    );
}
