use super::*;

#[test]
fn server_paths_authzen_identifier_metacharacters_rejected() {
    // Axum 0.7 treats `:` and `*` in the route pattern as parameter/wildcard
    // syntax, so an identifier path containing either anywhere must fail
    // validation before any router construction.
    for url in [
        "https://example.com/tenant/:id",
        "https://example.com/tenant/*",
        "https://example.com/tenant/a:b",
        "https://example.com/tenant/ab*cd",
    ] {
        let mut config = minimal_config();
        config.server.public_base_url = url.to_string();
        let err = config
            .validate()
            .expect_err("metacharacter identifier must fail");
        assert!(
            err.message().contains("server.public_base_url"),
            "{url}: {err}"
        );
        let identifier = authzen_identifier_path(url);
        assert!(
            !identifier.is_empty(),
            "{url}: expected non-root identifier"
        );
        assert!(err.message().contains(&identifier), "{url}: {err}");
    }
}

#[test]
fn server_paths_authzen_identifier_plain_and_root_pass() {
    // Plain non-root identifiers and root identifiers contain no router
    // metacharacters and must keep validating.
    for url in [
        "https://example.com/tenant",
        "https://example.com",
        "https://example.com/",
    ] {
        let mut config = minimal_config();
        config.server.public_base_url = url.to_string();
        config
            .validate()
            .unwrap_or_else(|e| panic!("{url} must validate: {e}"));
    }
}
