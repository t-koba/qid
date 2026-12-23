use super::*;

#[test]
fn server_paths_well_known_authzen_configuration_metacharacters_rejected() {
    // The discovery base is literal by contract: it is concatenated with the
    // identifier path and mounted by `pep_decision_routes`. A `:` or `*`
    // anywhere in the trimmed base would silently become Axum param/wildcard
    // syntax, so validation must reject it before any router construction.
    for well_known in [
        "/.well-known/authzen-configuration/:id",
        "/.well-known/authzen-configuration/*",
        "/.well-known/auth:zen-configuration",
        "/.well-known/authzen-config*uration",
        "/.well-known/authzen-configuration/:realm",
    ] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config
            .validate()
            .expect_err("metacharacter discovery base must fail");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{well_known}: {err}"
        );
        assert!(
            err.message().contains(well_known.trim_end_matches('/')),
            "{well_known}: {err}"
        );
    }
}

#[test]
fn server_paths_well_known_authzen_configuration_plain_passes() {
    // The default base contains no router metacharacters and must keep
    // validating, with and without a trailing slash.
    for well_known in [
        "/.well-known/authzen-configuration",
        "/.well-known/authzen-configuration/",
    ] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        config
            .validate()
            .unwrap_or_else(|e| panic!("{well_known} must validate: {e}"));
    }
}
