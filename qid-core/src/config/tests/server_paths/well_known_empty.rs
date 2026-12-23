use super::*;

#[test]
fn server_paths_well_known_authzen_empty_trimmed_rejected() {
    for well_known in ["/", "//"] {
        let mut config = minimal_config();
        config.server.paths.well_known_authzen_configuration = well_known.to_string();
        let err = config.validate().expect_err("empty trimmed base must fail");
        assert!(
            err.message().contains("well_known_authzen_configuration"),
            "{err}"
        );
    }
}
