use super::*;

#[test]
fn server_paths_well_known_authzen_trimmed_collision_rejected() {
    // pep_decision_routes registers the trimmed well-known authzen
    // configuration plus the identifier path as exact GET routes, so a
    // trimmed collision with another exact path would panic at router
    // construction.
    let mut config = minimal_config();
    config.server.paths.jwks = "/custom".to_string();
    config.server.paths.well_known_authzen_configuration = "/custom/".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("jwks"), "{err}");

    // Reversed pairing trims the other way: the slash form collides too.
    let mut config = minimal_config();
    config.server.paths.jwks = "/custom/".to_string();
    config.server.paths.well_known_authzen_configuration = "/custom".to_string();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("jwks"), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_collision_rejected() {
    // pep_decision_routes mounts B + identifier_path(public_base_url) as the
    // discovery GET route (plus the slash form). With a non-root identifier
    // the mounted route moves off the bare base, so a collision there is
    // invisible to the trimmed-base check and must be rejected here.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    let discovery = config
        .server
        .paths
        .authzen_discovery_route(&config.server.public_base_url);
    assert_eq!(
        discovery, "/.well-known/authzen-configuration/tenant",
        "shared derivation must match the router"
    );
    config.server.paths.authzen_evaluation = discovery.clone();
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("authzen_evaluation"), "{err}");
    assert!(err.message().contains(&discovery), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_slash_collision_rejected() {
    // The trailing-slash form of the computed discovery route is mounted too,
    // so an exact match against it must fail validation the same way the
    // bare-base slash form does.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    let discovery = config
        .server
        .paths
        .authzen_discovery_route(&config.server.public_base_url);
    config.server.paths.authzen_evaluation = format!("{discovery}/");
    let err = config.validate().unwrap_err();
    assert!(err.message().contains("collision"), "{err}");
    assert!(
        err.message().contains("well_known_authzen_configuration"),
        "{err}"
    );
    assert!(err.message().contains("authzen_evaluation"), "{err}");
}

#[test]
fn server_paths_well_known_authzen_computed_discovery_no_collision_passes() {
    // A non-root identifier with no overlapping path validates fine, and the
    // shared helper keeps root identifiers on the bare base.
    let mut config = minimal_config();
    config.server.public_base_url = "https://example.com/tenant".to_string();
    config
        .validate()
        .expect("non-root identifier without collisions validates");
    let root = minimal_config();
    assert_eq!(
        root.server
            .paths
            .authzen_discovery_route(&root.server.public_base_url),
        "/.well-known/authzen-configuration",
        "root identifier stays on the trimmed base"
    );
    assert_eq!(
        authzen_identifier_path("https://example.com/tenant"),
        "/tenant"
    );
    assert_eq!(authzen_identifier_path("https://example.com/"), "");
    assert_eq!(authzen_identifier_path("https://example.com"), "");
}
