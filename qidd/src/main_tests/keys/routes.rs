use super::*;

#[test]
fn optional_protocol_route_surfaces_follow_realm_capabilities() {
    let mut config = minimal_config();

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces::default()
    );

    config.realms[0].pep_registrations.enabled = true;
    config.realms[0].protocols.saml.enabled = true;
    config.realms[0].protocols.scim.enabled = true;
    config.realms[0].protocols.scim.cursor_secret =
        Some("0123456789abcdef0123456789abcdef".to_string());
    config.realms[0].protocols.fedcm.enabled = true;
    config.realms[0].protocols.federation.enabled = true;
    config.realms[0].protocols.oauth.par.enabled = true;

    assert_eq!(
        optional_protocol_route_surfaces(&config),
        OptionalProtocolRouteSurfaces {
            proxy: true,
            saml: true,
            scim: true,
            fedcm: true,
            federation: true,
            par: true,
            ssf: true,
        }
    );
}
