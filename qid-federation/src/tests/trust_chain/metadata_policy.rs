use super::*;

#[test]
fn metadata_policy_validates_redirect_uris_and_allowed_hosts() {
    #[derive(Clone, Copy)]
    enum Expected {
        Accepted,
        Rejected(Option<&'static str>),
    }
    fn metadata(uris: &[&str]) -> OpenIdRelyingPartyMetadata {
        OpenIdRelyingPartyMetadata {
            scope: None,
            redirect_uris: Some(uris.iter().map(|uri| uri.to_string()).collect()),
            grant_types: Some(vec!["authorization_code".to_string()]),
        }
    }
    #[rustfmt::skip]
    let cases: [(&str, &[&str], &[&str], Expected); 6] = [
        // Parsed hosts (port, query, scheme case) match the allowlist; URIs are preserved.
        ("allowlisted hosts", &["rp.example"], &["https://rp.example?return=home", "https://rp.example:8443/cb", "https://RP.EXAMPLE/cb"], Expected::Accepted),
        ("allowlist matching is case-insensitive", &["RP.EXAMPLE"], &["https://rp.example?return=home", "https://rp.example:8443/cb", "https://RP.EXAMPLE/cb"], Expected::Accepted),
        // Userinfo in the authority is rejected through the shared validator.
        ("userinfo in authority", &["rp.example"], &["https://user@rp.example/cb", "https://@rp.example/cb", "https://user:pass@rp.example/cb"], Expected::Rejected(Some("invalid_redirect_uri"))),
        // Spoofed loopback, wildcard and fragment URIs are rejected.
        ("spoofed or malformed URIs", &[], &["http://localhost.evil.example/cb", "http://127.evil.example/cb", "https://*.rp.example/cb", "https://rp.example/cb#fragment"], Expected::Rejected(None)),
        // Genuine loopback and an uppercase scheme are accepted.
        ("genuine loopback and uppercase scheme", &[], &["http://localhost:3000/cb", "http://127.0.0.1:8080/cb", "http://[::1]/cb", "HTTPS://rp.example/cb"], Expected::Accepted),
        // Userinfo cannot be smuggled in behind an allowlisted host.
        ("userinfo behind allowlisted host", &["rp.example"], &["https://rp.example@evil.example/cb"], Expected::Rejected(None)),
    ];
    for (name, hosts, uris, expected) in cases {
        let allowed = hosts
            .iter()
            .map(|host| host.to_string())
            .collect::<Vec<_>>();
        match expected {
            Expected::Accepted => {
                let metadata = metadata(uris);
                let filtered = apply_metadata_policy(&metadata, &allowed)
                    .unwrap_or_else(|err| panic!("{name}: {err:?}"));
                assert_eq!(filtered.redirect_uris, metadata.redirect_uris, "{name}");
            }
            Expected::Rejected(code) => {
                for uri in uris {
                    let metadata = metadata(&[uri]);
                    let err = apply_metadata_policy(&metadata, &allowed)
                        .err()
                        .unwrap_or_else(|| panic!("{name}: {uri} was accepted"));
                    if let Some(code) = code {
                        assert_eq!(federation_error_code(&err), code, "{name}: {uri}");
                    }
                }
            }
        }
    }
}
