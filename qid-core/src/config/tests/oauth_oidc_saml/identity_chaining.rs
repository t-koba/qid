use super::super::super::*;
use super::super::minimal_config;

fn destination() -> IdentityChainingDestination {
    IdentityChainingDestination {
        issuer: "https://as.destination.example".to_string(),
        scopes: vec!["read".to_string()],
        requester_client_ids: vec!["exchange-client".to_string()],
    }
}

fn public_jwks() -> serde_json::Value {
    serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "source-signing-key",
            "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "y": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            "use": "sig",
            "alg": "ES256"
        }]
    })
}

#[test]
fn identity_chaining_is_disabled_by_default_and_requires_explicit_trust() {
    let mut config = minimal_config();
    assert!(!config.realms[0].protocols.oauth.identity_chaining.enabled);
    assert!(
        config.realms[0]
            .protocols
            .oauth
            .identity_chaining
            .destinations
            .is_empty()
    );
    assert!(
        config.realms[0]
            .protocols
            .oauth
            .identity_chaining
            .trusted_issuers
            .is_empty()
    );
    config.validate().unwrap();

    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .destinations = vec![destination()];
    let error = config.validate().unwrap_err();
    assert!(error.message().contains("require enabled: true"));

    config.realms[0].protocols.oauth.identity_chaining.enabled = true;
    let error = config.validate().unwrap_err();
    assert!(error.message().contains("require pairwise_subject_secret"));
    config.realms[0].pairwise_subject_secret = Some(PairwiseSubjectSecret::new(
        "identity-chaining-test-secret-with-at-least-32-bytes",
    ));
    config.validate().unwrap();
}

#[test]
fn identity_chaining_rejects_ambiguous_or_private_trust_configuration() {
    let mut config = minimal_config();
    config.realms[0].protocols.oauth.identity_chaining.enabled = true;
    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .trusted_issuers = vec![TrustedJwtAuthorizationGrantIssuer {
        issuer: "https://as.source.example".to_string(),
        jwks: public_jwks(),
        requester_client_ids: vec!["redeemer".to_string()],
    }];
    config.validate().unwrap();

    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .trusted_issuers[0]
        .jwks = serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "private-key",
            "x": "x",
            "y": "y",
            "d": "not-public"
        }]
    });
    let error = config.validate().unwrap_err();
    assert!(error.message().contains("only public key material"));

    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .trusted_issuers[0]
        .jwks = public_jwks();
    config.realms[0]
        .protocols
        .oauth
        .identity_chaining
        .trusted_issuers[0]
        .issuer = "http://as.source.example".to_string();
    let error = config.validate().unwrap_err();
    assert!(error.message().contains("must be an HTTPS URL"));
}
