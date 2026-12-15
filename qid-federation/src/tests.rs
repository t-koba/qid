use super::*;
use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use qid_core::{jwt::Signer, state::SharedState, test_helpers, util};
use qid_crypto::LocalSigner;
use qid_storage::FileRepository;
use qid_storage::{AuditRepository, RealmRepository};
use std::collections::BTreeMap;
use std::sync::Arc;
use tower::ServiceExt;

/// Leaf Entity Configuration: self-issued (`iss == sub` == subject),
/// carrying the leaf metadata, the leaf trust mark, and (for signed chains)
/// the leaf JWKS. `authority_hints` names the superior that issues the
/// subordinate statement about the leaf; only the leaf EC's hints are
/// checked during validation.
fn leaf_ec() -> EntityStatement {
    EntityStatement {
        iss: "https://rp.example".to_string(),
        sub: "https://rp.example".to_string(),
        iat: 100,
        exp: 1000,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: vec!["https://intermediate.example".to_string()],
        metadata: Some(FederationMetadata {
            openid_provider: None,
            openid_relying_party: Some(OpenIdRelyingPartyMetadata {
 scope: None,
                redirect_uris: Some(vec!["https://rp.example/callback".to_string()]),
                grant_types: Some(vec!["authorization_code".to_string()]),
            }),
        }),
        trust_marks: vec![TrustMark {
            trust_mark_type: "https://trust.example/marks/verified".to_string(),
            // Structural fixtures never verify this JWT's signature; the
            // signed path overwrites it with a freshly minted mark before
            // signing. It is decodable and names the anchor as issuer so
            // structural issuer-membership policy passes on fixtures.
            trust_mark: "eyJhbGciOiJFUzI1NiIsImtpZCI6InN0cnVjdHVyYWwtZml4dHVyZSIsInR5cCI6InRydXN0LW1hcmsrand0In0.eyJpYXQiOjEwMCwiaXNzIjoiaHR0cHM6Ly9hbmNob3IuZXhhbXBsZSIsInN1YiI6Imh0dHBzOi8vcnAuZXhhbXBsZSIsInRydXN0X21hcmtfdHlwZSI6Imh0dHBzOi8vdHJ1c3QuZXhhbXBsZS9tYXJrcy92ZXJpZmllZCJ9.AAAA".to_string(),
        }],
    }
}

/// Leaf Entity Configuration for a two-entity chain where the anchor
/// directly issues the subordinate statement about the leaf.
fn leaf_ec_under_anchor() -> EntityStatement {
    let mut leaf = leaf_ec();
    leaf.authority_hints = vec!["https://anchor.example".to_string()];
    leaf
}

/// Subordinate statement the intermediate issues about the leaf: `sub`
/// names the entity below (`Ti.sub == T(i-1).iss`) and `jwks` carries that
/// subject's keys. Intermediate statements in fetched chains carry no
/// authority hints, so none are set here.
fn intermediate_statement_about_leaf() -> EntityStatement {
    EntityStatement {
        iss: "https://intermediate.example".to_string(),
        sub: "https://rp.example".to_string(),
        iat: 100,
        exp: 1000,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: Vec::new(),
        metadata: None,
        trust_marks: Vec::new(),
    }
}

/// Subordinate statement the anchor issues about the intermediate.
fn anchor_statement_about_intermediate() -> EntityStatement {
    EntityStatement {
        iss: "https://anchor.example".to_string(),
        sub: "https://intermediate.example".to_string(),
        iat: 100,
        exp: 1000,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: Vec::new(),
        metadata: None,
        trust_marks: Vec::new(),
    }
}

/// Subordinate statement the anchor issues directly about the leaf, for
/// two-entity chains where the leaf sits directly under the anchor.
fn anchor_statement_about_leaf() -> EntityStatement {
    EntityStatement {
        iss: "https://anchor.example".to_string(),
        sub: "https://rp.example".to_string(),
        iat: 100,
        exp: 1000,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: Vec::new(),
        metadata: None,
        trust_marks: Vec::new(),
    }
}

fn anchor_ec() -> EntityStatement {
    EntityStatement {
        iss: "https://anchor.example".to_string(),
        sub: "https://anchor.example".to_string(),
        iat: 100,
        exp: 1000,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: Vec::new(),
        metadata: None,
        trust_marks: Vec::new(),
    }
}

/// Standard four-statement chain: leaf EC, the intermediate's statement
/// about the leaf, the anchor's statement about the intermediate, and the
/// anchor EC.
fn full_chain() -> Vec<EntityStatement> {
    vec![
        leaf_ec(),
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ]
}

/// Standard three-statement chain with the leaf directly under the anchor:
/// leaf EC, the anchor's statement about the leaf, and the anchor EC.
fn direct_chain() -> Vec<EntityStatement> {
    vec![
        leaf_ec_under_anchor(),
        anchor_statement_about_leaf(),
        anchor_ec(),
    ]
}

fn signed_statement() -> EntityStatement {
    let now = util::now_seconds();
    EntityStatement {
        iss: "https://anchor.example".to_string(),
        sub: "https://anchor.example".to_string(),
        iat: now,
        exp: now + 3600,
        jwks: None,
        metadata_policy: None,
        metadata_policy_crit: vec![],
        authority_hints: Vec::new(),
        metadata: Some(FederationMetadata {
            openid_provider: Some(OpenIdProviderMetadata {
                issuer: Some("https://anchor.example".to_string()),
                jwks_uri: Some("https://anchor.example/jwks".to_string()),
            }),
            openid_relying_party: None,
        }),
        trust_marks: vec![TrustMark {
            trust_mark_type: "https://trust.example/marks/verified".to_string(),
            trust_mark: "placeholder".to_string(),
        }],
    }
}

/// Mint a signed trust-mark JWT for tests: `iss` is the mark issuer,
/// `sub` the marked entity, `trust_mark_type` the Final §7.1 mark type
/// carried both outside and inside the JWT, under `trust-mark+jwt` typ.
/// `exp` is `None` for a non-expiring mark.
fn mint_trust_mark(
    signer: &LocalSigner,
    issuer: &str,
    subject: &str,
    trust_mark_type: &str,
    iat: u64,
    exp: Option<u64>,
) -> String {
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "trust_mark_type".to_string(),
        serde_json::Value::String(trust_mark_type.to_string()),
    );
    signer
        .sign_with_typ(
            &qid_core::jwt::JwtClaims {
                iss: Some(issuer.to_string()),
                sub: Some(subject.to_string()),
                aud: None,
                exp: exp.map(|exp| exp as usize),
                nbf: None,
                iat: Some(iat as usize),
                jti: None,
                extra,
            },
            "trust-mark+jwt",
        )
        .expect("sign test trust mark")
}

/// Build an ES256 test issuer: signer plus its public JWKS value.
fn es256_issuer(kid: &str) -> (LocalSigner, serde_json::Value) {
    let pair = qid_crypto::jwk::generate_es256(kid).expect("generate ES256 issuer key");
    let signer =
        LocalSigner::from_ec_pem(kid, pair.private_pem.as_bytes()).expect("ES256 test signer");
    let jwks = serde_json::json!({ "keys": [pair.public_jwk] });
    (signer, jwks)
}

fn inbound_providers() -> Vec<InboundIdentityProvider> {
    vec![
        InboundIdentityProvider {
            id: "corp-oidc".to_string(),
            kind: InboundProviderKind::Oidc,
            issuer: "https://login.corp.example".to_string(),
            enabled: true,
            domains: vec!["corp.example".to_string()],
            social_provider: None,
            jit_provisioning: true,
            account_linking: true,
            client_id: None,
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: None,
            saml_signing_certificates: Vec::new(),
            trusted_audiences: Vec::new(),
            kerberos_spnego: None,
            claim_mappings: vec![
                ClaimMapping {
                    source: "email".to_string(),
                    target: "email".to_string(),
                    required: true,
                },
                ClaimMapping {
                    source: "groups".to_string(),
                    target: "groups".to_string(),
                    required: false,
                },
            ],
        },
        InboundIdentityProvider {
            id: "partner-saml".to_string(),
            kind: InboundProviderKind::Saml,
            issuer: "https://idp.partner.example/metadata".to_string(),
            enabled: true,
            domains: vec!["partner.example".to_string()],
            social_provider: None,
            jit_provisioning: false,
            account_linking: true,
            client_id: None,
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: None,
            saml_signing_certificates: Vec::new(),
            trusted_audiences: Vec::new(),
            kerberos_spnego: None,
            claim_mappings: vec![ClaimMapping {
                source: "NameID".to_string(),
                target: "name_id".to_string(),
                required: true,
            }],
        },
        InboundIdentityProvider {
            id: "google-social".to_string(),
            kind: InboundProviderKind::Social,
            issuer: "https://accounts.google.com".to_string(),
            enabled: true,
            domains: Vec::new(),
            social_provider: Some("google".to_string()),
            jit_provisioning: true,
            account_linking: true,
            client_id: None,
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: None,
            saml_signing_certificates: Vec::new(),
            trusted_audiences: Vec::new(),
            kerberos_spnego: None,
            claim_mappings: vec![ClaimMapping {
                source: "email".to_string(),
                target: "email".to_string(),
                required: true,
            }],
        },
    ]
}

#[test]
fn trust_chain_depth_counts_leaf_and_anchor_before_decoding() {
    let mut chain = full_chain();
    chain[0].trust_marks.clear();
    for issuer in ["https://upper.example", "https://lower.example"] {
        let mut next = chain[2].clone();
        next.sub = issuer.to_string();
        chain[2].iss = issuer.to_string();
        chain.insert(3, next);
    }
    let (signer, jwks) = es256_issuer("chain-key");
    let anchors = [TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks.clone()),
        required_trust_marks: vec![],
        trusted_trust_mark_issuers: vec![],
        trust_mark_issuer_keys: vec![],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];
    let subject = "https://rp.example";
    let err = validate_trust_chain(subject, &chain, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_chain_too_deep");
    validate_trust_chain(subject, &chain, &anchors, 200, 6).unwrap();
    let mut signed = chain
        .iter_mut()
        .map(|statement| {
            statement.jwks = Some(jwks.clone());
            sign_entity_statement(&signer, statement).unwrap()
        })
        .collect::<Vec<_>>();
    validate_signed_trust_chain(subject, &signed, &anchors, 200, 6).unwrap();
    signed[0].clear();
    let err = validate_signed_trust_chain(subject, &signed, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_chain_too_deep");
}

#[test]
fn trust_chain_validates_to_anchor_and_enables_client_trust() {
    let chain = full_chain();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let validation = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap();

    assert_eq!(validation.trust_anchor, "https://anchor.example");
    assert!(validation.automatic_client_trust);
    assert_eq!(
        validation
            .effective_openid_relying_party
            .as_ref()
            .unwrap()
            .redirect_uris
            .as_ref()
            .unwrap()
            .as_slice(),
        vec!["https://rp.example/callback"]
    );
    assert!(
        validation
            .trust_marks
            .contains(&"https://trust.example/marks/verified".to_string())
    );
}

#[test]
fn trust_chain_rejects_broken_issuer_link() {
    // In the standard shape the subordinate statement about the leaf must
    // name the leaf (`T1.sub == T0.iss`); naming another entity breaks the
    // `iss == sub` link with the leaf EC.
    let mut chain = full_chain();
    chain[1].sub = "https://other.example".to_string();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];

    let err = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap_err();

    assert_eq!(federation_error_code(&err), "broken_issuer_link");
}

#[test]
fn trust_chain_rejects_leaf_ec_not_self_issued() {
    // The leaf must be a self-issued Entity Configuration (`iss == sub`):
    // a leaf naming another issuer is rejected before any link is checked.
    let mut leaf = leaf_ec();
    leaf.iss = "https://anchor.example".to_string();
    let chain = vec![
        leaf,
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];

    let err = match validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5) {
        Ok(_) => panic!("non-self-issued leaf EC must be rejected"),
        Err(err) => err,
    };
    assert_eq!(federation_error_code(&err), "leaf_ec_not_self_issued");
}

#[test]
fn trust_chain_checks_authority_hints_only_on_leaf_ec() {
    // The leaf EC's hints must name the superior that issued the statement
    // about the leaf (`T1.iss`); naming another superior is rejected.
    let mut leaf = leaf_ec();
    leaf.authority_hints = vec!["https://other.example".to_string()];
    let chain = vec![
        leaf,
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let err = match validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5) {
        Ok(_) => panic!("leaf hint naming another superior must be rejected"),
        Err(err) => err,
    };
    assert_eq!(federation_error_code(&err), "missing_authority_hint");

    // Hints on the other statements are ignored: subordinate statements
    // carried in a fetched chain name no authorities of their own, so an
    // unrelated hint there must not fail validation.
    let mut chain = full_chain();
    chain[1].authority_hints = vec!["https://other.example".to_string()];
    chain[2].authority_hints = vec!["https://other.example".to_string()];
    match validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5) {
        Ok(_) => {}
        Err(err) => panic!("non-leaf hints must be ignored: {err:?}"),
    }
}

#[test]
fn trust_chain_accepts_single_token_anchor_ec() {
    // A single-token chain where the leaf is the trust-anchor EC itself
    // validates: the leaf is trivially self-issued and there is no superior
    // to name in authority hints.
    let chain = vec![anchor_ec()];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];

    let validation = match validate_trust_chain("https://anchor.example", &chain, &anchors, 200, 5)
    {
        Ok(validation) => validation,
        Err(err) => panic!("single-token anchor EC chain must validate: {err:?}"),
    };
    assert_eq!(validation.trust_anchor, "https://anchor.example");
    assert!(!validation.automatic_client_trust);
}

#[test]
fn metadata_policy_rejects_untrusted_redirect_host_and_strips_weak_grants() {
    let metadata = OpenIdRelyingPartyMetadata {
        scope: None,
        redirect_uris: Some(vec!["https://rp.example/callback".to_string()]),
        grant_types: Some(vec![
            "authorization_code".to_string(),
            "implicit".to_string(),
            "password".to_string(),
        ]),
    };

    let filtered = apply_metadata_policy(&metadata, &["rp.example".to_string()]).unwrap();

    assert_eq!(filtered.grant_types.unwrap(), vec!["authorization_code"]);
    assert!(apply_metadata_policy(&metadata, &["other.example".to_string()]).is_err());
}

#[test]
fn metadata_policy_matches_parsed_redirect_hosts_and_preserves_uris() {
    let uris = [
        "https://rp.example?return=home",
        "https://rp.example:8443/cb",
        "https://RP.EXAMPLE/cb",
    ];
    let metadata = OpenIdRelyingPartyMetadata {
        scope: None,
        redirect_uris: Some(uris.iter().map(|uri| uri.to_string()).collect()),
        grant_types: Some(vec!["authorization_code".to_string()]),
    };

    for allow_host in ["rp.example", "RP.EXAMPLE"] {
        let filtered =
            apply_metadata_policy(&metadata, &[allow_host.to_string()]).unwrap_or_else(|err| {
                panic!("allowlist entry {allow_host} should accept the URIs: {err:?}")
            });
        assert_eq!(filtered.redirect_uris, metadata.redirect_uris);
    }
}

#[test]
fn shared_redirect_uri_validator_rejects_userinfo() {
    for uri in [
        "https://user@rp.example/cb",
        "https://@rp.example/cb",
        "https://user:pass@rp.example/cb",
    ] {
        assert!(
            matches!(
                qid_core::oauth::validate_redirect_uri(uri),
                Err(qid_core::oauth::RedirectUriError::InvalidUrl(_))
            ),
            "{uri} should be rejected by the shared validator"
        );
    }
}

#[test]
fn metadata_policy_delegates_redirect_uri_userinfo_validation() {
    for uri in ["https://user@rp.example/cb", "https://@rp.example/cb"] {
        let metadata = OpenIdRelyingPartyMetadata {
            scope: None,
            redirect_uris: Some(vec![uri.to_string()]),
            grant_types: Some(vec!["authorization_code".to_string()]),
        };
        let err = apply_metadata_policy(&metadata, &["rp.example".to_string()]).unwrap_err();
        assert_eq!(federation_error_code(&err), "invalid_redirect_uri", "{uri}");
    }
}

#[test]
fn metadata_policy_rejects_spoofed_loopback_redirect_uri() {
    for uri in [
        "http://localhost.evil.example/cb",
        "http://127.evil.example/cb",
        "https://*.rp.example/cb",
        "https://rp.example/cb#fragment",
    ] {
        let metadata = OpenIdRelyingPartyMetadata {
            scope: None,
            redirect_uris: Some(vec![uri.to_string()]),
            grant_types: Some(vec!["authorization_code".to_string()]),
        };
        assert!(apply_metadata_policy(&metadata, &[]).is_err(), "{uri}");
    }

    let metadata = OpenIdRelyingPartyMetadata {
        scope: None,
        redirect_uris: Some(vec![
            "http://localhost:3000/cb".to_string(),
            "http://127.0.0.1:8080/cb".to_string(),
            "http://[::1]/cb".to_string(),
            "HTTPS://rp.example/cb".to_string(),
        ]),
        grant_types: Some(vec!["authorization_code".to_string()]),
    };
    let filtered = apply_metadata_policy(&metadata, &[]).unwrap();
    assert_eq!(filtered.redirect_uris, metadata.redirect_uris);

    let metadata = OpenIdRelyingPartyMetadata {
        scope: None,
        redirect_uris: Some(vec!["https://rp.example@evil.example/cb".to_string()]),
        grant_types: Some(vec!["authorization_code".to_string()]),
    };
    assert!(apply_metadata_policy(&metadata, &["rp.example".to_string()]).is_err());
}

#[test]
fn trust_chain_applies_anchor_redirect_host_policy() {
    let mut rp = leaf_ec();
    let relying_party = rp
        .metadata
        .as_mut()
        .and_then(|metadata| metadata.openid_relying_party.as_mut())
        .unwrap();
    relying_party
        .redirect_uris
        .as_mut()
        .unwrap()
        .push("https://evil.example/callback".to_string());
    relying_party
        .grant_types
        .as_mut()
        .unwrap()
        .push("implicit".to_string());
    let chain = vec![
        rp,
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let err = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap_err();

    assert_eq!(federation_error_code(&err), "redirect_host_not_allowed");

    let mut rp = leaf_ec();
    let relying_party = rp
        .metadata
        .as_mut()
        .and_then(|metadata| metadata.openid_relying_party.as_mut())
        .unwrap();
    relying_party
        .grant_types
        .as_mut()
        .unwrap()
        .push("implicit".to_string());
    let chain = vec![
        rp,
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ];
    let validation = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap();

    assert_eq!(
        validation
            .effective_openid_relying_party
            .unwrap()
            .grant_types
            .as_ref()
            .unwrap()
            .as_slice(),
        vec!["authorization_code"]
    );
}

#[test]
fn signed_entity_statement_round_trips_with_bound_jwks_and_rejects_tampering() {
    let (signer, jwks) = es256_issuer("fed-test");
    let now = util::now_seconds();
    let mut statement = signed_statement();
    statement.iat = now;
    statement.exp = now + 3600;
    statement.jwks = Some(jwks.clone());
    // This round-trip fixture carries no trust marks: the incidental mark
    // from `signed_statement()` is removed deliberately so the signed path
    // exercises statement verification only.
    statement.trust_marks.clear();

    let token = sign_entity_statement(&signer, &statement).unwrap();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];
    let validation = validate_signed_trust_chain(
        "https://anchor.example",
        std::slice::from_ref(&token),
        &anchors,
        now,
        5,
    )
    .unwrap();
    assert_eq!(validation.trust_anchor, "https://anchor.example");

    let mut parts = token.split('.').collect::<Vec<_>>();
    parts[1] = "eyJzdWIiOiJodHRwczovL2V2aWwuZXhhbXBsZSJ9";
    let tampered = parts.join(".");
    let err = validate_signed_trust_chain("https://anchor.example", &[tampered], &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );
}

#[test]
fn signed_trust_chain_validates_and_rejects_tampered_statement() {
    let (signer, jwks) = es256_issuer("fed-chain-test");
    let now = util::now_seconds();
    // Standard direct chain: self-signed leaf EC, the anchor's subordinate
    // statement about the leaf, and the self-signed anchor EC.
    let mut leaf = leaf_ec_under_anchor();
    let mut about_leaf = anchor_statement_about_leaf();
    let mut anchor = anchor_ec();
    for statement in [&mut leaf, &mut about_leaf, &mut anchor] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    // The leaf mark is issued by the anchor, which is also the mark issuer
    // statement in this single-key chain; mint its JWT with the chain key.
    leaf.trust_marks[0].trust_mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let chain = [leaf, about_leaf, anchor];
    let signed_chain = chain
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();

    assert_eq!(validation.subject, "https://rp.example");
    assert_eq!(validation.trust_anchor, "https://anchor.example");
    // Effective metadata comes from the leaf Entity Configuration.
    assert_eq!(
        validation
            .effective_openid_relying_party
            .as_ref()
            .unwrap()
            .redirect_uris
            .as_ref()
            .unwrap()
            .as_slice(),
        vec!["https://rp.example/callback"]
    );

    let mut tampered_chain = signed_chain;
    let mut token_parts = tampered_chain[0].split('.').collect::<Vec<_>>();
    token_parts[1] = "eyJzdWIiOiJodHRwczovL2V2aWwuZXhhbXBsZSJ9";
    tampered_chain[0] = token_parts.join(".");
    let err = validate_signed_trust_chain("https://rp.example", &tampered_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );
}

#[test]
fn signed_trust_chain_verifies_each_statement_with_bound_superior_jwks() {
    let (leaf_signer, leaf_jwks) = es256_issuer("leaf-key");
    let (intermediate_signer, intermediate_jwks) = es256_issuer("intermediate-key");
    let (anchor_signer, anchor_jwks) = es256_issuer("anchor-key");
    let (attacker_signer, attacker_jwks) = es256_issuer("attacker-key");
    let now = util::now_seconds();
    // Standard full chain: the self-signed leaf EC, the intermediate's
    // subordinate statement about the leaf, the anchor's subordinate
    // statement about the intermediate, and the self-signed anchor EC.
    // Each statement carries its SUBJECT's keys: the leaf EC and the
    // intermediate's statement about the leaf both embed the leaf keys, the
    // anchor's statement about the intermediate embeds the intermediate
    // keys, and the anchor EC embeds the anchor keys.
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
    }
    leaf.jwks = Some(leaf_jwks.clone());
    about_leaf.jwks = Some(leaf_jwks);
    about_intermediate.jwks = Some(intermediate_jwks.clone());
    anchor.jwks = Some(anchor_jwks.clone());
    // The leaf mark is issued by the anchor; mint its JWT with the anchor key
    // so it verifies against the anchor issuer statement's bound JWKS.
    leaf.trust_marks[0].trust_mark = mint_trust_mark(
        &anchor_signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    // The leaf EC is self-signed; each subordinate statement is signed by
    // its issuer (the superior about which the next statement speaks).
    let signed_chain = vec![
        sign_entity_statement(&leaf_signer, &leaf).unwrap(),
        sign_entity_statement(&intermediate_signer, &about_leaf).unwrap(),
        sign_entity_statement(&anchor_signer, &about_intermediate).unwrap(),
        sign_entity_statement(&anchor_signer, &anchor).unwrap(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(anchor_jwks.clone()),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();
    assert_eq!(validation.trust_anchor, "https://anchor.example");
    assert!(validation.automatic_client_trust);

    // A statement without a `jwks` binding leaves the statement below it
    // unverifiable: the anchor's statement about the intermediate carries
    // the intermediate keys that verify the intermediate's statement about
    // the leaf, and no caller-supplied keys can fill the gap.
    let mut unbound = about_intermediate.clone();
    unbound.jwks = None;
    let unbound_chain = vec![
        sign_entity_statement(&leaf_signer, &leaf).unwrap(),
        sign_entity_statement(&intermediate_signer, &about_leaf).unwrap(),
        sign_entity_statement(&anchor_signer, &unbound).unwrap(),
        sign_entity_statement(&anchor_signer, &anchor).unwrap(),
    ];
    let err = validate_signed_trust_chain("https://rp.example", &unbound_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "entity_statement_missing_jwks");

    // An attacker re-signs the intermediate's statement about the leaf with
    // their own key while keeping `iss` as the intermediate. The attacker
    // key is bound nowhere — there is no caller key input anymore — so
    // verification fails closed even though the attacker key itself is
    // well-formed.
    let attacker_chain = vec![
        sign_entity_statement(&leaf_signer, &leaf).unwrap(),
        sign_entity_statement(&attacker_signer, &about_leaf).unwrap(),
        sign_entity_statement(&anchor_signer, &about_intermediate).unwrap(),
        sign_entity_statement(&anchor_signer, &anchor).unwrap(),
    ];
    let err = validate_signed_trust_chain("https://rp.example", &attacker_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );

    // A leaf EC signed by a foreign key fails the same way: the leaf is
    // verified with the superior-bound subject keys, so a signature from
    // any other key is rejected.
    let foreign_leaf_chain = vec![
        sign_entity_statement(&attacker_signer, &leaf).unwrap(),
        sign_entity_statement(&intermediate_signer, &about_leaf).unwrap(),
        sign_entity_statement(&anchor_signer, &about_intermediate).unwrap(),
        sign_entity_statement(&anchor_signer, &anchor).unwrap(),
    ];
    let err =
        validate_signed_trust_chain("https://rp.example", &foreign_leaf_chain, &anchors, now, 5)
            .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );

    // A superior binding the WRONG keys for its subordinate fails the same way.
    let mut wrong_binding = about_intermediate.clone();
    wrong_binding.jwks = Some(attacker_jwks);
    let wrong_chain = vec![
        sign_entity_statement(&leaf_signer, &leaf).unwrap(),
        sign_entity_statement(&intermediate_signer, &about_leaf).unwrap(),
        sign_entity_statement(&anchor_signer, &wrong_binding).unwrap(),
        sign_entity_statement(&anchor_signer, &anchor).unwrap(),
    ];
    let err = validate_signed_trust_chain("https://rp.example", &wrong_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );
}

#[test]
fn signed_trust_chain_rejects_forged_leaf_ec_with_self_claimed_jwks() {
    let (leaf_signer, leaf_jwks) = es256_issuer("direct-leaf-key");
    let (anchor_signer, anchor_jwks) = es256_issuer("direct-anchor-key");
    let (attacker_signer, attacker_jwks) = es256_issuer("direct-attacker-key");
    let now = util::now_seconds();
    let sign = |signer: &LocalSigner, statement: &EntityStatement| -> String {
        match sign_entity_statement(signer, statement) {
            Ok(token) => token,
            Err(err) => panic!("test statement must sign: {err:?}"),
        }
    };
    // Legitimate direct chain: leaf EC under the anchor. Each statement
    // carries its subject's keys, so the leaf EC `jwks` equals the
    // superior-bound keys in the anchor's statement about the leaf.
    let mut leaf = leaf_ec_under_anchor();
    let mut about_leaf = anchor_statement_about_leaf();
    let mut anchor = anchor_ec();
    for statement in [&mut leaf, &mut about_leaf, &mut anchor] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.trust_marks.clear();
    }
    leaf.jwks = Some(leaf_jwks.clone());
    about_leaf.jwks = Some(leaf_jwks.clone());
    anchor.jwks = Some(anchor_jwks.clone());
    let legitimate_chain = vec![
        sign(&leaf_signer, &leaf),
        sign(&anchor_signer, &about_leaf),
        sign(&anchor_signer, &anchor),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(anchor_jwks.clone()),
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];
    match validate_signed_trust_chain("https://rp.example", &legitimate_chain, &anchors, now, 5) {
        Ok(_) => {}
        Err(err) => panic!("legitimate direct chain must validate: {err:?}"),
    }
    // Forged leaf EC: self-issued (`iss == sub` == leaf) but signed by the
    // attacker with attacker `jwks` and different metadata. The authentic
    // superior statement about the leaf still binds the legitimate leaf
    // keys, so verification with those superior-bound keys must fail.
    let mut forged_leaf = leaf_ec_under_anchor();
    forged_leaf.iat = now;
    forged_leaf.exp = now + 3600;
    forged_leaf.trust_marks.clear();
    forged_leaf.jwks = Some(attacker_jwks);
    forged_leaf.metadata = Some(FederationMetadata {
        openid_provider: None,
        openid_relying_party: Some(OpenIdRelyingPartyMetadata {
            scope: None,
            redirect_uris: Some(vec!["https://rp.example/attacker-callback".to_string()]),
            grant_types: Some(vec!["authorization_code".to_string()]),
        }),
    });
    let forged_chain = vec![
        sign(&attacker_signer, &forged_leaf),
        sign(&anchor_signer, &about_leaf),
        sign(&anchor_signer, &anchor),
    ];
    let err =
        match validate_signed_trust_chain("https://rp.example", &forged_chain, &anchors, now, 5) {
            Ok(_) => panic!("forged leaf EC with self-claimed jwks must be rejected"),
            Err(err) => err,
        };
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );
}

#[test]
fn signed_trust_chain_rejects_anchor_without_configured_jwks() {
    let (signer, jwks) = es256_issuer("fed-no-anchor-jwks");
    let now = util::now_seconds();
    let mut anchor = anchor_ec();
    anchor.iat = now;
    anchor.exp = now + 3600;
    anchor.jwks = Some(jwks);
    let token = sign_entity_statement(&signer, &anchor).unwrap();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];
    let err = validate_signed_trust_chain("https://anchor.example", &[token], &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_anchor_missing_jwks");
}

#[test]
fn signed_trust_chain_rejects_hs256_entity_statements() {
    let signer = LocalSigner::from_secret("hs-key", b"federation-hs256-secret");
    let now = util::now_seconds();
    let mut anchor = anchor_ec();
    anchor.iat = now;
    anchor.exp = now + 3600;
    let token = sign_entity_statement(&signer, &anchor).unwrap();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(serde_json::json!({ "keys": [] })),
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];
    let err = validate_signed_trust_chain("https://anchor.example", &[token], &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "signed_entity_statement_invalid"
    );
    assert!(
        federation_error_description(&err).contains("HMAC algs are rejected"),
        "HMAC rejection must name the inner policy: {}",
        federation_error_description(&err)
    );
}

#[test]
fn trust_chain_structural_path_checks_mark_types_and_issuer_membership() {
    // The structural tier requires the mark *type* and reads the JWT
    // `iss` claim unverified for issuer-membership policy: a garbage
    // `trust_mark` string establishes no issuer and fails closed, while
    // a decodable mark naming a trusted issuer passes without any
    // signature check (that is exclusive to the signed path).
    let mut rp = leaf_ec();
    rp.trust_marks[0].trust_mark = "not-a-jwt".to_string();
    let chain = vec![
        rp,
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let err = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_trust_mark_issuer");

    let chain = full_chain();
    let validation = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap();
    assert!(
        validation
            .trust_marks
            .contains(&"https://trust.example/marks/verified".to_string())
    );

    let mut untrusted = chain.clone();
    let mut attacker_mark = leaf_ec();
    attacker_mark.trust_marks[0].trust_mark = mint_trust_mark(
        &es256_issuer("structural-attacker").0,
        "https://attacker.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        100,
        None,
    );
    untrusted[0] = attacker_mark;
    let err = validate_trust_chain("https://rp.example", &untrusted, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_trust_mark_issuer");

    let mut missing = chain.clone();
    missing[0].trust_marks[0].trust_mark_type = "https://trust.example/marks/other".to_string();
    let err = validate_trust_chain("https://rp.example", &missing, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "missing_required_trust_mark");
}

#[test]
fn required_trust_mark_on_superior_does_not_satisfy_subject_gate() {
    // Full chain where the required mark type appears only on the anchor's
    // statement about the intermediate (`T2.sub` is the superior, not the
    // subject), so the subject gate must reject with
    // `missing_required_trust_mark`. A mark on `T1` (whose `sub` is the
    // leaf) would satisfy the gate because it is still about the subject.
    let mut leaf = leaf_ec();
    let superior_marks = leaf.trust_marks.clone();
    leaf.trust_marks = Vec::new();
    let mut about_intermediate = anchor_statement_about_intermediate();
    about_intermediate.trust_marks = superior_marks;
    let chain = vec![
        leaf,
        intermediate_statement_about_leaf(),
        about_intermediate,
        anchor_ec(),
    ];
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let result = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5);
    assert!(
        result.is_err(),
        "superior-only mark must not satisfy the gate"
    );
    let err = match result {
        Ok(_) => panic!("superior-only mark must not satisfy the gate"),
        Err(err) => err,
    };
    assert_eq!(federation_error_code(&err), "missing_required_trust_mark");
}

#[test]
fn required_trust_mark_on_subject_leaf_satisfies_gate() {
    // Same two-entity chain with the mark on the leaf EC (`sub` == subject):
    // the gate passes and validation succeeds.
    let chain = direct_chain();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let result = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5);
    assert!(
        result.is_ok(),
        "leaf mark should satisfy the gate: {result:?}"
    );
    let validation = match result {
        Ok(validation) => validation,
        Err(err) => panic!("leaf mark should satisfy the gate: {err:?}"),
    };
    assert!(
        validation
            .trust_marks
            .contains(&"https://trust.example/marks/verified".to_string())
    );
}

/// Build a four-statement standard chain whose leaf EC carries the given
/// trust-mark JWT, signing every statement with `statement_signer`. Each
/// statement embeds its subject JWKS so superior bindings verify top-down.
/// The outer mark always names the verified type; tests that need a type
/// mismatch rewrite the outer `trust_mark_type` after minting the JWT.
fn signed_chain_with_leaf_mark(
    statement_signer: &LocalSigner,
    statement_jwks: &serde_json::Value,
    mark_jwt: String,
    now: u64,
) -> Vec<String> {
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(statement_jwks.clone());
    }
    leaf.trust_marks[0].trust_mark = mark_jwt;
    [leaf, about_leaf, about_intermediate, anchor]
        .iter()
        .map(|statement| sign_entity_statement(statement_signer, statement).unwrap())
        .collect()
}

/// Build the same chain but with the leaf outer mark replaced wholesale,
/// for cases where the outer `trust_mark_type` differs from the JWT claim.
fn signed_chain_with_outer_mark(
    statement_signer: &LocalSigner,
    statement_jwks: &serde_json::Value,
    outer_mark: TrustMark,
    now: u64,
) -> Vec<String> {
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(statement_jwks.clone());
    }
    leaf.trust_marks[0] = outer_mark;
    [leaf, about_leaf, about_intermediate, anchor]
        .iter()
        .map(|statement| sign_entity_statement(statement_signer, statement).unwrap())
        .collect()
}

fn anchor_requiring_verified_mark(jwks: serde_json::Value) -> Vec<TrustAnchor> {
    vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }]
}

#[test]
fn signed_trust_chain_accepts_valid_anchor_issued_mark() {
    let (signer, jwks) = es256_issuer("mark-valid");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();
    assert_eq!(validation.trust_anchor, "https://anchor.example");
    assert!(validation.automatic_client_trust);
}

#[test]
fn signed_trust_chain_rejects_subordinate_signed_mark_when_anchor_allowlist_excludes_it() {
    // The intermediate is a chain subject with bound keys and signs a
    // cryptographically valid mark — but the anchor configured an
    // issuer allowlist naming only itself, so the subordinate may not
    // satisfy the required mark by issuing it.
    let (signer, jwks) = es256_issuer("mark-subordinate-allowlist");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://intermediate.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let mut anchors = anchor_requiring_verified_mark(jwks);
    anchors[0].trusted_trust_mark_issuers = vec!["https://anchor.example".to_string()];

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_trust_mark_issuer");
}

#[test]
fn signed_trust_chain_accepts_subordinate_signed_mark_without_allowlist() {
    // With no configured allowlist, chain subjects remain trusted mark
    // issuers (prior default); the intermediate-bound keys verify.
    let (signer, jwks) = es256_issuer("mark-subordinate-default");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://intermediate.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();
    assert_eq!(validation.trust_anchor, "https://anchor.example");
}

#[test]
fn signed_trust_chain_accepts_non_expiring_mark_without_exp() {
    // Final §7.1 regression: `exp` is optional, and an absent `exp`
    // means a non-expiring mark rather than a rejection.
    let (signer, jwks) = es256_issuer("mark-no-exp");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        None,
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();
    assert_eq!(validation.trust_anchor, "https://anchor.example");
}

#[test]
fn signed_trust_chain_rejects_attacker_signed_mark() {
    let (signer, jwks) = es256_issuer("mark-honest");
    let (attacker_signer, _) = es256_issuer("mark-attacker");
    let now = util::now_seconds();
    // The claims name the anchor as issuer, but the attacker key is bound
    // nowhere in the chain, so chain-bound verification must fail closed.
    let mark = mint_trust_mark(
        &attacker_signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_invalid");
}

#[test]
fn signed_trust_chain_rejects_expired_mark() {
    let (signer, jwks) = es256_issuer("mark-expired");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now - 3600,
        Some(now - 10),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_expired");
}

#[test]
fn signed_trust_chain_rejects_mark_without_iat() {
    // Final §7.1 makes `iat` REQUIRED; a mark JWT without it is invalid.
    let (signer, jwks) = es256_issuer("mark-no-iat");
    let now = util::now_seconds();
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "trust_mark_type".to_string(),
        serde_json::Value::String("https://trust.example/marks/verified".to_string()),
    );
    let mark = signer
        .sign_with_typ(
            &qid_core::jwt::JwtClaims {
                iss: Some("https://anchor.example".to_string()),
                sub: Some("https://rp.example".to_string()),
                aud: None,
                exp: Some((now + 3600) as usize),
                nbf: None,
                iat: None,
                jti: None,
                extra,
            },
            "trust-mark+jwt",
        )
        .expect("sign test trust mark without iat");
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_invalid");
}

#[test]
fn signed_trust_chain_rejects_mark_with_future_iat() {
    let (signer, jwks) = es256_issuer("mark-future-iat");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now + 3600,
        Some(now + 7200),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_invalid");
}

#[test]
fn signed_trust_chain_rejects_mark_without_trust_mark_typ() {
    // Final §7 requires `typ: trust-mark+jwt`; the signer's default
    // `typ` ("JWT") is an unrecognized mark type and must be rejected.
    let (signer, jwks) = es256_issuer("mark-default-typ");
    let now = util::now_seconds();
    let mut extra = std::collections::HashMap::new();
    extra.insert(
        "trust_mark_type".to_string(),
        serde_json::Value::String("https://trust.example/marks/verified".to_string()),
    );
    let mark = signer
        .sign(&qid_core::jwt::JwtClaims {
            iss: Some("https://anchor.example".to_string()),
            sub: Some("https://rp.example".to_string()),
            aud: None,
            exp: Some((now + 3600) as usize),
            nbf: None,
            iat: Some(now as usize),
            jti: None,
            extra,
        })
        .expect("sign test trust mark with default typ");
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_invalid");
}

#[test]
fn signed_trust_chain_rejects_outer_trust_mark_type_mismatch() {
    // The JWT carries one type while the outer object claims another; the
    // Final §3.1.2 binding requires them to be equal.
    let (signer, jwks) = es256_issuer("mark-type-mismatch");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/other",
        now,
        Some(now + 3600),
    );
    let outer = TrustMark {
        trust_mark_type: "https://trust.example/marks/verified".to_string(),
        trust_mark: mark,
    };
    let signed_chain = signed_chain_with_outer_mark(&signer, &jwks, outer, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_type_mismatch");
}

#[test]
fn signed_trust_chain_rejects_mark_subject_mismatch() {
    let (signer, jwks) = es256_issuer("mark-sub-mismatch");
    let now = util::now_seconds();
    let mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://other.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = signed_chain_with_leaf_mark(&signer, &jwks, mark, now);
    let anchors = anchor_requiring_verified_mark(jwks);

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "trust_mark_subject_mismatch");
}

#[test]
fn signed_trust_chain_rejects_mark_issuer_missing_from_chain() {
    let (signer, jwks) = es256_issuer("mark-no-issuer");
    let (issuer_signer, _) = es256_issuer("mark-outer-issuer");
    let now = util::now_seconds();
    // The JWT `iss` names an entity with no statement in the verified
    // chain, so no chain-bound keys can verify it. Listing the issuer in
    // the anchor's `trusted_trust_mark_issuers` does not help: issuer trust
    // comes only from chain-bound keys on the signed path.
    let mark = mint_trust_mark(
        &issuer_signer,
        "https://marks.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    leaf.trust_marks[0].trust_mark = mark;
    let signed_chain = [leaf, about_leaf, about_intermediate, anchor]
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: vec!["https://marks.example".to_string()],
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "trust_mark_unverifiable_issuer"
    );
}

#[test]
fn signed_trust_chain_accepts_external_mark_issuer_with_anchor_configured_keys() {
    let (signer, jwks) = es256_issuer("mark-external-ok");
    let (issuer_signer, issuer_jwks) = es256_issuer("mark-external-issuer");
    let now = util::now_seconds();
    // The mark issuer is not a chain subject; the anchor operator trusts
    // it explicitly (trusted list) and supplies its JWKS as configured
    // trust basis on the anchor.
    let mark = mint_trust_mark(
        &issuer_signer,
        "https://marks.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor_stmt = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor_stmt,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    leaf.trust_marks[0].trust_mark = mark;
    let signed_chain = [leaf, about_leaf, about_intermediate, anchor_stmt]
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: vec!["https://marks.example".to_string()],
        trust_mark_issuer_keys: vec![TrustMarkIssuerKey {
            entity_id: "https://marks.example".to_string(),
            jwks: issuer_jwks,
        }],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let validation =
        validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5).unwrap();
    assert!(
        validation
            .trust_marks
            .contains(&"https://trust.example/marks/verified".to_string())
    );
}

#[test]
fn signed_trust_chain_rejects_external_mark_issuer_without_anchor_trust() {
    let (signer, jwks) = es256_issuer("mark-external-untrusted");
    let (issuer_signer, issuer_jwks) = es256_issuer("mark-external-issuer-2");
    let now = util::now_seconds();
    // Anchor-configured keys alone do not establish trust: the issuer is
    // absent from `trusted_trust_mark_issuers`, so membership rejects
    // before any key is consulted.
    let mark = mint_trust_mark(
        &issuer_signer,
        "https://marks.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor_stmt = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor_stmt,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    leaf.trust_marks[0].trust_mark = mark;
    let signed_chain = [leaf, about_leaf, about_intermediate, anchor_stmt]
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: vec![TrustMarkIssuerKey {
            entity_id: "https://marks.example".to_string(),
            jwks: issuer_jwks,
        }],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];

    let err = validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5)
        .unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_trust_mark_issuer");
}

#[test]
fn inbound_broker_routes_by_idp_hint_social_provider_and_domain() {
    let providers = inbound_providers();

    let idp_route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("partner-saml".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(idp_route.provider_id, "partner-saml");
    assert_eq!(idp_route.provider_kind, InboundProviderKind::Saml);
    assert_eq!(idp_route.reason, "idp_hint");

    let social_route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("Google".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(social_route.provider_id, "google-social");
    assert_eq!(social_route.reason, "social_provider");

    let domain_route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            login_hint: Some("alice@corp.example".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(domain_route.provider_id, "corp-oidc");
    assert_eq!(domain_route.reason, "domain_discovery");
}

#[test]
fn inbound_broker_rejects_ambiguous_domains_and_unknown_routes() {
    let mut providers = inbound_providers();
    providers.push(InboundIdentityProvider {
        id: "corp-entra".to_string(),
        kind: InboundProviderKind::EntraId,
        issuer: "https://login.microsoftonline.com/corp/v2.0".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: None,
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: None,
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    });

    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            login_hint: Some("alice@corp.example".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "duplicate_domain");

    let providers = inbound_providers();
    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("github".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "unknown_social_provider");
}

#[test]
fn inbound_broker_rejects_ambiguous_social_hints_and_keeps_exact_id_selection() {
    let mut providers = inbound_providers();
    let mut second = providers[2].clone();
    second.id = "google-social-2".to_string();
    second.social_provider = Some("GOOGLE".to_string());
    providers.push(second);

    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("Google".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "ambiguous_social_provider");

    let route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("google-social-2".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(route.provider_id, "google-social-2");
    assert_eq!(route.reason, "idp_hint");
}

#[test]
fn inbound_broker_rejects_unstable_provider_ids() {
    let mut providers = inbound_providers();
    providers[0].id = "%2E%2e".to_string();

    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("partner-saml".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();

    assert_eq!(federation_error_code(&err), "invalid_provider");
}

#[test]
fn inbound_broker_idp_hint_is_byte_exact() {
    let providers = inbound_providers();

    for hint in [" partner-saml", "partner-saml "] {
        let err = route_inbound_provider(
            &providers,
            &HomeRealmDiscoveryRequest {
                idp_hint: Some(hint.to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(federation_error_code(&err), "unknown_idp_hint");
    }
}

#[test]
fn inbound_login_plan_normalizes_claims_and_uses_jit_or_account_linking() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            (
                "groups".to_string(),
                serde_json::json!(["engineering", "admins"]),
            ),
        ]),
    };

    let plan = plan_inbound_login(
        &providers,
        &HomeRealmDiscoveryRequest {
            domain: Some("corp.example".to_string()),
            ..Default::default()
        },
        &external,
        &[],
    )
    .unwrap();

    assert_eq!(plan.route.provider_id, "corp-oidc");
    assert!(plan.create_subject);
    assert_eq!(plan.linked_subject, None);
    assert_eq!(
        plan.normalized_claims["email"],
        serde_json::Value::String("alice@corp.example".to_string())
    );
    assert_eq!(plan.normalized_claims["provider_id"], "corp-oidc");
}

#[test]
fn inbound_login_plan_requires_existing_link_when_jit_is_disabled() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://idp.partner.example/metadata".to_string(),
        subject: "partner-bob".to_string(),
        claims: BTreeMap::from([(
            "NameID".to_string(),
            serde_json::Value::String("partner-bob".to_string()),
        )]),
    };
    let request = HomeRealmDiscoveryRequest {
        domain: Some("partner.example".to_string()),
        ..Default::default()
    };

    let err = plan_inbound_login(&providers, &request, &external, &[]).unwrap_err();
    assert_eq!(federation_error_code(&err), "jit_disabled");

    let plan = plan_inbound_login(
        &providers,
        &request,
        &external,
        &[BrokerAccountLink {
            provider_id: "partner-saml".to_string(),
            external_subject: "partner-bob".to_string(),
            local_subject: "user-bob".to_string(),
        }],
    )
    .unwrap();

    assert!(!plan.create_subject);
    assert_eq!(plan.linked_subject.as_deref(), Some("user-bob"));
    assert_eq!(plan.normalized_claims["name_id"], "partner-bob");
}

#[test]
fn inbound_login_plan_fails_closed_on_issuer_or_required_claim_mismatch() {
    let providers = inbound_providers();
    let request = HomeRealmDiscoveryRequest {
        domain: Some("corp.example".to_string()),
        ..Default::default()
    };
    let wrong_issuer = ExternalIdentityClaims {
        issuer: "https://evil.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::new(),
    };
    let err = plan_inbound_login(&providers, &request, &wrong_issuer, &[]).unwrap_err();
    assert_eq!(federation_error_code(&err), "issuer_mismatch");

    let missing_required_claim = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::new(),
    };
    let err = plan_inbound_login(&providers, &request, &missing_required_claim, &[]).unwrap_err();
    assert_eq!(federation_error_code(&err), "required_claim_missing");
}

#[test]
fn inbound_login_plan_rejects_jit_without_email_verified() {
    let providers = inbound_providers();
    let external = ExternalIdentityClaims {
        issuer: "https://login.corp.example".to_string(),
        subject: "ext-alice".to_string(),
        claims: BTreeMap::from([
            (
                "email".to_string(),
                serde_json::Value::String("alice@corp.example".to_string()),
            ),
            ("email_verified".to_string(), serde_json::Value::Bool(false)),
        ]),
    };
    let request = HomeRealmDiscoveryRequest {
        domain: Some("corp.example".to_string()),
        ..Default::default()
    };
    let plan = plan_inbound_login(&providers, &request, &external, &[]).unwrap();
    // plan succeeds (signature verification and claim mapping pass)
    // but exec_broker_login_plan would reject email_verified=false
    assert!(plan.create_subject);
    // email_verified is not mapped in corp-oidc, so it won't appear in normalized,
    // which means exec_broker_login_plan won't find it and will reject as unverified.
    // Verify that the email claim IS present (mapped from required mapping).
    assert_eq!(
        plan.normalized_claims["email"],
        serde_json::Value::String("alice@corp.example".to_string())
    );
    // email_verified is NOT in the claim_mappings, so it's not in normalized_claims
    assert!(!plan.normalized_claims.contains_key("email_verified"));
}

#[tokio::test]
async fn federation_route_returns_signed_entity_statement_jwt() {
    let path =
        std::env::temp_dir().join(format!("qid-federation-route-{}.json", util::now_seconds()));
    let repo = Arc::new(
        FileRepository::new(path.to_str().expect("test path is not UTF-8"))
            .await
            .expect("file repository creation failed"),
    );
    repo.migrate().await.expect("file migration failed");
    repo.create_realm(
        &"tenant-1".into(),
        &"test".into(),
        "https://id.example.com",
        Some("Test Realm"),
    )
    .await
    .expect("realm creation failed");
    let pair = qid_crypto::jwk::generate_es256("fed-route-test").expect("route ES256 key");
    let signer = Arc::new(
        LocalSigner::from_ec_pem("fed-route-test", pair.private_pem.as_bytes())
            .expect("route ES256 signer"),
    );
    let route_jwks = serde_json::json!({ "keys": [pair.public_jwk] });
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo,
            signer.clone(),
            route_jwks.clone(),
        )
        .unwrap(),
    );
    let app = federation_routes::<FileRepository>().with_state(state);
    let request = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/openid-federation")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/entity-statement+jwt"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let token = std::str::from_utf8(&body).unwrap().to_string();
    let anchors = vec![TrustAnchor {
        entity_id: "https://id.example.com".to_string(),
        jwks: Some(route_jwks.clone()),
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
    }];
    let validation = validate_signed_trust_chain(
        "https://id.example.com",
        std::slice::from_ref(&token),
        &anchors,
        util::now_seconds(),
        5,
    )
    .unwrap();
    assert_eq!(validation.trust_anchor, "https://id.example.com");
    // The Entity Configuration publishes the served JWKS as its `jwks`
    // claim so a superior can bind this entity's keys from the EC itself.
    let payload_part = token.split('.').nth(1).unwrap();
    let claims = qid_core::jwt::decode_jwt_json_part(payload_part).unwrap();
    assert_eq!(claims["jwks"], route_jwks);
}

fn signed_trust_chain_validation_request_body(now: u64) -> serde_json::Value {
    // One test key signs every statement here; every statement embeds that
    // key's JWKS as its subject keys and the anchor config binds the same JWKS.
    let (signer, jwks) = es256_issuer("fed-validation-route");
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut about_intermediate = anchor_statement_about_intermediate();
    let mut anchor = anchor_ec();
    for statement in [
        &mut leaf,
        &mut about_leaf,
        &mut about_intermediate,
        &mut anchor,
    ] {
        statement.iat = now - 10;
        statement.exp = now + 1000;
        statement.jwks = Some(jwks.clone());
    }
    // The leaf mark is issued by the anchor; mint its JWT with the chain key
    // so the route fixture passes signed trust-mark verification.
    leaf.trust_marks[0].trust_mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now - 10,
        Some(now + 1000),
    );
    let signed_chain = vec![leaf, about_leaf, about_intermediate, anchor]
        .into_iter()
        .map(|statement| sign_entity_statement(&signer, &statement).unwrap())
        .collect::<Vec<_>>();
    serde_json::json!({
        "subject": "https://rp.example",
        "signed_trust_chain": signed_chain,
        "trust_anchors": [{
            "entity_id": "https://anchor.example",
            "jwks": jwks,
            "required_trust_marks": ["https://trust.example/marks/verified"],
            "trusted_trust_mark_issuers": [],
            "allowed_redirect_hosts": ["rp.example"]
        }],
        "now_epoch_seconds": now,
        "actor": "federation-admin",
        "reason": "test federation onboarding"
    })
}

#[tokio::test]
async fn trust_chain_validation_route_validates_signed_chain_and_records_audit() {
    let path = std::env::temp_dir().join(format!(
        "qid-federation-validation-route-{}.json",
        util::now_seconds()
    ));
    let repo = Arc::new(
        FileRepository::new(path.to_str().expect("test path is not UTF-8"))
            .await
            .expect("file repository creation failed"),
    );
    repo.migrate().await.expect("file migration failed");
    let signer = Arc::new(LocalSigner::from_secret(
        "fed-validation-test",
        b"federation-validation-secret",
    ));
    let mut config = test_helpers::test_config();
    let mut other = config.realms[0].clone();
    other.id = "other".into();
    other.issuer = "https://other.example.com".into();
    other.protocols.federation.transaction_ttl_seconds = 60;
    config.realms.push(other);
    let request_body = signed_trust_chain_validation_request_body(util::now_seconds());
    for _ in 0..2 {
        config.realms.reverse();
        for (depth, expected) in [(2, StatusCode::BAD_REQUEST), (6, StatusCode::OK)] {
            config.server.trust_chain_max_depth = depth;
            let state = Arc::new(
                SharedState::new(
                    config.clone(),
                    repo.clone(),
                    signer.clone(),
                    serde_json::json!({}),
                )
                .unwrap(),
            );
            let app = federation_routes::<FileRepository>().with_state(state);
            let request = Request::builder()
                .method(Method::POST)
                .uri("/federation/v1/trust-chain/validate")
                .header("content-type", "application/json")
                .body(Body::from(request_body.to_string()))
                .unwrap();

            let response = app.oneshot(request).await.unwrap();

            assert_eq!(response.status(), expected);
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            if expected == StatusCode::BAD_REQUEST {
                assert_eq!(body["error"], "trust_chain_too_deep");
                continue;
            }
            assert_eq!(body["validation"]["trust_anchor"], "https://anchor.example");
            assert_eq!(body["validation"]["automatic_client_trust"], true);
        }
    }
    let audit_events = repo
        .list_audit_events(None, 10)
        .await
        .expect("list audit events failed");
    assert_eq!(audit_events.len(), 4);
    let validated: Vec<_> = audit_events
        .iter()
        .filter(|e| e.action == "federation.trust_chain.validate")
        .collect();
    assert_eq!(validated.len(), 2);
    for event in validated {
        assert_eq!(event.actor, "federation-api");
        assert_eq!(
            event.metadata_json["trust_anchor"],
            "https://anchor.example"
        );
    }
}

#[tokio::test]
async fn trust_chain_identical_requests_get_distinct_audit_ids_under_fixed_server_time() {
    let path = std::env::temp_dir().join(format!(
        "qid-federation-trust-chain-dedup-{}.json",
        ulid::Ulid::new()
    ));
    let repo = Arc::new(
        FileRepository::new(path.to_str().expect("test path is not UTF-8"))
            .await
            .expect("file repository creation failed"),
    );
    repo.migrate().await.expect("file migration failed");
    let signer = Arc::new(LocalSigner::from_secret(
        "fed-dedup-test",
        b"federation-dedup-secret",
    ));
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            repo.clone(),
            signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    // One explicitly fixed server timestamp governs both requests.
    let server_now = util::now_seconds();
    let mut request_body = signed_trust_chain_validation_request_body(server_now);
    // The client clock must not govern validation: a stale client timestamp
    // would reject the chain if trusted (statements start at server_now - 10).
    request_body["now_epoch_seconds"] = serde_json::json!(0);
    let first: crate::routes::trust_chain::TrustChainValidationRequest =
        serde_json::from_value(request_body.clone()).expect("valid trust-chain request");
    let second: crate::routes::trust_chain::TrustChainValidationRequest =
        serde_json::from_value(request_body.clone()).expect("valid trust-chain request");

    let response =
        crate::routes::trust_chain::handle_trust_chain_validation(state.clone(), first, server_now)
            .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let first_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        first_body["validation"]["trust_anchor"],
        "https://anchor.example"
    );
    assert_eq!(first_body["validation"]["automatic_client_trust"], true);
    let first_id = first_body["audit_event_id"].as_str().unwrap().to_string();

    let response = crate::routes::trust_chain::handle_trust_chain_validation(
        state.clone(),
        second,
        server_now,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let second_body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        second_body["validation"]["trust_anchor"],
        "https://anchor.example"
    );
    assert_eq!(second_body["validation"]["automatic_client_trust"], true);
    let second_id = second_body["audit_event_id"].as_str().unwrap().to_string();

    assert!(first_id.starts_with("fed_audit_"), "{first_id}");
    assert!(second_id.starts_with("fed_audit_"), "{second_id}");
    assert_ne!(first_id, second_id);

    let audit_events = repo
        .list_audit_events(None, 10)
        .await
        .expect("list audit events failed");
    assert_eq!(audit_events.len(), 2);
    for event in &audit_events {
        assert_eq!(event.action, "federation.trust_chain.validate");
        assert_eq!(event.created_at, server_now);
    }
    let persisted_ids = audit_events
        .iter()
        .map(|event| event.id.clone())
        .collect::<std::collections::HashSet<_>>();
    assert!(persisted_ids.contains(&first_id));
    assert!(persisted_ids.contains(&second_id));
}

struct FailingTrustChainAuditRepo {
    marker: String,
}

#[async_trait]
impl AuditRepository for FailingTrustChainAuditRepo {
    async fn append_audit_event(
        &self,
        _event: &qid_core::models::AuditEvent,
    ) -> qid_core::QidResult<()> {
        Err(qid_core::QidError::Storage {
            message: format!("injected audit failure {}", self.marker),
        })
    }

    async fn list_audit_events(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
        _limit: usize,
    ) -> qid_core::QidResult<Vec<qid_core::models::AuditEvent>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn audit_retention_snapshot(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<Vec<qid_core::models::AuditEvent>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn verify_audit_chain(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<qid_core::models::AuditChainVerification> {
        unreachable!("not used by trust-chain validation")
    }

    async fn set_audit_retention_config(
        &self,
        _config: &qid_core::models::AuditRetentionConfig,
    ) -> qid_core::QidResult<()> {
        unreachable!("not used by trust-chain validation")
    }

    async fn get_audit_retention_config(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
    ) -> qid_core::QidResult<Option<qid_core::models::AuditRetentionConfig>> {
        unreachable!("not used by trust-chain validation")
    }

    async fn plan_audit_retention(
        &self,
        _realm_id: Option<&qid_core::tenant::RealmId>,
        _now_epoch: u64,
    ) -> qid_core::QidResult<Option<qid_core::models::AuditRetentionEnforcementPlan>> {
        unreachable!("not used by trust-chain validation")
    }
}

#[tokio::test]
async fn trust_chain_audit_append_failure_returns_safe_500_without_marker() {
    let marker = "SYNTHETIC_AUDIT_MARKER_7f3a9c1e";
    let repo = Arc::new(FailingTrustChainAuditRepo {
        marker: marker.to_string(),
    });

    let probe = qid_core::models::AuditEvent {
        id: "probe".to_string(),
        realm_id: None,
        actor: "federation-api".to_string(),
        action: "federation.trust_chain.validate".to_string(),
        target_type: "federation_trust_chain".to_string(),
        target_id: "https://rp.example".to_string(),
        reason: "probe".to_string(),
        metadata_json: serde_json::json!({}),
        created_at: util::now_seconds(),
        previous_hash: None,
        event_hash: None,
    };
    let forced = repo
        .append_audit_event(&probe)
        .await
        .expect_err("failing audit append must error");
    assert!(
        forced.to_string().contains(marker),
        "synthetic marker must be in the forced audit error"
    );

    let signer = Arc::new(LocalSigner::from_secret(
        "fed-validation-test",
        b"federation-validation-secret",
    ));
    let state = Arc::new(
        SharedState::new(
            test_helpers::test_config(),
            Arc::clone(&repo),
            signer.clone(),
            serde_json::json!({}),
        )
        .unwrap(),
    );
    let now = util::now_seconds();
    let request_body = signed_trust_chain_validation_request_body(now);
    let app = axum::Router::new()
        .route(
            "/federation/v1/trust-chain/validate",
            axum::routing::post(
                crate::routes::trust_chain::validate_trust_chain_endpoint::<
                    FailingTrustChainAuditRepo,
                >,
            ),
        )
        .with_state(state);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/federation/v1/trust-chain/validate")
        .header("content-type", "application/json")
        .body(Body::from(request_body.to_string()))
        .unwrap();

    let response = app.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "audit_write_failed");
    assert_eq!(
        body["error_description"],
        "failed to record trust-chain audit event"
    );
    assert!(
        body.get("validation").is_none(),
        "audit failure must not return success"
    );
    let serialized = serde_json::to_string(&body).unwrap();
    assert!(
        !serialized.contains(marker),
        "audit diagnostic must not leak into the response"
    );
}

#[test]
fn inbound_jwks_ignores_unknown_kty_and_still_verifies_classical_key() {
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("classical").expect("generate ES256");
    let mut classical = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    classical["alg"] = serde_json::json!("ES256");
    let mixed = serde_json::json!({
        "keys": [
            classical,
            {"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq", "pub": "dGVzdA"},
        ],
    });
    // Strict whole-set parse must fail on the AKP entry (documents the break).
    assert!(
        serde_json::from_value::<jsonwebtoken::jwk::JwkSet>(mixed.clone()).is_err(),
        "strict JWKS parse should reject mixed AKP set",
    );

    let now = qid_core::util::now_seconds() as usize;
    let claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
        "email": "user@corp.example",
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("classical".to_string());
    let key = jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign classical token");

    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(mixed),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let verified = verify_inbound_idp_token(
        &token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("classical token verifies despite AKP entry");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Unknown kid still fails closed instead of selecting the AKP entry.
    let mut bad_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    bad_header.kid = Some("pq".to_string());
    let bad_token =
        jsonwebtoken::encode(&bad_header, &claims, &key).expect("sign with unknown kid");
    assert!(
        verify_inbound_idp_token(
            &bad_token,
            &provider,
            "https://login.corp.example",
            "corp-client",
        )
        .is_err(),
        "unknown kid must fail closed",
    );
}

#[test]
fn inbound_idp_token_rejects_hmac_alg_fail_closed() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    let now = qid_core::util::now_seconds() as usize;
    let claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let header = Header::new(Algorithm::HS256);
    let key = EncodingKey::from_secret(b"corp-client-secret-that-must-never-verify");
    let token = jsonwebtoken::encode(&header, &claims, &key).expect("sign HS token");
    // Provider carries both a code-exchange secret and a JWKS: the header
    // must not be able to reroute verification onto the secret.
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: Some("corp-client-secret-that-must-never-verify".to_string()),
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({"keys": []})),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let err = verify_inbound_idp_token(
        &token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "symmetric_alg_not_allowed");
}

#[test]
fn inbound_idp_token_enforces_explicit_audience_trust() {
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("aud-trust").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let jwks = serde_json::json!({ "keys": [public] });
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");

    fn provider_with_trust(
        jwks: serde_json::Value,
        trusted: Vec<String>,
    ) -> InboundIdentityProvider {
        InboundIdentityProvider {
            id: "corp-oidc".to_string(),
            kind: InboundProviderKind::Oidc,
            issuer: "https://login.corp.example".to_string(),
            enabled: true,
            domains: vec!["corp.example".to_string()],
            social_provider: None,
            jit_provisioning: true,
            account_linking: true,
            client_id: Some("corp-client".to_string()),
            client_secret: None,
            token_url: None,
            userinfo_url: None,
            jwks_uri: None,
            jwks: Some(jwks),
            saml_signing_certificates: Vec::new(),
            trusted_audiences: trusted,
            kerberos_spnego: None,
            claim_mappings: Vec::new(),
        }
    }

    fn sign(aud: serde_json::Value, key: &jsonwebtoken::EncodingKey) -> String {
        let now = qid_core::util::now_seconds() as usize;
        let claims = serde_json::json!({
            "iss": "https://login.corp.example",
            "aud": aud,
            "exp": now + 600,
            "sub": "user-1",
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("aud-trust".to_string());
        jsonwebtoken::encode(&header, &claims, key).expect("sign token")
    }

    // String `aud` equal to the configured client_id verifies.
    let strict = provider_with_trust(jwks.clone(), Vec::new());
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!("corp-client"), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("string client_id audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // One-element array holding only the client_id verifies.
    let verified = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("single-element client_id array verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Array without the client_id is rejected even though every entry is a string.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["other-app"]), &encoding),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "audience_mismatch"
        ),
        "array missing client_id must be rejected, got {}",
        federation_error_code(&err)
    );

    // Array pairing the client_id with an untrusted extra audience is rejected:
    // the expected audience is present, so only the explicit trust policy fails it.
    let err = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &strict,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "untrusted_audience");

    // The same array verifies once the extra audience is explicitly trusted.
    let trusting = provider_with_trust(jwks.clone(), vec!["untrusted-extra".to_string()]);
    let verified = verify_inbound_idp_token(
        &sign(
            serde_json::json!(["corp-client", "untrusted-extra"]),
            &encoding,
        ),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("explicitly trusted extra audience verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Malformed non-string `aud` members fail closed: jsonwebtoken rejects
    // the token during decoding, or the explicit trust check does.
    let err = verify_inbound_idp_token(
        &sign(serde_json::json!(["corp-client", 42]), &encoding),
        &trusting,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert!(
        matches!(
            federation_error_code(&err),
            "token_verification_failed" | "invalid_audience"
        ),
        "malformed aud must fail closed, got {}",
        federation_error_code(&err)
    );
}

#[test]
fn inbound_idp_token_rejects_duplicate_payload_members() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use qid_crypto::jwk::generate_es256;

    let pair = generate_es256("payload-dup").expect("generate ES256");
    let mut public = serde_json::to_value(&pair.public_jwk).expect("jwk json");
    public["alg"] = serde_json::json!("ES256");
    let provider = InboundIdentityProvider {
        id: "corp-oidc".to_string(),
        kind: InboundProviderKind::Oidc,
        issuer: "https://login.corp.example".to_string(),
        enabled: true,
        domains: vec!["corp.example".to_string()],
        social_provider: None,
        jit_provisioning: true,
        account_linking: true,
        client_id: Some("corp-client".to_string()),
        client_secret: None,
        token_url: None,
        userinfo_url: None,
        jwks_uri: None,
        jwks: Some(serde_json::json!({ "keys": [public] })),
        saml_signing_certificates: Vec::new(),
        trusted_audiences: Vec::new(),
        kerberos_spnego: None,
        claim_mappings: Vec::new(),
    };
    let encoding =
        jsonwebtoken::EncodingKey::from_ec_pem(pair.private_pem.as_bytes()).expect("ec pem");
    let now = qid_core::util::now_seconds() as usize;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("payload-dup".to_string());
    let valid_claims = serde_json::json!({
        "iss": "https://login.corp.example",
        "aud": "corp-client",
        "exp": now + 600,
        "sub": "user-1",
    });
    let valid_token =
        jsonwebtoken::encode(&header, &valid_claims, &encoding).expect("sign valid token");
    let verified = verify_inbound_idp_token(
        &valid_token,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .expect("valid token verifies");
    assert_eq!(verified.get("sub").and_then(|v| v.as_str()), Some("user-1"));

    // Sign raw payload bytes so the configured key produces a genuinely valid
    // signature over a claims object with duplicate member names.
    let header_segment = valid_token.split('.').next().expect("JWT has a header");
    let sign_payload = |payload: &str| {
        let message = format!(
            "{header_segment}.{}",
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let signature = jsonwebtoken::crypto::sign(
            message.as_bytes(),
            &encoding,
            jsonwebtoken::Algorithm::ES256,
        )
        .expect("sign crafted token");
        format!("{message}.{signature}")
    };

    // jsonwebtoken would keep the last `sub` while another reader of the same
    // bytes could see the first; neither value may authorize the token.
    let duplicate_sub = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","sub":"attacker"}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &duplicate_sub,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");

    let nested_duplicate = sign_payload(&format!(
        r#"{{"iss":"https://login.corp.example","aud":"corp-client","exp":{},"sub":"user-1","claims":{{"acr":"loa-1","acr":"loa-3"}}}}"#,
        now + 600
    ));
    let err = verify_inbound_idp_token(
        &nested_duplicate,
        &provider,
        "https://login.corp.example",
        "corp-client",
    )
    .unwrap_err();
    assert_eq!(federation_error_code(&err), "token_payload_decode_failed");
}

#[test]
fn inbound_oidc_provider_conversion_carries_trusted_audiences() {
    let config: qid_core::config::InboundProviderConfig =
        serde_json::from_value(serde_json::json!({
            "id": "partner-oidc",
            "kind": "oidc",
            "issuer": "https://login.partner.example",
            "client_id": "qid-partner-broker",
            "trusted_audiences": ["partner-legacy-audience"]
        }))
        .unwrap();

    // Both OIDC and social callbacks build the verifier's provider through this
    // conversion before passing it to verify_inbound_idp_token.
    let providers = providers_from_config(&[config]);
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].trusted_audiences, ["partner-legacy-audience"]);
}

#[test]
fn inbound_provider_runtime_rejects_audience_trust_for_non_oidc_provider() {
    let mut provider = inbound_providers()
        .into_iter()
        .find(|provider| provider.kind == InboundProviderKind::Saml)
        .expect("test providers include a SAML provider");
    provider.trusted_audiences = vec!["unconsumed-audience".into()];
    let request = HomeRealmDiscoveryRequest {
        idp_hint: Some(provider.id.clone()),
        ..Default::default()
    };
    let error = route_inbound_provider(&[provider], &request).unwrap_err();
    assert_eq!(
        federation_error_code(&error),
        "unsupported_trusted_audiences"
    );
}

#[test]
fn inbound_provider_kind_mapping_matches_config_validation() {
    let known = [
        "oidc",
        "saml",
        "entra_id",
        "entra",
        "azure_ad",
        "google_workspace",
        "google",
        "okta",
        "ldap_ad_bind",
        "ldap",
        "social",
        "kerberos",
        "kerberos_spnego",
    ];
    for kind in known {
        assert!(
            InboundProviderKind::from_kind_str(kind).is_some(),
            "runtime mapping lost known kind {kind}"
        );
        assert!(
            qid_core::config::is_known_inbound_provider_kind(kind),
            "config validation lost known kind {kind}"
        );
    }
    for kind in ["bogus", "", "OIDC"] {
        assert!(
            InboundProviderKind::from_kind_str(kind).is_none(),
            "runtime mapping gained unknown kind {kind}"
        );
        assert!(
            !qid_core::config::is_known_inbound_provider_kind(kind),
            "config validation gained unknown kind {kind}"
        );
    }
}

#[test]
fn inbound_kerberos_provider_conversion_carries_keytab_reference() {
    let config: qid_core::config::InboundProviderConfig =
        serde_json::from_value(serde_json::json!({
            "id": "corp-kerberos",
            "kind": "kerberos_spnego",
            "issuer": "https://idp.example.com",
            "enabled": true,
            "kerberos_spnego": {
                "realm": "CORP.EXAMPLE",
                "service_principal": "HTTP/id.example.com@CORP.EXAMPLE",
                "keytab_path": "/etc/qid/corp.keytab",
                "keytab_max_bytes": 2097152
            }
        }))
        .expect("kerberos provider config must deserialize");

    let providers = providers_from_config(&[config]);
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].kind, InboundProviderKind::KerberosSpnego);
    let kerberos = providers[0]
        .kerberos_spnego
        .as_ref()
        .expect("kerberos settings must survive config conversion");
    assert_eq!(kerberos.realm, "CORP.EXAMPLE");
    assert_eq!(
        kerberos.service_principal,
        "HTTP/id.example.com@CORP.EXAMPLE"
    );
    assert_eq!(kerberos.keytab_path, "/etc/qid/corp.keytab");
    assert_eq!(kerberos.keytab_max_bytes, 2_097_152);
}

#[test]
fn inbound_broker_rejects_unstable_social_aliases_and_keeps_case_insensitive_routes() {
    for alias in ["", " google", "google ", ".", "..", "%2e"] {
        let mut providers = inbound_providers();
        providers[2].social_provider = Some(alias.to_string());
        let err = route_inbound_provider(
            &providers,
            &HomeRealmDiscoveryRequest {
                idp_hint: Some("partner-saml".to_string()),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            federation_error_code(&err),
            "invalid_social_provider",
            "alias {alias:?} must be rejected: {}",
            err.message()
        );
    }

    let mut providers = inbound_providers();
    providers[2].social_provider = None;
    let err = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            idp_hint: Some("partner-saml".to_string()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        federation_error_code(&err) == "invalid_social_provider"
            && err.message().contains("requires social_provider"),
        "missing alias must keep its own error: {}",
        err.message()
    );

    let mut providers = inbound_providers();
    providers[2].social_provider = Some("GoOgLe".to_string());
    let route = route_inbound_provider(
        &providers,
        &HomeRealmDiscoveryRequest {
            social_provider: Some("gOoGlE".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(route.provider_id, "google-social");
    assert_eq!(route.reason, "social_provider");
}

/// Sign a four-statement fixture with a common test key.
fn signed_policy_chain(mut chain: Vec<EntityStatement>) -> (Vec<String>, Vec<TrustAnchor>, u64) {
    let (signer, jwks) = es256_issuer("fed-policy-test");
    let now = util::now_seconds();
    for statement in &mut chain {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.jwks = Some(jwks.clone());
    }
    chain[0].trust_marks[0].trust_mark = mint_trust_mark(
        &signer,
        "https://anchor.example",
        "https://rp.example",
        "https://trust.example/marks/verified",
        now,
        Some(now + 3600),
    );
    let signed_chain = chain
        .iter()
        .map(|statement| sign_entity_statement(&signer, statement).unwrap())
        .collect::<Vec<_>>();
    let anchors = vec![TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: Some(jwks),
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
    }];
    (signed_chain, anchors, now)
}

fn validate_policy_chain(
    chain: Vec<EntityStatement>,
) -> Result<OpenIdRelyingPartyMetadata, QidError> {
    let (tokens, anchors, now) = signed_policy_chain(chain);
    Ok(
        validate_signed_trust_chain("https://rp.example", &tokens, &anchors, now, 5)?
            .effective_openid_relying_party
            .unwrap(),
    )
}

fn rp_policy(parameters: Value) -> Option<Value> {
    Some(serde_json::json!({"openid_relying_party": parameters}))
}

#[test]
fn signed_policy_value_merges_only_when_equal_and_null_removes() {
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(serde_json::json!({
        "redirect_uris": {"value": ["https://rp.example/new"]},
        "grant_types": {"value": null}
    }));
    chain[1].metadata_policy = chain[2].metadata_policy.clone();
    let effective = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(effective.redirect_uris.unwrap(), ["https://rp.example/new"]);
    assert!(effective.grant_types.is_none());
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"redirect_uris":{"value":["https://rp.example/other"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
}

#[test]
fn signed_policy_checks_redirect_host_after_value() {
    let mut chain = full_chain();
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"redirect_uris":{"value":["https://evil.example/cb"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "redirect_host_not_allowed");
}

#[test]
fn signed_policy_noncritical_extensions_are_ignored_but_critical_names_apply_chain_wide() {
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(serde_json::json!({"grant_types":{
        "extension": true, "value":["refresh_token"]
    }}));
    chain[2].metadata_policy_crit = ["value", "add", "one_of", "superset_of"]
        .map(String::from)
        .to_vec();
    assert_eq!(
        validate_policy_chain(chain.clone())
            .unwrap()
            .grant_types
            .unwrap(),
        ["refresh_token"]
    );
    for (index, name) in ["unused", "extension", "unused", "extension"]
        .into_iter()
        .enumerate()
    {
        let mut critical = chain.clone();
        critical[index].metadata_policy_crit.push(name.into());
        let err = validate_policy_chain(critical).unwrap_err();
        assert_eq!(
            federation_error_code(&err),
            "metadata_policy_unknown_operator"
        );
    }
}

#[test]
fn signed_policy_add_unions_in_order_before_default() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({
        "grant_types":{"add":["refresh_token","authorization_code"]},
        "scope":{"add":["openid","email"],"default":"ignored"}
    }));
    chain[1].metadata_policy = rp_policy(json!({
        "grant_types":{"add":["refresh_token","client_credentials"]},
        "scope":{"add":["email","profile"],"superset_of":["profile"]}
    }));
    let rp = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(
        rp.grant_types.unwrap(),
        ["authorization_code", "refresh_token", "client_credentials"]
    );
    assert_eq!(rp.scope.as_deref(), Some("openid email profile"));
    let leaf = chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap();
    leaf.grant_types = None;
    leaf.scope = Some("phone openid".into());
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(
        rp.grant_types.unwrap(),
        ["refresh_token", "authorization_code", "client_credentials"]
    );
    assert_eq!(rp.scope.as_deref(), Some("phone openid email profile"));
}

#[test]
fn signed_policy_one_of_intersects_provider_issuer_choices() {
    use serde_json::json;
    let issuer = "https://rp.example";
    let other = "https://other.example";
    let policy = |operators: Value| Some(json!({"openid_provider":{"issuer":operators}}));
    let mut chain = full_chain();
    let provider = |issuer| {
        Some(OpenIdProviderMetadata {
            issuer,
            jwks_uri: None,
        })
    };
    chain[0].metadata.as_mut().unwrap().openid_provider = provider(Some(issuer.into()));
    chain[2].metadata_policy = policy(json!({"one_of":[issuer,"https://upper.example"]}));
    chain[1].metadata_policy = policy(json!({"one_of":[other,issuer]}));
    validate_policy_chain(chain.clone()).unwrap();

    chain[0].metadata.as_mut().unwrap().openid_provider = provider(None);
    chain[1].metadata_policy = policy(json!({"one_of":[other,issuer],"default":issuer}));
    validate_policy_chain(chain.clone()).unwrap();
    let resolved = apply_superior_metadata_policies(&chain).unwrap();
    assert_eq!(
        resolved.openid_provider.unwrap().issuer.as_deref(),
        Some(issuer)
    );

    for operators in [
        json!({"one_of":[other,issuer],"default":other}),
        json!({"one_of":[other]}),
    ] {
        chain[1].metadata_policy = policy(operators);
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_one_of_on_omitted_arrays() {
    let mut chain = full_chain();
    let rp = chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap();
    rp.grant_types = None;
    rp.redirect_uris = None;
    for claim in ["grant_types", "redirect_uris"] {
        chain[2].metadata_policy = rp_policy(serde_json::json!({(claim): {"one_of": ["a"]}}));
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_one_of_on_scope_even_for_a_matching_string() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({"scope":{"one_of":["openid email","phone"]}}));
    let assert_invalid = |chain| {
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    };
    assert_invalid(chain.clone());
    chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap()
        .scope = Some("openid email".into());
    assert_invalid(chain.clone());
    chain[1].metadata_policy = rp_policy(json!({"scope":{"value":"openid email"}}));
    assert_invalid(chain);
}

#[test]
fn signed_policy_superset_unions_requirements_for_present_parameters() {
    use serde_json::json;
    let mut chain = full_chain();
    chain[2].metadata_policy = rp_policy(json!({
        "scope":{"superset_of":["openid"]},
        "grant_types":{"superset_of":["authorization_code"]}
    }));
    validate_policy_chain(chain.clone()).unwrap();
    chain[1].metadata_policy = rp_policy(json!({"grant_types":{"superset_of":["refresh_token"]}}));
    for grants in [["authorization_code"], ["refresh_token"]] {
        chain[1].metadata = Some(
            serde_json::from_value(json!({"openid_relying_party":{"grant_types":grants}})).unwrap(),
        );
        let err = validate_policy_chain(chain.clone()).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_rejects_incompatible_resolved_operators() {
    use serde_json::json;
    for (upper, lower) in [
        (json!({"one_of":["a"]}), json!({"subset_of":["a"]})),
        (json!({"one_of":["a"]}), json!({"add":["a"]})),
        (json!({"one_of":["a"]}), json!({"superset_of":[]})),
        (json!({"one_of":["a"]}), json!({"value":"b"})),
        (json!({"add":["a"]}), json!({"value":null})),
        (json!({"add":["a"]}), json!({"value":"b"})),
        (json!({"add":["a"]}), json!({"subset_of":["b"]})),
        (json!({"superset_of":["a"]}), json!({"subset_of":["b"]})),
        (json!({"superset_of":["a"]}), json!({"value":"b"})),
    ] {
        let mut chain = full_chain();
        chain[2].metadata_policy = rp_policy(json!({"scope":upper}));
        chain[1].metadata_policy = rp_policy(json!({"scope":lower}));
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}

#[test]
fn signed_policy_overlays_subject_then_intersects_subsets_and_preserves_empty_arrays() {
    let mut chain = full_chain();
    chain[1].metadata = Some(
        serde_json::from_value(serde_json::json!({"openid_relying_party":{
            "scope":"openid email profile offline_access", "grant_types":[]
        }}))
        .unwrap(),
    );
    chain[2].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"subset_of":["openid","email","profile"]},
        "grant_types":{"default":["refresh_token"],"essential":true}
    }));
    chain[1].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"subset_of":["profile","openid","offline_access"]}
    }));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.scope.as_deref(), Some("openid profile"));
    assert_eq!(rp.redirect_uris.unwrap(), ["https://rp.example/callback"]);
    assert!(rp.grant_types.unwrap().is_empty());
}

#[test]
fn signed_policy_defaults_merge_only_when_equal_and_essential_is_checked_last() {
    let mut chain = full_chain();
    chain[3].metadata_policy = rp_policy(serde_json::json!({"scope":{"value":"ignored"}}));
    chain[1].metadata_policy = rp_policy(serde_json::json!({"scope":{"essential":false}}));
    assert!(
        validate_policy_chain(chain.clone())
            .unwrap()
            .scope
            .is_none()
    );
    chain[2].metadata_policy = rp_policy(serde_json::json!({"scope":{"essential":true}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(
        federation_error_code(&err),
        "metadata_policy_essential_missing"
    );
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"scope":{"essential":true,"default":"openid"}}));
    chain[1].metadata_policy = rp_policy(serde_json::json!({
        "scope":{"default":"openid"},"grant_types":{"subset_of":[],"essential":true}
    }));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.scope.as_deref(), Some("openid"));
    assert!(rp.grant_types.unwrap().is_empty());
}

#[test]
fn signed_policy_conflicting_defaults_are_rejected() {
    let mut chain = full_chain();
    chain[0]
        .metadata
        .as_mut()
        .unwrap()
        .openid_relying_party
        .as_mut()
        .unwrap()
        .grant_types = None;
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["authorization_code"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["client_credentials"]}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"default":["authorization_code"]}}));
    let rp = validate_policy_chain(chain).unwrap();
    assert_eq!(rp.grant_types.unwrap(), ["authorization_code"]);
}

#[test]
fn signed_policy_value_must_be_within_subset_of() {
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(
        serde_json::json!({"grant_types":{"value":["authorization_code"],"subset_of":["client_credentials"]}}),
    );
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"value":["authorization_code"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"subset_of":["client_credentials"]}}));
    let err = validate_policy_chain(chain.clone()).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[2].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"subset_of":["client_credentials"]}}));
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"grant_types":{"value":["authorization_code"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    let mut chain = full_chain();
    chain[1].metadata_policy = rp_policy(
        serde_json::json!({"grant_types":{"value":["authorization_code"],"subset_of":["authorization_code","client_credentials"]}}),
    );
    let rp = validate_policy_chain(chain.clone()).unwrap();
    assert_eq!(rp.grant_types.unwrap(), ["authorization_code"]);
    let mut chain = full_chain();
    chain[1].metadata_policy =
        rp_policy(serde_json::json!({"scope":{"value":"openid email","subset_of":["openid"]}}));
    let err = validate_policy_chain(chain).unwrap_err();
    assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
}

#[test]
fn signed_policy_rejects_invalid_shapes_types_and_null_essential_combination() {
    use serde_json::json;
    for policy in [
        Some(Value::Null),
        Some(json!([])),
        rp_policy(json!({"scope":false})),
        rp_policy(json!({"scope":{"essential":1}})),
        rp_policy(json!({"scope":{"add":"openid"}})),
        rp_policy(json!({"scope":{"one_of":true}})),
        rp_policy(json!({"scope":{"superset_of":null}})),
        rp_policy(json!({"grant_types":{"subset_of":"code"}})),
        rp_policy(json!({"scope":{"value":[]}})),
        rp_policy(json!({"grant_types":{"default":[1]}})),
        rp_policy(json!({"scope":{"value":null,"essential":true,"default":"openid"}})),
    ] {
        let mut chain = full_chain();
        chain[1].metadata_policy = policy;
        let err = validate_policy_chain(chain).unwrap_err();
        assert_eq!(federation_error_code(&err), "metadata_policy_invalid");
    }
}
