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

/// Trust anchor fixture: the standard anchor with no policy configured.
fn trust_anchor() -> TrustAnchor {
    TrustAnchor {
        entity_id: "https://anchor.example".to_string(),
        jwks: None,
        required_trust_marks: Vec::new(),
        trusted_trust_mark_issuers: Vec::new(),
        trust_mark_issuer_keys: Vec::new(),
        allowed_redirect_hosts: Vec::new(),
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
/// Mint a trust-mark JWT with explicit typ, iat and exp: `iat`/`exp` are
/// `None` when the claim is absent, and `exp` absent means a non-expiring
/// mark.
fn mint_mark(
    signer: &LocalSigner,
    issuer: &str,
    subject: &str,
    trust_mark_type: &str,
    iat: Option<u64>,
    exp: Option<u64>,
    typ: &str,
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
                iat: iat.map(|iat| iat as usize),
                jti: None,
                extra,
            },
            typ,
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
/// Build a signed four-statement standard chain whose leaf EC carries
/// `mark`, signing every statement with `statement_signer` and embedding
/// `statement_jwks` as each statement's subject keys so superior bindings
/// verify top-down.
fn signed_chain_with_mark(
    statement_signer: &LocalSigner,
    statement_jwks: &serde_json::Value,
    mark: TrustMark,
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
    leaf.trust_marks[0] = mark;
    [leaf, about_leaf, about_intermediate, anchor]
        .iter()
        .map(|statement| sign_entity_statement(statement_signer, statement).unwrap())
        .collect()
}
#[derive(Clone, Copy)]
enum MarkSigner {
    Chain,
    Attacker,
    ExternalIssuer,
}

struct MarkCase {
    name: &'static str,
    issuer: &'static str,
    subject: &'static str,
    mark_type: &'static str,
    outer_type: &'static str,
    iat: Option<i64>,
    exp: Option<i64>,
    typ: &'static str,
    mark_signer: MarkSigner,
    trusted_issuers: &'static [&'static str],
    configure_issuer_key: bool,
    expected: Result<(), &'static str>,
}

#[test]
fn signed_trust_chain_verifies_trust_marks() {
    const VERIFIED: &str = "https://trust.example/marks/verified";
    let (signer, jwks) = es256_issuer("mark-chain");
    let (attacker_signer, _) = es256_issuer("mark-attacker");
    let (issuer_signer, issuer_jwks) = es256_issuer("mark-external");
    let now = util::now_seconds();
    let at = |offset: i64| (now as i64 + offset) as u64;

    let base = || MarkCase {
        name: "",
        issuer: "https://anchor.example",
        subject: "https://rp.example",
        mark_type: VERIFIED,
        outer_type: VERIFIED,
        iat: Some(0),
        exp: Some(3600),
        typ: "trust-mark+jwt",
        mark_signer: MarkSigner::Chain,
        trusted_issuers: &[],
        configure_issuer_key: false,
        expected: Ok(()),
    };
    let cases = [
        MarkCase {
            name: "valid anchor-issued mark",
            ..base()
        },
        MarkCase {
            name: "subordinate-signed mark without allowlist",
            issuer: "https://intermediate.example",
            ..base()
        },
        MarkCase {
            name: "subordinate-signed mark excluded by allowlist",
            issuer: "https://intermediate.example",
            trusted_issuers: &["https://anchor.example"],
            expected: Err("untrusted_trust_mark_issuer"),
            ..base()
        },
        MarkCase {
            name: "non-expiring mark",
            exp: None,
            ..base()
        },
        MarkCase {
            name: "attacker-signed mark",
            mark_signer: MarkSigner::Attacker,
            expected: Err("trust_mark_invalid"),
            ..base()
        },
        MarkCase {
            name: "expired mark",
            iat: Some(-3600),
            exp: Some(-10),
            expected: Err("trust_mark_expired"),
            ..base()
        },
        MarkCase {
            name: "mark without iat",
            iat: None,
            expected: Err("trust_mark_invalid"),
            ..base()
        },
        MarkCase {
            name: "mark with future iat",
            iat: Some(3600),
            exp: Some(7200),
            expected: Err("trust_mark_invalid"),
            ..base()
        },
        MarkCase {
            name: "mark without trust-mark typ",
            typ: "JWT",
            expected: Err("trust_mark_invalid"),
            ..base()
        },
        MarkCase {
            name: "outer trust-mark type mismatch",
            mark_type: "https://trust.example/marks/other",
            expected: Err("trust_mark_type_mismatch"),
            ..base()
        },
        MarkCase {
            name: "mark subject mismatch",
            subject: "https://other.example",
            expected: Err("trust_mark_subject_mismatch"),
            ..base()
        },
        MarkCase {
            name: "issuer missing from chain",
            issuer: "https://marks.example",
            mark_signer: MarkSigner::ExternalIssuer,
            trusted_issuers: &["https://marks.example"],
            expected: Err("trust_mark_unverifiable_issuer"),
            ..base()
        },
        MarkCase {
            name: "external issuer with anchor-configured keys",
            issuer: "https://marks.example",
            mark_signer: MarkSigner::ExternalIssuer,
            trusted_issuers: &["https://marks.example"],
            configure_issuer_key: true,
            ..base()
        },
        MarkCase {
            name: "external issuer without anchor trust",
            issuer: "https://marks.example",
            mark_signer: MarkSigner::ExternalIssuer,
            configure_issuer_key: true,
            expected: Err("untrusted_trust_mark_issuer"),
            ..base()
        },
    ];

    for case in cases {
        let mark_signer = match case.mark_signer {
            MarkSigner::Chain => &signer,
            MarkSigner::Attacker => &attacker_signer,
            MarkSigner::ExternalIssuer => &issuer_signer,
        };
        let mark = mint_mark(
            mark_signer,
            case.issuer,
            case.subject,
            case.mark_type,
            case.iat.map(at),
            case.exp.map(at),
            case.typ,
        );
        let signed_chain = signed_chain_with_mark(
            &signer,
            &jwks,
            TrustMark {
                trust_mark_type: case.outer_type.to_string(),
                trust_mark: mark,
            },
            now,
        );
        let anchors = vec![TrustAnchor {
            jwks: Some(jwks.clone()),
            required_trust_marks: vec![VERIFIED.to_string()],
            trusted_trust_mark_issuers: case
                .trusted_issuers
                .iter()
                .map(|issuer| issuer.to_string())
                .collect(),
            trust_mark_issuer_keys: if case.configure_issuer_key {
                vec![TrustMarkIssuerKey {
                    entity_id: "https://marks.example".to_string(),
                    jwks: issuer_jwks.clone(),
                }]
            } else {
                Vec::new()
            },
            allowed_redirect_hosts: vec!["rp.example".to_string()],
            ..trust_anchor()
        }];

        let result =
            validate_signed_trust_chain("https://rp.example", &signed_chain, &anchors, now, 5);
        match (result, case.expected) {
            (Ok(validation), Ok(())) => {
                assert_eq!(
                    validation.trust_anchor, "https://anchor.example",
                    "{}",
                    case.name
                );
                assert!(validation.automatic_client_trust, "{}", case.name);
                assert!(
                    validation.trust_marks.contains(&VERIFIED.to_string()),
                    "{}",
                    case.name
                );
            }
            (Err(err), Err(expected)) => {
                assert_eq!(federation_error_code(&err), expected, "{}", case.name)
            }
            (Ok(_), Err(expected)) => {
                panic!("{}: expected {expected}, validation succeeded", case.name)
            }
            (Err(err), Ok(())) => panic!(
                "{}: expected success, got {}",
                case.name,
                federation_error_code(&err)
            ),
        }
    }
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
/// Fresh file-backed repository for route tests.
async fn test_repository(name: &str) -> Arc<FileRepository> {
    let path =
        std::env::temp_dir().join(format!("qid-federation-{name}-{}.json", ulid::Ulid::new()));
    let repo = Arc::new(
        FileRepository::new(path.to_str().expect("test path is not UTF-8"))
            .await
            .expect("file repository creation failed"),
    );
    repo.migrate().await.expect("file migration failed");
    repo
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
    let anchors = vec![TrustAnchor {
        jwks: Some(jwks.clone()),
        allowed_redirect_hosts: vec!["rp.example".to_string()],
        ..trust_anchor()
    }];
    let subject = "https://rp.example";
    for (max_depth, expected) in [(5, Some("trust_chain_too_deep")), (6, None)] {
        match validate_trust_chain(subject, &chain, &anchors, 200, max_depth) {
            Ok(_) => assert_eq!(expected, None, "max depth {max_depth}"),
            Err(err) => assert_eq!(
                Some(federation_error_code(&err)),
                expected,
                "max depth {max_depth}"
            ),
        }
    }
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
fn trust_chain_validation_cases() {
    const VERIFIED: &str = "https://trust.example/marks/verified";

    fn policy_anchor() -> Vec<TrustAnchor> {
        vec![TrustAnchor {
            required_trust_marks: vec![VERIFIED.to_string()],
            allowed_redirect_hosts: vec!["rp.example".to_string()],
            ..trust_anchor()
        }]
    }
    fn leaf_relying_party(chain: &mut [EntityStatement]) -> &mut OpenIdRelyingPartyMetadata {
        chain[0]
            .metadata
            .as_mut()
            .unwrap()
            .openid_relying_party
            .as_mut()
            .unwrap()
    }
    type Mutation = fn(&mut Vec<EntityStatement>);
    type Check = fn(&TrustChainValidation);

    #[rustfmt::skip]
    let rejects: [(&str, Mutation, &str); 4] = [
        ("subordinate statement naming another entity", |chain| chain[1].sub = "https://other.example".to_string(), "broken_issuer_link"),
        ("leaf EC not self-issued", |chain| chain[0].iss = "https://anchor.example".to_string(), "leaf_ec_not_self_issued"),
        ("leaf authority hint naming another superior", |chain| chain[0].authority_hints = vec!["https://other.example".to_string()], "missing_authority_hint"),
        // The anchor's redirect-host allowlist applies to the leaf metadata.
        ("redirect host outside anchor policy", |chain| {
            let rp = leaf_relying_party(chain);
            rp.redirect_uris
                .as_mut()
                .unwrap()
                .push("https://evil.example/callback".to_string());
            rp.grant_types.as_mut().unwrap().push("implicit".to_string());
        }, "redirect_host_not_allowed"),
    ];
    for (name, mutate, expected) in rejects {
        let mut chain = full_chain();
        mutate(&mut chain);
        let err = validate_trust_chain("https://rp.example", &chain, &policy_anchor(), 200, 5)
            .unwrap_err();
        assert_eq!(federation_error_code(&err), expected, "{name}");
    }

    fn assert_trusted_relying_party(validation: &TrustChainValidation) {
        assert_eq!(validation.trust_anchor, "https://anchor.example");
        assert!(validation.automatic_client_trust);
        let rp = validation.effective_openid_relying_party.as_ref().unwrap();
        assert_eq!(
            rp.redirect_uris.as_ref().unwrap().as_slice(),
            vec!["https://rp.example/callback"]
        );
        assert_eq!(
            rp.grant_types.as_ref().unwrap().as_slice(),
            vec!["authorization_code"]
        );
        assert_eq!(validation.trust_marks, vec![VERIFIED.to_string()]);
    }

    #[rustfmt::skip]
    let accepts: [(&str, Mutation, Check); 2] = [
        // A valid chain aggregates its anchor, trust marks and effective metadata,
        // with weak grant types filtered out.
        ("valid chain enables client trust", |chain| {
            leaf_relying_party(chain).grant_types.as_mut().unwrap().push("implicit".to_string());
        }, assert_trusted_relying_party),
        // Hints on statements other than the leaf EC are ignored.
        ("non-leaf authority hints are ignored", |chain| {
            chain[1].authority_hints = vec!["https://other.example".to_string()];
            chain[2].authority_hints = vec!["https://other.example".to_string()];
        }, assert_trusted_relying_party),
    ];
    for (name, mutate, check) in accepts {
        let mut chain = full_chain();
        mutate(&mut chain);
        let validation =
            validate_trust_chain("https://rp.example", &chain, &policy_anchor(), 200, 5)
                .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        check(&validation);
    }

    // A single-token chain where the leaf is the trust-anchor EC itself
    // validates: the leaf is trivially self-issued, has no superior to name in
    // authority hints, and yields no relying-party metadata.
    let validation = validate_trust_chain(
        "https://anchor.example",
        &[anchor_ec()],
        &[trust_anchor()],
        200,
        5,
    )
    .expect("single-token anchor EC chain must validate");
    assert_eq!(validation.trust_anchor, "https://anchor.example");
    assert!(!validation.automatic_client_trust);
    assert!(validation.effective_openid_relying_party.is_none());
    assert!(validation.trust_marks.is_empty());
}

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

#[test]
fn signed_trust_chain_validation_cases() {
    let (leaf_signer, leaf_jwks) = es256_issuer("leaf-key");
    let (intermediate_signer, intermediate_jwks) = es256_issuer("intermediate-key");
    let (anchor_signer, anchor_jwks) = es256_issuer("anchor-key");
    let (attacker_signer, attacker_jwks) = es256_issuer("attacker-key");
    let now = util::now_seconds();

    // Full chain: the self-signed leaf EC, the intermediate's subordinate
    // statement about the leaf, the anchor's subordinate statement about the
    // intermediate, and the self-signed anchor EC. Each statement carries its
    // SUBJECT's keys: the leaf EC and the intermediate's statement about the
    // leaf embed the leaf keys, the anchor's statement about the intermediate
    // embeds the intermediate keys, and the anchor EC embeds the anchor keys.
    let mut leaf = leaf_ec();
    let mut about_leaf = intermediate_statement_about_leaf();
    let mut anchor = anchor_ec();
    for statement in [&mut leaf, &mut about_leaf, &mut anchor] {
        statement.iat = now;
        statement.exp = now + 3600;
    }
    leaf.jwks = Some(leaf_jwks.clone());
    about_leaf.jwks = Some(leaf_jwks.clone());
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
    let policy_anchors = || {
        vec![TrustAnchor {
            jwks: Some(anchor_jwks.clone()),
            required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
            allowed_redirect_hosts: vec!["rp.example".to_string()],
            ..trust_anchor()
        }]
    };
    let full_chain = |leaf_signer: &LocalSigner,
                      about_leaf_signer: &LocalSigner,
                      intermediate_jwks: Option<&serde_json::Value>| {
        let mut about_intermediate = anchor_statement_about_intermediate();
        about_intermediate.iat = now;
        about_intermediate.exp = now + 3600;
        about_intermediate.jwks = intermediate_jwks.cloned();
        vec![
            sign_entity_statement(leaf_signer, &leaf).unwrap(),
            sign_entity_statement(about_leaf_signer, &about_leaf).unwrap(),
            sign_entity_statement(&anchor_signer, &about_intermediate).unwrap(),
            sign_entity_statement(&anchor_signer, &anchor).unwrap(),
        ]
    };

    // Direct chain: the leaf EC directly under the anchor, each statement
    // again carrying its subject's keys.
    let mut legitimate_leaf = leaf_ec_under_anchor();
    let mut about_leaf_direct = anchor_statement_about_leaf();
    let mut direct_anchor = anchor_ec();
    for statement in [
        &mut legitimate_leaf,
        &mut about_leaf_direct,
        &mut direct_anchor,
    ] {
        statement.iat = now;
        statement.exp = now + 3600;
        statement.trust_marks.clear();
    }
    legitimate_leaf.jwks = Some(leaf_jwks.clone());
    about_leaf_direct.jwks = Some(leaf_jwks.clone());
    direct_anchor.jwks = Some(anchor_jwks.clone());
    let direct_anchors = || {
        vec![TrustAnchor {
            jwks: Some(anchor_jwks.clone()),
            allowed_redirect_hosts: vec!["rp.example".to_string()],
            ..trust_anchor()
        }]
    };
    let direct_chain = |leaf_signer: &LocalSigner, leaf: &EntityStatement| {
        vec![
            sign_entity_statement(leaf_signer, leaf).unwrap(),
            sign_entity_statement(&anchor_signer, &about_leaf_direct).unwrap(),
            sign_entity_statement(&anchor_signer, &direct_anchor).unwrap(),
        ]
    };
    // Forged leaf EC: self-issued (`iss == sub` == leaf) but signed by the
    // attacker with self-claimed attacker `jwks` and different metadata. The
    // authentic superior statement about the leaf still binds the legitimate
    // leaf keys, so verification with those superior-bound keys must fail.
    let mut forged_leaf = legitimate_leaf.clone();
    forged_leaf.jwks = Some(attacker_jwks.clone());
    forged_leaf.metadata = Some(FederationMetadata {
        openid_provider: None,
        openid_relying_party: Some(OpenIdRelyingPartyMetadata {
            scope: None,
            redirect_uris: Some(vec!["https://rp.example/attacker-callback".to_string()]),
            grant_types: Some(vec!["authorization_code".to_string()]),
        }),
    });

    // Single anchor EC for the anchor-key and algorithm policy cases.
    let hs256_signer = LocalSigner::from_secret("hs-key", b"federation-hs256-secret");
    let anchor_ec_token = |signer: &LocalSigner, jwks: Option<serde_json::Value>| {
        let mut anchor = anchor_ec();
        anchor.iat = now;
        anchor.exp = now + 3600;
        anchor.jwks = jwks;
        sign_entity_statement(signer, &anchor).unwrap()
    };

    // Every case validates one chain and asserts the same outcome shape: a
    // successful validation reports the anchor and automatic client trust,
    // a rejection reports its federation error code (and, where meaningful,
    // a detail in the description).
    #[rustfmt::skip]
    let cases = [
        ("valid full chain", "https://rp.example", full_chain(&leaf_signer, &intermediate_signer, Some(&intermediate_jwks)), policy_anchors(), None, None),
        // A statement without a `jwks` binding leaves the statement below it unverifiable.
        ("superior statement without jwks", "https://rp.example", full_chain(&leaf_signer, &intermediate_signer, None), policy_anchors(), Some("entity_statement_missing_jwks"), None),
        // A re-signed subordinate statement fails against the keys its superior binds.
        ("subordinate statement re-signed by attacker", "https://rp.example", full_chain(&leaf_signer, &attacker_signer, Some(&intermediate_jwks)), policy_anchors(), Some("signed_entity_statement_invalid"), None),
        // A leaf EC signed by a foreign key fails against the superior-bound subject keys.
        ("leaf EC signed by foreign key", "https://rp.example", full_chain(&attacker_signer, &intermediate_signer, Some(&intermediate_jwks)), policy_anchors(), Some("signed_entity_statement_invalid"), None),
        // A superior binding the WRONG keys for its subordinate fails the same way.
        ("superior statement binds wrong keys", "https://rp.example", full_chain(&leaf_signer, &intermediate_signer, Some(&attacker_jwks)), policy_anchors(), Some("signed_entity_statement_invalid"), None),
        ("legitimate direct chain", "https://rp.example", direct_chain(&leaf_signer, &legitimate_leaf), direct_anchors(), None, None),
        // Self-claimed leaf `jwks` never substitutes for the superior's binding.
        ("forged leaf EC with self-claimed jwks", "https://rp.example", direct_chain(&attacker_signer, &forged_leaf), direct_anchors(), Some("signed_entity_statement_invalid"), None),
        ("anchor without configured jwks", "https://anchor.example", vec![anchor_ec_token(&leaf_signer, Some(leaf_jwks.clone()))], vec![trust_anchor()], Some("trust_anchor_missing_jwks"), None),
        ("hs256 entity statement", "https://anchor.example", vec![anchor_ec_token(&hs256_signer, None)], vec![TrustAnchor { jwks: Some(serde_json::json!({ "keys": [] })), ..trust_anchor() }], Some("signed_entity_statement_invalid"), Some("HMAC algs are rejected")),
    ];
    for (name, subject, chain, anchors, expected, description) in cases {
        match (
            validate_signed_trust_chain(subject, &chain, &anchors, now, 5),
            expected,
        ) {
            (Ok(validation), None) => {
                assert_eq!(validation.trust_anchor, "https://anchor.example", "{name}");
                assert!(validation.automatic_client_trust, "{name}");
            }
            (Err(err), Some(expected)) => {
                assert_eq!(federation_error_code(&err), expected, "{name}");
                if let Some(description) = description {
                    assert!(
                        federation_error_description(&err).contains(description),
                        "{name}: expected description containing {description}: {}",
                        federation_error_description(&err)
                    );
                }
            }
            (Ok(_), Some(expected)) => {
                panic!("{name}: expected {expected}, validation succeeded")
            }
            (Err(err), None) => panic!(
                "{name}: expected success, got {}",
                federation_error_code(&err)
            ),
        }
    }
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
        required_trust_marks: vec!["https://trust.example/marks/verified".to_string()],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
        ..trust_anchor()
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
fn required_trust_mark_gate_counts_only_marks_about_the_subject() {
    let verified = "https://trust.example/marks/verified";
    let anchors = vec![TrustAnchor {
        required_trust_marks: vec![verified.to_string()],
        allowed_redirect_hosts: vec!["rp.example".to_string()],
        ..trust_anchor()
    }];

    // Mark on the anchor's statement about the intermediate: `T2.sub` is the
    // superior, not the subject, so it cannot satisfy the subject gate.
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
    let err = validate_trust_chain("https://rp.example", &chain, &anchors, 200, 5).unwrap_err();
    assert_eq!(federation_error_code(&err), "missing_required_trust_mark");

    // The same mark on the leaf EC (`sub` == subject) satisfies the gate.
    let validation =
        validate_trust_chain("https://rp.example", &direct_chain(), &anchors, 200, 5).unwrap();
    assert!(validation.trust_marks.contains(&verified.to_string()));
}

#[test]
fn inbound_broker_routes_by_signal_or_rejects_invalid_input() {
    use InboundProviderKind::{EntraId, Oidc, Saml, Social};

    fn idp_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            idp_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }
    fn social_hint(provider: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            social_provider: Some(provider.to_string()),
            ..Default::default()
        }
    }
    fn login_hint(hint: &str) -> HomeRealmDiscoveryRequest {
        HomeRealmDiscoveryRequest {
            login_hint: Some(hint.to_string()),
            ..Default::default()
        }
    }

    type Providers = Vec<InboundIdentityProvider>;
    type Setup = fn(&mut Providers);
    fn unchanged(_: &mut Providers) {}
    fn duplicate_domain(providers: &mut Providers) {
        let base = providers[0].clone();
        providers.push(InboundIdentityProvider {
            id: "corp-entra".to_string(),
            kind: EntraId,
            issuer: "https://login.microsoftonline.com/corp/v2.0".to_string(),
            domains: vec!["corp.example".to_string()],
            ..base
        });
    }
    fn second_social(providers: &mut Providers) {
        let mut second = providers[2].clone();
        second.id = "google-social-2".to_string();
        second.social_provider = Some("GOOGLE".to_string());
        providers.push(second);
    }
    fn unstable_id(providers: &mut Providers) {
        providers[0].id = "%2E%2e".to_string();
    }

    type Expected = Result<(&'static str, InboundProviderKind, &'static str), &'static str>;
    #[rustfmt::skip]
    let cases: [(Setup, HomeRealmDiscoveryRequest, Expected); 10] = [
        // idp hint selects the exact provider
        (unchanged, idp_hint("partner-saml"), Ok(("partner-saml", Saml, "idp_hint"))),
        // idp hint keeps exact selection beside a case-insensitive social alias
        (second_social, idp_hint("google-social-2"), Ok(("google-social-2", Social, "idp_hint"))),
        // idp hint is byte-exact: surrounding whitespace is not trimmed
        (unchanged, idp_hint(" partner-saml"), Err("unknown_idp_hint")),
        (unchanged, idp_hint("partner-saml "), Err("unknown_idp_hint")),
        // social hints match case-insensitively and must be unique
        (unchanged, social_hint("Google"), Ok(("google-social", Social, "social_provider"))),
        (unchanged, social_hint("github"), Err("unknown_social_provider")),
        (second_social, social_hint("Google"), Err("ambiguous_social_provider")),
        // login hints route by domain, which must be unambiguous
        (unchanged, login_hint("alice@corp.example"), Ok(("corp-oidc", Oidc, "domain_discovery"))),
        (duplicate_domain, login_hint("alice@corp.example"), Err("duplicate_domain")),
        // provider ids must be canonical and callback-safe
        (unstable_id, idp_hint("partner-saml"), Err("invalid_provider")),
    ];

    for (index, (setup, request, expected)) in cases.into_iter().enumerate() {
        let mut providers = inbound_providers();
        setup(&mut providers);
        let actual = route_inbound_provider(&providers, &request)
            .map(|route| (route.provider_id, route.provider_kind, route.reason))
            .map_err(|error| federation_error_code(&error).to_string());
        let expected = expected
            .map(|(id, kind, reason)| (id.to_string(), kind, reason.to_string()))
            .map_err(str::to_string);
        assert_eq!(actual, expected, "case {index}");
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
    let external = |issuer: &str| ExternalIdentityClaims {
        issuer: issuer.to_string(),
        subject: "external-alice".to_string(),
        claims: BTreeMap::new(),
    };
    for (issuer, expected) in [
        ("https://evil.example", "issuer_mismatch"),
        ("https://login.corp.example", "required_claim_missing"),
    ] {
        let err = plan_inbound_login(&providers, &request, &external(issuer), &[]).unwrap_err();
        assert_eq!(federation_error_code(&err), expected);
    }
}

mod inbound;
mod policy;
mod routes;
