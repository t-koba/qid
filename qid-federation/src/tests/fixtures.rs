use super::*;

/// Leaf Entity Configuration: self-issued (`iss == sub` == subject),
/// carrying the leaf metadata, the leaf trust mark, and (for signed chains)
/// the leaf JWKS. `authority_hints` names the superior that issues the
/// subordinate statement about the leaf; only the leaf EC's hints are
/// checked during validation.
pub(super) fn leaf_ec() -> EntityStatement {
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
pub(super) fn leaf_ec_under_anchor() -> EntityStatement {
    let mut leaf = leaf_ec();
    leaf.authority_hints = vec!["https://anchor.example".to_string()];
    leaf
}

/// Subordinate statement the intermediate issues about the leaf: `sub`
/// names the entity below (`Ti.sub == T(i-1).iss`) and `jwks` carries that
/// subject's keys. Intermediate statements in fetched chains carry no
/// authority hints, so none are set here.
pub(super) fn intermediate_statement_about_leaf() -> EntityStatement {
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
pub(super) fn anchor_statement_about_intermediate() -> EntityStatement {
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
pub(super) fn anchor_statement_about_leaf() -> EntityStatement {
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

pub(super) fn anchor_ec() -> EntityStatement {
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
pub(super) fn trust_anchor() -> TrustAnchor {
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
pub(super) fn full_chain() -> Vec<EntityStatement> {
    vec![
        leaf_ec(),
        intermediate_statement_about_leaf(),
        anchor_statement_about_intermediate(),
        anchor_ec(),
    ]
}

/// Standard three-statement chain with the leaf directly under the anchor:
/// leaf EC, the anchor's statement about the leaf, and the anchor EC.
pub(super) fn direct_chain() -> Vec<EntityStatement> {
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
pub(super) fn mint_trust_mark(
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
pub(super) fn mint_mark(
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
pub(super) fn es256_issuer(kid: &str) -> (LocalSigner, serde_json::Value) {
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
pub(super) fn signed_chain_with_mark(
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
pub(super) enum MarkSigner {
    Chain,
    Attacker,
    ExternalIssuer,
}

pub(super) struct MarkCase {
    pub(super) name: &'static str,
    pub(super) issuer: &'static str,
    pub(super) subject: &'static str,
    pub(super) mark_type: &'static str,
    pub(super) outer_type: &'static str,
    pub(super) iat: Option<i64>,
    pub(super) exp: Option<i64>,
    pub(super) typ: &'static str,
    pub(super) mark_signer: MarkSigner,
    pub(super) trusted_issuers: &'static [&'static str],
    pub(super) configure_issuer_key: bool,
    pub(super) expected: Result<(), &'static str>,
}

pub(super) fn inbound_providers() -> Vec<InboundIdentityProvider> {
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
pub(super) async fn test_repository(name: &str) -> Arc<FileRepository> {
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
