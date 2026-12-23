use super::*;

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
