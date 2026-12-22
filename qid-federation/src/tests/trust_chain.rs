use super::*;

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
