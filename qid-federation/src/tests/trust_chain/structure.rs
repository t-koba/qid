use super::*;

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
