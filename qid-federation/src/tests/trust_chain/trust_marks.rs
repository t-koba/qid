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
