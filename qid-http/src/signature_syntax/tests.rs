#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;

#[test]
fn parses_single_signature_input_with_ordered_parameters() {
    let entries = parse_signature_input(
            "sig1=(\"@method\" \"@authority\" \"@path\");keyid=\"signer\";alg=\"hmac-sha256\";created=1700000000",
        )
        .unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry.label, "sig1");
    assert_eq!(
        entry
            .components
            .iter()
            .map(|component| component.name.as_str())
            .collect::<Vec<_>>(),
        vec!["@method", "@authority", "@path"]
    );
    assert_eq!(entry.alg.as_deref(), Some("hmac-sha256"));
    assert_eq!(entry.created, Some(1_700_000_000));
    assert_eq!(entry.expires, None);
    assert_eq!(entry.keyid.as_deref(), Some("signer"));
    assert_eq!(
        entry.params_text,
        "(\"@method\" \"@authority\" \"@path\");keyid=\"signer\";alg=\"hmac-sha256\";created=1700000000"
    );
}

#[test]
fn signature_input_serializes_ordered_components_and_extension_parameters() {
    let entries = parse_signature_input(
            r#"sig1=(  "@method";  flag=?1   "@path" ); keyid="a;\",\\b";created=001;z=?0;a=-00.120;b=?1 , sig2=();n=-0.000;data=:aGk:"#,
        ).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].keyid.as_deref(), Some(r#"a;",\b"#));
    assert_eq!(
        entries[0].params_text,
        r#"("@method";flag "@path");keyid="a;\",\\b";created=1;z=?0;a=-0.12;b"#
    );
    assert_eq!(entries[1].label, "sig2");
    assert_eq!(entries[1].params_text, "();n=0.0;data=:aGk=:");
}

#[test]
fn duplicate_keys_are_last_value_wins() {
    let entries =
        parse_signature_input("sig1=(\"@method\");created=1, sig1=(\"@path\");created=2").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].components[0].name, "@path");
    assert_eq!(entries[0].created, Some(2));
    assert_eq!(entries[0].params_text, "(\"@path\");created=2");

    let members = parse_signature("sig1=:aGk=:, sig1=:aWI=:").unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].signature, b"ib");

    let members = parse_content_digest("sha-256=:aGk=:, sha-256=:aWI=:").unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].digest, b"ib");
}

#[test]
fn signature_and_digest_parse_byte_sequences_with_optional_padding() {
    assert_eq!(parse_signature("sig1=:aGk=:").unwrap()[0].signature, b"hi");
    assert_eq!(parse_signature("sig1=:aGk:").unwrap()[0].signature, b"hi");
    assert_eq!(
        parse_content_digest("sha-256=:aGk=:").unwrap()[0].digest,
        b"hi"
    );
    assert_eq!(
        parse_content_digest("sha-256=:aGk:").unwrap()[0].digest,
        b"hi"
    );
    let encoding = parse_signature("sig1=:!!!:").expect_err("bad base64 must be encoding");
    assert_eq!(encoding.kind(), SyntaxErrorKind::Encoding);
    let encoding = parse_content_digest("sha-256=:!!!:").expect_err("bad base64 must be encoding");
    assert_eq!(encoding.kind(), SyntaxErrorKind::Encoding);
    let malformed = parse_content_digest("sha-256=:aGk").expect_err("missing delimiter");
    assert_eq!(malformed.kind(), SyntaxErrorKind::Malformed);
}

#[test]
fn structured_field_type_mismatches_are_malformed() {
    // `created`/`alg` wrong types, non-string components, and non-byte
    // signatures/digests are well-formed SF with the wrong type.
    for case in [
        "sig1=(\"@method\");created=\"1\"",
        "sig1=(\"@method\");created=1.0",
        "sig1=(\"@method\");alg=hmac-sha256",
        "sig1=(\"@method\");keyid=1",
        "sig1=(@method);created=1",
        "sig1=(1);created=1",
        "sig1=:aGk=:;created=1",
    ] {
        assert!(
            parse_signature_input(case).is_err(),
            "must fail closed: {case}"
        );
    }
    for case in ["sig1=abc", "sig1=\"abc\"", "sig1=(\"@method\")", "sig1"] {
        let error = parse_signature(case).expect_err("must fail closed");
        assert_eq!(error.kind(), SyntaxErrorKind::Malformed, "{case}");
    }
    for case in ["sha-256=abc", "sha-256", "sha-256=(\"@method\")"] {
        let error = parse_content_digest(case).expect_err("must fail closed");
        assert_eq!(error.kind(), SyntaxErrorKind::Malformed, "{case}");
    }
    let quoted_time = parse_signature_input("sig1=(\"@method\");created=\"1\"")
        .expect_err("quoted integer must fail closed");
    assert_eq!(quoted_time.kind(), SyntaxErrorKind::Malformed);
    assert!(quoted_time.to_string().contains("created"));
}
