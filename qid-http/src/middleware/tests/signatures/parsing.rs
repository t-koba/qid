use super::super::*;

#[test]
fn signature_input_rejects_malformed_time_parameters() {
    let error = parse_signature_input("sig1=(\"@method\");alg=\"hmac-sha256\";created=not-a-time")
        .err()
        .expect("malformed created must fail closed");
    assert!(
        error.contains("malformed Signature-Input created parameter"),
        "unexpected error: {error}"
    );

    let error = parse_signature_input("sig1=(\"@method\");alg=\"hmac-sha256\";expires=-1")
        .err()
        .expect("malformed expires must fail closed");
    assert!(
        error.contains("malformed Signature-Input expires parameter"),
        "unexpected error: {error}"
    );
}
#[test]
fn signature_input_rejects_quoted_time_parameters() {
    for (key, value) in [("created", "1700000000"), ("expires", "1700003600")] {
        let error = parse_signature_input(&format!(
            "sig1=(\"@method\");alg=\"hmac-sha256\";{key}=\"{value}\""
        ))
        .err()
        .expect("quoted time must fail closed");
        assert!(
            error.contains(&format!("malformed Signature-Input {key} parameter")),
            "unexpected error: {error}"
        );
    }
}
#[test]
fn signature_input_applies_last_value_wins_for_parameters() {
    // RFC 8941 dictionaries and parameters are last-value-wins.
    let parsed = crate::signature_syntax::parse_signature_input(
        "sig1=(\"@method\");alg=\"hmac-sha256\";created=1700000000;created=1700000001",
    )
    .unwrap();
    assert_eq!(parsed[0].created, Some(1700000001));

    let parsed = crate::signature_syntax::parse_signature_input(
        "sig1=(\"@method\");alg=\"hmac-sha256\";keyid=\"one\";keyid=\"two\"",
    )
    .unwrap();
    assert_eq!(parsed[0].keyid.as_deref(), Some("two"));
}
#[test]
fn signature_header_accepts_rfc9421_byte_sequence_dictionary() {
    let signature = base64::engine::general_purpose::STANDARD.encode(b"signature-bytes");
    let parsed = parse_signature_header(&format!("sig1=:{signature}:"), "sig1").unwrap();
    assert_eq!(parsed, b"signature-bytes");
}
#[test]
fn dictionary_parsers_reject_bare_selected_members() {
    // A Structured Fields bare member is Boolean true. It fails only when
    // the selected (last, per RFC 8941 last-value-wins) member is bare.
    for header in ["sig1=:aGk=:,sig1", "sig1;a=1", "sig1=:aGk=:,sig1;a=1"] {
        let Err(error) = parse_signature_header(header, "sig1") else {
            panic!("bare selected Signature member must fail closed: {header}");
        };
        assert!(
            error.contains("invalid Signature label 'sig1' member"),
            "unexpected error for {header}: {error}"
        );
    }
    for header in [
        "sha-256=:aGk=:,sha-256",
        "sha-256;a=1",
        "sha-256=:aGk=:,sha-256;a=1",
    ] {
        let Err(error) = parse_content_digest_header(header) else {
            panic!("bare selected content-digest member must fail closed: {header}");
        };
        assert!(
            error.contains("invalid content-digest sha-256 member"),
            "unexpected error for {header}: {error}"
        );
    }
    // Last-value-wins: a trailing byte sequence selects successfully.
    assert_eq!(
        parse_signature_header("sig1,sig1=:aGk=:", "sig1").unwrap(),
        b"hi"
    );
    assert_eq!(
        parse_signature_header("sig1;a=1,sig1=:aGk=:", "sig1").unwrap(),
        b"hi"
    );
    assert_eq!(
        parse_content_digest_header("sha-256,sha-256=:aGk=:").unwrap(),
        b"hi"
    );
    assert_eq!(
        parse_content_digest_header("sha-256;a=1,sha-256=:aGk=:").unwrap(),
        b"hi"
    );
}
#[test]
fn dictionary_parsers_accept_parameters_on_selected_items() {
    assert_eq!(
        parse_signature_header("sig1=:aGk=:;a=1", "sig1").unwrap(),
        b"hi"
    );
    assert_eq!(
        parse_content_digest_header("sha-256=:aGk=:;a=1").unwrap(),
        b"hi"
    );
}
#[test]
fn signature_header_applies_last_value_wins_for_duplicate_label() {
    // RFC 8941 duplicate dictionary keys are last-value-wins.
    assert_eq!(
        parse_signature_header("sig1=:aGk=:,sig1=:aWI=:", "sig1").unwrap(),
        b"ib"
    );
}
#[test]
fn content_digest_applies_last_value_wins_for_duplicate_member() {
    // RFC 8941 duplicate dictionary keys are last-value-wins.
    assert_eq!(
        parse_content_digest_header("sha-256=:aGk=:,sha-256=:aWI=:").unwrap(),
        b"ib"
    );
}
