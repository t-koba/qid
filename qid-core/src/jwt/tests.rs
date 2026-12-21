use super::*;

fn encoded(json: &str) -> String {
    URL_SAFE_NO_PAD.encode(json.as_bytes())
}

#[test]
fn strict_jwt_part_decoder_rejects_duplicate_members_at_any_depth() {
    for json in [
        r#"{"alg":"ES256","alg":"none"}"#,
        r#"{"hdr":{"kid":"one","kid":"two"}}"#,
        r#"{"nested":[{"sub":"a","sub":"b"}]}"#,
        r#"{"sub":"a","\u0073ub":"b"}"#,
    ] {
        assert!(
            matches!(
                decode_jwt_json_part(&encoded(json)),
                Err(JwtJsonError::Json(_))
            ),
            "duplicate member must be rejected: {json}"
        );
    }
    let value = decode_jwt_json_part(&encoded(r#"{"alg":"ES256","nested":{"a":[1,true,null]}}"#))
        .expect("a part without duplicates must decode");
    assert_eq!(value["alg"], "ES256");
    assert_eq!(value["nested"]["a"][0], 1);
    assert!(
        matches!(
            decode_jwt_json_part("not*base64"),
            Err(JwtJsonError::Base64(_))
        ),
        "bad base64url must keep its own error category"
    );
}

#[test]
fn compact_jwt_parser_accepts_only_base64url_segments() {
    let header = encoded(r#"{"alg":"ES256"}"#);
    let payload = encoded(r#"{"sub":"a"}"#);
    assert!(
        parse_jwt_unverified(&format!("{header}.{payload}.signature")).is_ok(),
        "a compact JWT made of base64url segments must parse"
    );
    for illegal in [
        format!("{header}.{payload}.{{signature}}"),
        format!("{header}.{payload}.\"signature\""),
        format!("{header} {payload}.signature"),
        format!("{header}.{payload}.signature="),
    ] {
        assert!(
            matches!(
                parse_jwt_unverified(&illegal),
                Err(QidError::Unauthorized { .. })
            ),
            "a token with a non-base64url character must be rejected: {illegal}"
        );
    }
}

#[test]
fn compact_jwt_split_requires_three_base64url_segments() {
    assert!(
        split_compact_jwt("aGVhZGVy.cGF5bG9hZA.c2ln").is_ok(),
        "three base64url segments must split"
    );
    for malformed in ["", "a", "a.b", "a.b.c.d"] {
        assert!(
            matches!(
                split_compact_jwt(malformed),
                Err(JwtFormatError::SegmentCount)
            ),
            "wrong segment count must be rejected: {malformed:?}"
        );
    }
    for malformed in ["a.b.c=", "a b.c.d", "a.b.{c}", "a.b.c\"d"] {
        assert!(
            matches!(
                split_compact_jwt(malformed),
                Err(JwtFormatError::NonBase64Url)
            ),
            "non-base64url character must be rejected: {malformed:?}"
        );
    }
}

#[test]
fn compact_jwt_header_pre_check_sees_only_the_header_segment() {
    let token = |header: &str| format!("{}.payload.signature", encoded(header));
    assert!(
        check_jwt_header(&token(r#"{"alg":"ES256","alg":"none"}"#)).is_err(),
        "a duplicate header member must be rejected"
    );
    assert!(
        check_jwt_header(&token(r#"{"nested":{"x":1,"x":2}}"#)).is_err(),
        "a duplicate nested header member must be rejected"
    );
    assert!(
        check_jwt_header(&token(r#"{"alg":"ES256","typ":"JWT"}"#)).is_ok(),
        "a valid header must pass"
    );
}

#[test]
fn the_keyless_signer_refuses_every_operation() {
    let signer = NoSigningKey;
    let claims = JwtClaims {
        iss: Some("https://id.example.com".to_string()),
        sub: None,
        aud: None,
        exp: None,
        nbf: None,
        iat: None,
        jti: None,
        extra: HashMap::new(),
    };
    assert!(
        signer.sign(&claims).is_err(),
        "a process without a key must not sign"
    );
    assert!(
        signer.sign_with_typ(&claims, "JWT").is_err(),
        "a process without a key must not sign"
    );
    assert!(
        signer.decode_signature_only("token").is_err(),
        "a process without a key must not decode"
    );
    assert!(
        signer.decode_with_aud("token", "audience").is_err(),
        "a process without a key must not decode"
    );
    assert_eq!(signer.algorithm(), "none");
}
