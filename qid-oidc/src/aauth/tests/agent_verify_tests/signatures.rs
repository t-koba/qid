use super::super::signing_support::*;
use super::*;

#[test]

fn golden_signature_base_shape() {
    let request = AauthSignedRequest {
        method: "get".into(),
        authority: "ps.example.com".into(),
        path: "/resource".into(),
        signature_key: "hwk=KEY".into(),
        signature_input: String::new(),
        signature: String::new(),
        content_digest: None,
    };
    let params =
        "(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\"";
    let base = signature_base(&request, &components().map(str::to_owned), params);
    assert_eq!(
        String::from_utf8(base).unwrap(),
        "\"@method\": GET\n\
             \"@authority\": ps.example.com\n\
             \"@path\": /resource\n\
             \"signature-key\": hwk=KEY\n\
             \"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"signature-key\");created=1700000000;alg=\"EdDSA\""
    );
}

#[tokio::test]

async fn valid_signatures_verify_and_return_enrollment() {
    valid_signature_case("EdDSA", ed_keys(), ed_sign, "aauth:alice@example.com").await;
    valid_signature_case("ES256", ec_keys(), ec_sign, "aauth:bob@example.com").await;
}

#[tokio::test]

async fn es256_high_s_malleation_shares_replay_key() {
    let fixture = fixture().await;
    let (public_jwk, private) = ec_keys();
    enroll(
        &fixture,
        "aauth:bob@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ec_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("ES256"),
    );
    // The genuine low-or-high-S request verifies exactly once.
    verify(&fixture, &request, NOW)
        .await
        .expect("original ES256 accepted once");
    // The `s -> n - s` malleation still verifies cryptographically (the
    // profile accepts both encodings), so re-encode it as the `Signature`
    // header and send it through the real verifier: it must be rejected
    // as a replay, not accepted a second time.
    let raw = raw_of(&request);
    let malleated_raw = flip_es256_s(&raw);
    assert_ne!(raw, malleated_raw);
    // Prove the acceptance-semantics premise independently of the replay
    // layer: the malleated encoding verifies against the same base.
    let params_text =
        request.signature_input[request.signature_input.find('(').unwrap()..].to_owned();
    let base = signature_base(&request, &components().map(str::to_owned), &params_text);
    qid_crypto::jwk::verify_es256_signature(&public_jwk, &base, &malleated_raw)
        .expect("malleated ES256 still verifies");
    let mut malleated = request.clone();
    malleated.signature = sig("sig1", &malleated_raw);
    assert_eq!(
        verify(&fixture, &malleated, NOW).await,
        Err(AauthVerifyError::InvalidSignature),
        "malleated replay rejected"
    );
    fixture.close().await;
}

#[tokio::test]

async fn signature_rejections() {
    use AauthVerifyError::{InvalidSignature, UnknownKey};

    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    let (_, other_private) = ed_keys();
    let (stranger_jwk, stranger_private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let signed = |key: &serde_json::Value, private: &str| {
        signed_request(
            "GET",
            "ps.example.com",
            "/resource",
            key,
            |base| ed_sign(private, base),
            "sig1",
            &components(),
            NOW,
            Some("EdDSA"),
        )
    };
    let base_request = signed(&public_jwk, &private);
    let tampered = |tamper: fn(&mut AauthSignedRequest)| {
        let mut request = base_request.clone();
        tamper(&mut request);
        request
    };
    let cases = [
        (
            "tampered path",
            tampered(|request| request.path = "/other".into()),
            InvalidSignature,
        ),
        (
            "tampered method",
            tampered(|request| request.method = "POST".into()),
            InvalidSignature,
        ),
        (
            "tampered authority",
            tampered(|request| request.authority = "evil.example.com".into()),
            InvalidSignature,
        ),
        (
            "wrong private key",
            signed(&public_jwk, &other_private),
            InvalidSignature,
        ),
        (
            "unknown key",
            signed(&stranger_jwk, &stranger_private),
            UnknownKey,
        ),
    ];
    for (name, request, expected) in cases {
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(expected),
            "{name}"
        );
    }
    fixture.close().await;
}

#[tokio::test]

async fn algorithm_disagreements() {
    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    // Unknown `alg` parameter names an unsupported algorithm.
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("RS256"),
    );
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::UnsupportedAlgorithm)
    );
    // Supported but wrong `alg` parameter disagrees with the key.
    let request = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("ES256"),
    );
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    // A JWK `alg` that disagrees with the key type is an invalid key.
    let mut mismatched = public_jwk.clone();
    mismatched
        .as_object_mut()
        .expect("object")
        .insert("alg".into(), serde_json::json!("ES256"));
    let signed = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        None,
    );
    let request = AauthSignedRequest {
        signature_key: hwk(&mismatched),
        ..signed
    };
    assert_eq!(
        verify(&fixture, &request, NOW).await,
        Err(AauthVerifyError::InvalidKey)
    );
    fixture.close().await;
}

#[tokio::test]

async fn invalid_signature_inputs_are_rejected() {
    use AauthVerifyError::{InvalidInput, InvalidRequest};

    let fixture = fixture().await;
    let (public_jwk, private) = ed_keys();
    enroll(
        &fixture,
        "aauth:alice@example.com",
        public_jwk.clone(),
        NOW - 100,
        NOW + 3600,
    )
    .await;
    let template = signed_request(
        "GET",
        "ps.example.com",
        "/resource",
        &public_jwk,
        |base| ed_sign(&private, base),
        "sig1",
        &components(),
        NOW,
        Some("EdDSA"),
    );
    let bad_components = |covered: &[&str]| AauthSignedRequest {
        signature_input: input("sig1", covered, NOW, Some("EdDSA")),
        ..template.clone()
    };
    let bad_input = |signature_input: &str| AauthSignedRequest {
        signature_input: signature_input.to_owned(),
        ..template.clone()
    };
    let bad_signature = |signature: &str| AauthSignedRequest {
        signature: signature.to_owned(),
        ..template.clone()
    };
    // Bad component sets report invalid_input; structurally malformed
    // signature material reports invalid_request. Both fail before crypto.
    let cases = [
        (
            bad_components(&["@method", "@authority", "@path"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@authority", "@path", "signature-key", "@query"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@authority", "@path", "@signature-params"]),
            InvalidInput,
        ),
        (
            bad_components(&["@method", "@method", "@path", "signature-key"]),
            InvalidInput,
        ),
        (
            bad_components(&["@METHOD", "@authority", "@path", "signature-key"]),
            InvalidInput,
        ),
        (
            bad_input("sig1=(\"@method\");created=1, sig2=(\"@method\");created=1"),
            InvalidRequest,
        ),
        (
            bad_input("sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\")"),
            InvalidRequest,
        ),
        (
            bad_input(
                "sig1=(\"@method\" \"@authority\" \"@path\" \"signature-key\");created=yesterday",
            ),
            InvalidRequest,
        ),
        (bad_signature("sig1=not-base64!!"), InvalidRequest),
        (bad_signature(&sig("other", &[0u8; 64])), InvalidRequest),
    ];
    for (request, expected) in cases {
        assert_eq!(
            verify(&fixture, &request, NOW).await,
            Err(expected),
            "{request:?}"
        );
    }
    assert_eq!(
        AauthVerifyError::InvalidInput.header_value(),
        r#"error="invalid_input", required_input=("@method" "@authority" "@path" "signature-key")"#
    );
    fixture.close().await;
}
